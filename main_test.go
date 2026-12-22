package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/fox-one/mixin-sdk-go/v2"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const signed, unspent = mixin.UTXOStateSigned, mixin.UTXOStateUnspent

func out(id, state, tx, raw string, sec int) *mixin.MultisigUTXO {
	return &mixin.MultisigUTXO{UTXOID: id, State: state, SignedBy: tx, SignedTx: raw, UpdatedAt: t0.Add(time.Duration(sec) * time.Second)}
}

// fakeHandler records the utxos handled and the sleeps between them, answering per tx
type fakeHandler struct {
	calls   []string // utxo ids handled, and "sleep <d>" for each sleep
	results map[string]string
	errs    map[string]error
	stopAt  int // sleep returns false on this call (1-based), 0 never
	sleeps  int
}

func (f *fakeHandler) handle(o *mixin.MultisigUTXO) (string, error) {
	f.calls = append(f.calls, o.UTXOID)
	return f.results[o.SignedBy], f.errs[o.SignedBy]
}

func (f *fakeHandler) sleep(d time.Duration) bool {
	f.sleeps++
	f.calls = append(f.calls, "sleep "+d.String())
	return f.stopAt == 0 || f.sleeps < f.stopAt
}

func TestHandlePageOneAtATime(t *testing.T) {
	cache := newSignedCache(time.Hour)
	h := &fakeHandler{results: map[string]string{"tx1": "raw1-mine", "tx2": "raw2-mine"}}

	page := []*mixin.MultisigUTXO{
		out("u1", signed, "tx1", "raw1", 1),
		out("u2", unspent, "", "", 2),
		out("u3", signed, "tx1", "raw1", 3), // same tx, skipped
		out("u4", signed, "tx2", "raw2", 4),
	}

	next, skipped, failed := handlePage(page, t0, cache, h.handle, h.sleep)
	want := []string{"u1", "sleep 2s", "u4", "sleep 2s"}
	if !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("calls %v, want %v", h.calls, want)
	}
	if failed || skipped != 1 || !next.Equal(t0.Add(4*time.Second)) {
		t.Fatalf("failed %v skipped %d next %s", failed, skipped, next)
	}
	if !cache.has("tx1", "raw1-mine") || !cache.has("tx2", "raw2-mine") || cache.has("tx1", "raw1") {
		t.Fatal("signed txs must be cached with the request raw, not the listing snapshot")
	}
}

func TestHandlePageStopsAtFailure(t *testing.T) {
	cache := newSignedCache(time.Hour)
	h := &fakeHandler{
		results: map[string]string{"tx1": "raw1-mine", "tx3": "raw3-mine"},
		errs:    map[string]error{"tx2": errors.New("SendRawTransaction")},
	}

	page := []*mixin.MultisigUTXO{
		out("u1", signed, "tx1", "raw1", 1),
		out("u2", signed, "tx2", "raw2", 2),
		out("u3", signed, "tx3", "raw3", 3),
	}

	next, _, failed := handlePage(page, t0, cache, h.handle, h.sleep)
	want := []string{"u1", "sleep 2s", "u2"} // no sleep after the failure: the caller waits errorPause
	if !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("calls %v, want %v", h.calls, want)
	}
	if !failed || !next.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("failed %v next %s, want the failed output", failed, next)
	}
	if cache.len() != 1 || cache.has("tx2", "raw2") {
		t.Fatal("a failed tx must not be cached")
	}

	// the retry lists again from the failed output: it is handled again, then the rest
	h.calls, h.errs = nil, nil
	h.results["tx2"] = "raw2-mine"
	next, _, failed = handlePage(page[1:], next, cache, h.handle, h.sleep)
	want = []string{"u2", "sleep 2s", "u3", "sleep 2s"}
	if failed || !reflect.DeepEqual(h.calls, want) || !next.Equal(t0.Add(3*time.Second)) {
		t.Fatalf("retry: failed %v calls %v next %s", failed, h.calls, next)
	}
}

func TestHandlePageRetryPassesOverChangedOutput(t *testing.T) {
	// the failed output got spent meanwhile: listed again it is no longer signed
	h := &fakeHandler{results: map[string]string{"tx3": "raw3-mine"}}
	page := []*mixin.MultisigUTXO{
		out("u2", mixin.UTXOStateSpent, "tx2", "raw2", 5),
		out("u3", signed, "tx3", "raw3", 6),
	}

	_, _, failed := handlePage(page, t0, newSignedCache(time.Hour), h.handle, h.sleep)
	if failed || !reflect.DeepEqual(h.calls, []string{"u3", "sleep 2s"}) {
		t.Fatalf("calls %v", h.calls)
	}
}

func TestHandlePageSkipsCachedUntilSignedTxChanges(t *testing.T) {
	cache := newSignedCache(time.Hour)
	cache.add("tx1", "raw1-mine", t0)
	h := &fakeHandler{results: map[string]string{"tx1": "raw1-mine-other"}}

	_, skipped, _ := handlePage([]*mixin.MultisigUTXO{out("u1", signed, "tx1", "raw1-mine", 1)}, t0, cache, h.handle, h.sleep)
	if len(h.calls) != 0 || skipped != 1 {
		t.Fatalf("cached tx with the same signed_tx must be skipped without sleeping, calls %v", h.calls)
	}

	// another member signed, or the tx was unlocked & signed again: signed_tx changed
	_, skipped, _ = handlePage([]*mixin.MultisigUTXO{out("u1", signed, "tx1", "raw1-mine-other", 2)}, t0, cache, h.handle, h.sleep)
	if !reflect.DeepEqual(h.calls, []string{"u1", "sleep 2s"}) || skipped != 0 {
		t.Fatalf("changed signed_tx must be handled again, calls %v", h.calls)
	}
	if !cache.has("tx1", "raw1-mine-other") {
		t.Fatal("cache must take the new raw")
	}
}

func TestHandlePageNotSignedNotCached(t *testing.T) {
	cache := newSignedCache(time.Hour)
	h := &fakeHandler{} // below sign_threshold: not signed, no error

	page := []*mixin.MultisigUTXO{out("u1", signed, "tx1", "raw1", 1)}
	handlePage(page, t0, cache, h.handle, h.sleep)
	handlePage(page, t0, cache, h.handle, h.sleep)
	want := []string{"u1", "sleep 2s", "u1", "sleep 2s"}
	if !reflect.DeepEqual(h.calls, want) || cache.len() != 0 {
		t.Fatalf("a tx this node has not signed must be handled every time, calls %v", h.calls)
	}
}

func TestHandlePageStopsWhenSleepInterrupted(t *testing.T) {
	h := &fakeHandler{results: map[string]string{"tx1": "raw1-mine", "tx2": "raw2-mine"}, stopAt: 1}
	page := []*mixin.MultisigUTXO{
		out("u1", signed, "tx1", "raw1", 1),
		out("u2", signed, "tx2", "raw2", 2),
	}

	next, _, failed := handlePage(page, t0, newSignedCache(time.Hour), h.handle, h.sleep)
	if failed || !reflect.DeepEqual(h.calls, []string{"u1", "sleep 2s"}) || !next.Equal(t0.Add(time.Second)) {
		t.Fatalf("must stop after an interrupted sleep: failed %v calls %v next %s", failed, h.calls, next)
	}
}

func TestHandlePageEmpty(t *testing.T) {
	h := &fakeHandler{}
	next, skipped, failed := handlePage(nil, t0, newSignedCache(time.Hour), h.handle, h.sleep)
	if !next.Equal(t0) || skipped != 0 || failed || len(h.calls) != 0 {
		t.Fatalf("empty page must keep the offset, got %s %v", next, h.calls)
	}
}

func TestRetry(t *testing.T) {
	ctx := context.Background()
	fail := errors.New("fail")

	tests := []struct {
		name      string
		failUntil int // fn fails while attempt <= failUntil
		retries   int
		wantCalls int
		wantErr   bool
	}{
		{name: "first try succeeds", failUntil: 0, retries: 10, wantCalls: 1},
		{name: "succeeds on a retry", failUntil: 3, retries: 10, wantCalls: 4},
		{name: "succeeds on the last retry", failUntil: 10, retries: 10, wantCalls: 11},
		{name: "fails after all retries", failUntil: 100, retries: 10, wantCalls: 11, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var attempts []int
			err := retry(ctx, tt.retries, time.Millisecond, func(attempt int) error {
				attempts = append(attempts, attempt)
				if attempt <= tt.failUntil {
					return fail
				}
				return nil
			})

			if len(attempts) != tt.wantCalls || attempts[0] != 1 || attempts[len(attempts)-1] != tt.wantCalls {
				t.Fatalf("attempts %v, want 1..%d", attempts, tt.wantCalls)
			}
			if (err != nil) != tt.wantErr || (err != nil && !errors.Is(err, fail)) {
				t.Fatalf("err %v, want error %v", err, tt.wantErr)
			}
		})
	}
}

func TestRetryStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := retry(ctx, 10, time.Hour, func(int) error {
		calls++
		cancel()
		return errors.New("fail")
	})
	if calls != 1 || err == nil {
		t.Fatalf("calls %d err %v, must stop without waiting once canceled", calls, err)
	}
}
