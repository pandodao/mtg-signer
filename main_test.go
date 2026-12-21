package main

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/fox-one/mixin-sdk-go/v2"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func out(id, state, tx, raw string, sec int) *mixin.MultisigUTXO {
	return &mixin.MultisigUTXO{UTXOID: id, State: state, SignedBy: tx, SignedTx: raw, UpdatedAt: t0.Add(time.Duration(sec) * time.Second)}
}

// fakeHandler records the utxos handled and answers per tx
type fakeHandler struct {
	calls   []string
	results map[string]string // tx -> signedRaw
	errs    map[string]error  // tx -> err
}

func (f *fakeHandler) handle(o *mixin.MultisigUTXO) (string, error) {
	f.calls = append(f.calls, o.UTXOID)
	return f.results[o.SignedBy], f.errs[o.SignedBy]
}

const signed, unspent = mixin.UTXOStateSigned, mixin.UTXOStateUnspent

func TestHandlePageHandlesEachTxOnce(t *testing.T) {
	cache := newSignedCache(time.Hour)
	h := &fakeHandler{results: map[string]string{"tx1": "raw1-mine", "tx2": "raw2-mine"}}

	page := []*mixin.MultisigUTXO{
		out("u1", signed, "tx1", "raw1", 1),
		out("u2", unspent, "", "", 2),
		out("u3", signed, "tx1", "raw1", 3), // same tx, skipped
		out("u4", signed, "tx2", "raw2", 4),
	}

	next, skipped := handlePage(page, t0, cache, h.handle)
	if !reflect.DeepEqual(h.calls, []string{"u1", "u4"}) {
		t.Fatalf("handled %v, want [u1 u4]", h.calls)
	}
	if skipped != 1 || !next.Equal(t0.Add(4*time.Second)) {
		t.Fatalf("skipped %d next %s", skipped, next)
	}
	if !cache.has("tx1", "raw1-mine") || !cache.has("tx2", "raw2-mine") {
		t.Fatal("signed txs must be cached with the request raw")
	}
	if cache.has("tx1", "raw1") {
		t.Fatal("the listing snapshot must not be cached")
	}
}

func TestHandlePageSkipsCachedUntilSignedTxChanges(t *testing.T) {
	cache := newSignedCache(time.Hour)
	cache.add("tx1", "raw1-mine", t0)
	h := &fakeHandler{results: map[string]string{"tx1": "raw1-mine-other"}}

	_, skipped := handlePage([]*mixin.MultisigUTXO{out("u1", signed, "tx1", "raw1-mine", 1)}, t0, cache, h.handle)
	if len(h.calls) != 0 || skipped != 1 {
		t.Fatalf("cached tx with the same signed_tx must be skipped, handled %v", h.calls)
	}

	// another member signed, or the tx was unlocked & signed again: signed_tx changed
	_, skipped = handlePage([]*mixin.MultisigUTXO{out("u1", signed, "tx1", "raw1-mine-other", 2)}, t0, cache, h.handle)
	if !reflect.DeepEqual(h.calls, []string{"u1"}) || skipped != 0 {
		t.Fatalf("changed signed_tx must be handled again, handled %v", h.calls)
	}
	if !cache.has("tx1", "raw1-mine-other") {
		t.Fatal("cache must take the new raw")
	}
}

func TestHandlePageFailureRetriedNotCached(t *testing.T) {
	cache := newSignedCache(time.Hour)
	h := &fakeHandler{
		results: map[string]string{"tx2": "raw2-mine"},
		errs:    map[string]error{"tx1": errors.New("SendRawTransaction"), "tx3": errors.New("CreateMultisig")},
	}

	page := []*mixin.MultisigUTXO{
		out("u1", signed, "tx1", "raw1", 1),
		out("u2", signed, "tx2", "raw2", 2),
		out("u3", signed, "tx3", "raw3", 3),
		out("u4", signed, "tx1", "raw1", 4), // same tx as the failed one, skipped this round
	}

	next, _ := handlePage(page, t0, cache, h.handle)
	if !next.Equal(t0.Add(time.Second)) {
		t.Fatalf("next %s, want the first failed output", next)
	}
	if !reflect.DeepEqual(h.calls, []string{"u1", "u2", "u3"}) {
		t.Fatalf("handled %v, the rest of the page must still be handled", h.calls)
	}
	if cache.len() != 1 || !cache.has("tx2", "raw2-mine") {
		t.Fatal("only the successful tx may be cached")
	}

	// next round: the failed tx is handled again
	h.calls = nil
	handlePage(page[:1], next, cache, h.handle)
	if !reflect.DeepEqual(h.calls, []string{"u1"}) {
		t.Fatalf("failed tx must be retried, handled %v", h.calls)
	}
}

func TestHandlePageNotSignedNotCached(t *testing.T) {
	cache := newSignedCache(time.Hour)
	h := &fakeHandler{} // below sign_threshold: not signed, no error

	page := []*mixin.MultisigUTXO{out("u1", signed, "tx1", "raw1", 1)}
	handlePage(page, t0, cache, h.handle)
	handlePage(page, t0, cache, h.handle)
	if !reflect.DeepEqual(h.calls, []string{"u1", "u1"}) || cache.len() != 0 {
		t.Fatalf("a tx this node has not signed must be handled every time, handled %v", h.calls)
	}
}

func TestHandlePageEmpty(t *testing.T) {
	next, skipped := handlePage(nil, t0, newSignedCache(time.Hour), (&fakeHandler{}).handle)
	if !next.Equal(t0) || skipped != 0 {
		t.Fatalf("empty page must keep the offset, got %s", next)
	}
}
