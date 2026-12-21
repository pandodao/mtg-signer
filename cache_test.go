package main

import (
	"testing"
	"time"
)

func TestSignedCacheKeyedByRaw(t *testing.T) {
	c := newSignedCache(time.Hour)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	c.add("", "raw", now)
	c.add("tx1", "", now)
	if c.len() != 0 {
		t.Fatal("empty hash or raw must not be cached")
	}

	c.add("tx1", "raw-signed-by-me", now)
	if !c.has("tx1", "raw-signed-by-me") {
		t.Fatal("same tx & signed_tx must be skipped")
	}
	if c.has("tx1", "raw-signed-by-me-and-other") {
		t.Fatal("signed_tx changed by another member must be handled again")
	}
	if c.has("tx1", "raw-resigned-without-me") {
		t.Fatal("tx unlocked & signed again without this node must be handled again")
	}
	if c.has("tx2", "raw-signed-by-me") || c.has("tx1", "") {
		t.Fatal("other tx or empty signed_tx must not match")
	}

	// a newer signed_tx replaces the old one
	c.add("tx1", "raw-signed-by-me-and-other", now)
	if !c.has("tx1", "raw-signed-by-me-and-other") || c.has("tx1", "raw-signed-by-me") || c.len() != 1 {
		t.Fatal("add must replace the cached signed_tx")
	}
}

func TestSignedCachePrune(t *testing.T) {
	c := newSignedCache(time.Hour)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	c.add("tx1", "raw1", start)
	c.add("tx2", "raw2", start.Add(30*time.Minute))

	c.prune(start.Add(61 * time.Minute))
	if c.has("tx1", "raw1") {
		t.Fatal("tx1 older than ttl must be dropped")
	}
	if !c.has("tx2", "raw2") {
		t.Fatal("tx2 within ttl must be kept")
	}

	c.prune(start.Add(91 * time.Minute))
	if c.has("tx2", "raw2") || c.len() != 0 {
		t.Fatal("tx2 older than ttl must be dropped")
	}
}

func TestSignedCachePruneThrottled(t *testing.T) {
	c := newSignedCache(time.Minute)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	c.prune(start)
	c.add("tx1", "raw1", start.Add(-time.Hour)) // already older than ttl

	c.prune(start.Add(59 * time.Second))
	if !c.has("tx1", "raw1") {
		t.Fatal("pruned within a minute of the last prune")
	}

	c.prune(start.Add(time.Minute))
	if c.has("tx1", "raw1") {
		t.Fatal("tx1 older than ttl must be dropped a minute after the last prune")
	}
}
