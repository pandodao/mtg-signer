package main

import (
	"crypto/sha256"
	"time"
)

// signedCache remembers, per tx hash, the signed_tx this node has signed and needs nothing more for,
// so later rounds skip outputs of that tx without calling the api while its signed_tx stays the same.
//
// The raw tx is part of the key, not only the hash: when another member signs, or the tx is unlocked
// and signed again under the same hash, signed_tx changes and the output is handled again. Only raw
// txs carrying this node's signature (the request's raw tx once this node is a signer) are added, so a
// re-signed tx without it never matches. Skipping relies on the output's signed_tx being that same raw
// tx; if it is not, nothing is skipped across rounds, which is safe.
//
// It lives in memory only: after a restart every tx in the rollback window is handled once again.
// Entries older than ttl are dropped; a dropped tx that shows up again is just handled once more.
type signedCache struct {
	ttl       time.Duration
	txs       map[string]signedEntry // tx hash -> entry
	lastPrune time.Time
}

type signedEntry struct {
	raw   [sha256.Size]byte // sha256 of the signed_tx, raw txs can be large
	added time.Time
}

func newSignedCache(ttl time.Duration) *signedCache {
	return &signedCache{ttl: ttl, txs: map[string]signedEntry{}}
}

// has reports whether the tx is cached with this very signed_tx
func (c *signedCache) has(hash, raw string) bool {
	if hash == "" || raw == "" {
		return false
	}
	e, ok := c.txs[hash]
	return ok && e.raw == sha256.Sum256([]byte(raw))
}

// add caches the tx with a signed_tx carrying this node's signature, replacing an older one
func (c *signedCache) add(hash, raw string, now time.Time) {
	if hash == "" || raw == "" {
		return
	}
	c.txs[hash] = signedEntry{raw: sha256.Sum256([]byte(raw)), added: now}
}

func (c *signedCache) len() int {
	return len(c.txs)
}

// prune drops entries older than ttl, at most once a minute
func (c *signedCache) prune(now time.Time) {
	if now.Sub(c.lastPrune) < time.Minute {
		return
	}
	c.lastPrune = now

	for hash, e := range c.txs {
		if now.Sub(e.added) > c.ttl {
			delete(c.txs, hash)
		}
	}
}
