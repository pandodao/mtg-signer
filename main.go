package main

import (
	"context"
	"encoding/hex"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/fox-one/mixin-sdk-go/v2"
	"github.com/fox-one/mixin-sdk-go/v2/mixinnet"
)

var (
	configPath    = flag.String("config", "config.yaml", "4swap legacy config file path")
	sinceDuration = flag.Duration("since", 72*time.Hour, "rollback duration")
)

func main() {
	flag.Parse()
	cfg, err := loadConfig(*configPath)
	if err != nil {
		slog.Error("load config failed", slog.Any("err", err))
		return
	}

	if cfg.Dapp.PinSeed != "" {
		key, err := mixinnet.KeyFromSeed(cfg.Dapp.PinSeed)
		if err != nil {
			panic(err)
		}
		cfg.Dapp.Pin = key.String()
	}

	// init mixin client
	client, err := mixin.NewFromKeystore(&mixin.Keystore{
		ClientID:          cfg.Dapp.ClientID,
		SessionID:         cfg.Dapp.SessionID,
		PrivateKey:        cfg.Dapp.PrivateKey,
		PinToken:          cfg.Dapp.PinToken,
		ServerPublicKey:   cfg.Dapp.ServerPublicKey,
		SessionPrivateKey: cfg.Dapp.PrivateKeySeed,
	})
	if err != nil {
		slog.Error("init mixin client failed", slog.Any("err", err))
		return
	}

	// init list multisig outpus option
	opt := mixin.ListMultisigOutputsOption{
		Threshold: cfg.Group.Threshold,
		Offset:    time.Now().Add(-(*sinceDuration)).UTC(),
		Limit:     500,
	}

	for _, m := range cfg.Group.Members {
		opt.Members = append(opt.Members, m.ClientID)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Kill, os.Interrupt)
	defer stop()

	// txs this node has signed are kept as long as the rollback window
	cache := newSignedCache(*sinceDuration)

	slog.Info("signer start", slog.Time("offset", opt.Offset))

	for {
		select {
		case <-ctx.Done():
			slog.Info("signer stop....")
			return
		case <-time.After(time.Second):
		}

		log := slog.With(slog.Time("offset", opt.Offset))

		outputs, err := client.ListMultisigOutputs(ctx, opt)
		if err != nil {
			log.Error("ListMultisigOutputs", slog.Any("err", err))
			continue
		}

		log.Info("ListMultisigOutputs", slog.Int("count", len(outputs)))

		cache.prune(time.Now())

		next, skipped := handlePage(outputs, opt.Offset, cache, func(output *mixin.MultisigUTXO) (string, error) {
			return handleOutput(ctx, client, output, cfg)
		})
		opt.Offset = next

		if skipped > 0 {
			log.Info("skip outputs of handled or cached txs", slog.Int("outputs", skipped), slog.Int("cached_txs", cache.len()))
		}
	}
}

// handlePage handles the signed outputs of a page in order, each tx once: other outputs of a tx
// handled this round are skipped, and so are outputs whose tx is cached with the same signed_tx.
// It returns the offset of the next round and the number of outputs skipped. The offset is the last
// output's updated_at, or the first failed output's, so that output is retried next round while the
// rest of the page is still handled. handle is handleOutput.
func handlePage(outputs []*mixin.MultisigUTXO, offset time.Time, cache *signedCache, handle func(*mixin.MultisigUTXO) (string, error)) (next time.Time, skipped int) {
	var (
		retryFrom time.Time
		handled   = map[string]bool{}
	)

	next = offset
	for _, output := range outputs {
		next = output.UpdatedAt
		if output.State != mixin.UTXOStateSigned {
			continue
		}

		if handled[output.SignedBy] || cache.has(output.SignedBy, output.SignedTx) {
			skipped++
			continue
		}
		if output.SignedBy != "" {
			handled[output.SignedBy] = true
		}

		signedRaw, err := handle(output)
		if err != nil && retryFrom.IsZero() {
			retryFrom = output.UpdatedAt
		}
		if signedRaw != "" {
			cache.add(output.SignedBy, signedRaw, time.Now())
		}
	}

	if !retryFrom.IsZero() {
		next = retryFrom
	}
	return next, skipped
}

// handleOutput signs the tx of a signed output and broadcasts it once the threshold is reached.
// When the tx needs nothing more from this node in its current state (signed by this node, and either
// below the threshold or broadcast here) it returns the request's raw tx, which then carries this node's
// signature, to be cached; otherwise "". The output's signed_tx is not used for it: it is a snapshot of
// the listing and may predate this node's signature. A failed broadcast returns "", so it is retried.
func handleOutput(ctx context.Context, client *mixin.Client, output *mixin.MultisigUTXO, cfg *Config) (signedRaw string, err error) {
	log := slog.With(slog.String("utxo_id", output.UTXOID), slog.String("tx", output.SignedBy))

	log.Info("handle output", slog.String("state", output.State), slog.Int("signer_threshold", int(cfg.Group.SignThreshold)))

	sig, err := client.CreateMultisig(ctx, mixin.MultisigActionSign, output.SignedTx)
	if err != nil {
		log.Error("CreateMultisig", slog.Any("err", err))
		return "", err
	}

	signed := govalidator.IsIn(client.ClientID, sig.Signers...)
	log.Info("multisig created", slog.Int("signers", len(sig.Signers)), slog.Bool("signed", signed))

	if !signed && len(sig.Signers) >= int(cfg.Group.SignThreshold) {
		sig, err = client.SignMultisig(ctx, sig.RequestID, cfg.Dapp.Pin)
		if err != nil {
			log.Error("SignMultisig", slog.Any("err", err))
			return "", err
		}

		signed = true
		log.Info("multisig signed", slog.Int("signers", len(sig.Signers)), slog.Int("threshold", int(sig.Threshold)))
	}

	if signed {
		signedRaw = sig.RawTransaction
	}

	if len(sig.Signers) < int(sig.Threshold) {
		return signedRaw, nil
	}

	tx, err := mixinnet.NewClient(mixinnet.Config{
		Safe:  false,
		Hosts: []string{"http://node-42.f1ex.io:8239"},
	}).SendRawTransaction(ctx, sig.RawTransaction)
	if err != nil {
		log.Error("SendRawTransaction", slog.Any("err", err))
		return "", err
	}

	log.Info("SendRawTransaction", slog.String("hash", formatHash(tx.Hash)))
	return signedRaw, nil
}

func formatHash(hash *mixinnet.Hash) string {
	if hash == nil {
		hash = &mixinnet.Hash{}
	}

	return hex.EncodeToString(hash[:])
}
