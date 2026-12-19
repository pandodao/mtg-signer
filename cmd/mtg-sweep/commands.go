package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/fox-one/mixin-sdk-go/v2"
	"github.com/fox-one/mixin-sdk-go/v2/mixinnet"
	"github.com/shopspring/decimal"
)

const (
	defaultSignedSince = 7 * 24 * time.Hour
	sinceUsage         = "only scan signed utxos updated within this duration, like mtg-signer --since"
)

func newTable() *tabwriter.Writer {
	return tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
}

// list: count & sum unspent / signed utxos of each asset
func runList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	since := fs.Duration("since", defaultSignedSince, sinceUsage)
	e, stop, err := setup(fs, args)
	if err != nil {
		return err
	}
	defer stop()
	e.signedSince = *since

	unspent, err := e.listUTXOs(e.cfg.Assets, mixin.UTXOStateUnspent)
	if err != nil {
		return err
	}

	signed, err := e.listUTXOs(e.cfg.Assets, mixin.UTXOStateSigned)
	if err != nil {
		return err
	}

	w := newTable()
	fmt.Fprintln(w, "ASSET\tUNSPENT_UTXOS\tUNSPENT_AMOUNT\tSIGNED_UTXOS\tSIGNED_AMOUNT")
	for _, assetID := range e.cfg.Assets {
		fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\n", assetID,
			len(unspent[assetID]), sumAmount(unspent[assetID]),
			len(signed[assetID]), sumAmount(signed[assetID]))
	}
	return w.Flush()
}

// sweep: transfer all unspent utxos of each asset to receiver, at most maxInputsPerTx (150) inputs per tx
func runSweep(args []string) error {
	fs := flag.NewFlagSet("sweep", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", true, "only print the plan; set --dry-run=false to create multisig requests")
	memo := fs.String("memo", "", "transaction memo")
	e, stop, err := setup(fs, args)
	if err != nil {
		return err
	}
	defer stop()

	receiver, err := e.receiver()
	if err != nil {
		return err
	}

	if !*dryRun {
		if err := e.checkSigner(); err != nil {
			return err
		}
	}

	unspent, err := e.listUTXOs(e.cfg.Assets, mixin.UTXOStateUnspent)
	if err != nil {
		return err
	}

	w := newTable()
	fmt.Fprintln(w, "ASSET\tUTXOS\tAMOUNT\tTXS")
	for _, assetID := range e.cfg.Assets {
		list := unspent[assetID]
		txs := (len(list) + maxInputsPerTx - 1) / maxInputsPerTx
		fmt.Fprintf(w, "%s\t%d\t%s\t%d\n", assetID, len(list), sumAmount(list), txs)
	}
	_ = w.Flush()

	if *dryRun {
		return nil
	}

	var results []*txResult
	defer func() { printTxResults(e, results) }()

	for _, assetID := range e.cfg.Assets {
		list := unspent[assetID]
		for start := 0; start < len(list); start += maxInputsPerTx {
			batch := list[start:min(start+maxInputsPerTx, len(list))]
			r, err := transfer(e, batch, receiver, sumAmount(batch), *memo)
			if r != nil {
				results = append(results, r)
			}
			if err != nil {
				return fmt.Errorf("sweep %s: %w", assetID, err)
			}
		}
	}

	return nil
}

// transfer: transfer a given amount of one asset to receiver, change goes back to the group
func runTransfer(args []string) error {
	fs := flag.NewFlagSet("transfer", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", true, "only print the plan; set --dry-run=false to create the multisig request")
	assetFlag := fs.String("asset", "", "asset id, must be in config assets")
	amountFlag := fs.String("amount", "", "amount to transfer, at most 8 decimals")
	memo := fs.String("memo", "", "transaction memo")
	e, stop, err := setup(fs, args)
	if err != nil {
		return err
	}
	defer stop()

	assetID := normalizeUUID(*assetFlag)
	if !govalidator.IsIn(assetID, e.cfg.Assets...) {
		return fmt.Errorf("asset %q is not in config assets", *assetFlag)
	}

	amount, err := decimal.NewFromString(*amountFlag)
	if err != nil {
		return fmt.Errorf("invalid amount %q: %w", *amountFlag, err)
	}

	// legacy tx amounts have 8 decimals, more would be rounded and break the input/output balance
	if !amount.IsPositive() || !amount.Equal(amount.Truncate(8)) {
		return fmt.Errorf("invalid amount %s: must be positive with at most 8 decimals", amount)
	}

	receiver, err := e.receiver()
	if err != nil {
		return err
	}

	if !*dryRun {
		if err := e.checkSigner(); err != nil {
			return err
		}
	}

	unspent, err := e.listUTXOs([]string{assetID}, mixin.UTXOStateUnspent)
	if err != nil {
		return err
	}

	selected, err := selectUTXOs(unspent[assetID], amount)
	if err != nil {
		return err
	}

	total := sumAmount(selected)
	w := newTable()
	fmt.Fprintln(w, "ASSET\tINPUTS\tINPUT_AMOUNT\tAMOUNT\tCHANGE")
	fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", assetID, len(selected), total, amount, total.Sub(amount))
	_ = w.Flush()

	if *dryRun {
		return nil
	}

	r, err := transfer(e, selected, receiver, amount, *memo)
	if r != nil {
		printTxResults(e, []*txResult{r})
	}
	return err
}

// selectUTXOs picks the largest utxos first until amount is covered, within one tx
func selectUTXOs(utxos []*mixin.MultisigUTXO, amount decimal.Decimal) ([]*mixin.MultisigUTXO, error) {
	if total := sumAmount(utxos); total.LessThan(amount) {
		return nil, fmt.Errorf("insufficient unspent balance: %s < %s", total, amount)
	}

	sorted := append([]*mixin.MultisigUTXO(nil), utxos...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Amount.GreaterThan(sorted[j].Amount)
	})

	var (
		selected []*mixin.MultisigUTXO
		total    decimal.Decimal
	)
	for _, u := range sorted {
		if total.GreaterThanOrEqual(amount) {
			break
		}
		if len(selected) == maxInputsPerTx {
			return nil, fmt.Errorf("amount needs more than %d inputs (largest %d cover %s), use a smaller amount", maxInputsPerTx, maxInputsPerTx, total)
		}
		selected = append(selected, u)
		total = total.Add(u.Amount)
	}

	return selected, nil
}

// cancel: unlock signed multisig requests of each asset, the locked utxos go back to unspent
func runCancel(args []string) error {
	fs := flag.NewFlagSet("cancel", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", true, "only list signed txs; set --dry-run=false to unlock them")
	txFlag := fs.String("tx", "", "only unlock this tx (signed_by hash), default all signed txs of config assets")
	since := fs.Duration("since", defaultSignedSince, sinceUsage)
	e, stop, err := setup(fs, args)
	if err != nil {
		return err
	}
	defer stop()
	e.signedSince = *since

	txHash := strings.ToLower(strings.TrimSpace(*txFlag))

	if !*dryRun {
		if err := e.checkSigner(); err != nil {
			return err
		}
	}

	txs, err := e.listSignedTxs(txHash)
	if err != nil {
		return err
	}

	w := newTable()
	fmt.Fprintln(w, "TX\tASSET\tUTXOS\tAMOUNT")
	for _, tx := range txs {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", tx.hash, tx.assetID, len(tx.utxos), sumAmount(tx.utxos))
	}
	_ = w.Flush()

	if *dryRun {
		return nil
	}

	failed := 0
	for _, tx := range txs {
		log := slog.With(slog.String("tx", tx.hash), slog.String("asset_id", tx.assetID))

		req, err := e.client.CreateMultisig(e.ctx, mixin.MultisigActionUnlock, tx.raw)
		if err == nil {
			err = e.client.UnlockMultisig(e.ctx, req.RequestID, e.cfg.Dapp.Pin)
		}

		if err != nil {
			log.Error("unlock failed", slog.Any("err", err))
			failed++
			continue
		}

		log.Info("unlocked", slog.String("request_id", req.RequestID), slog.Int("utxos", len(tx.utxos)))
	}

	if failed > 0 {
		return fmt.Errorf("%d of %d txs failed to unlock", failed, len(txs))
	}

	return nil
}

// signedTx is a signed but not yet sent multisig tx, which locks one or more utxos
type signedTx struct {
	hash, assetID, raw string
	utxos              []*mixin.MultisigUTXO
}

// listSignedTxs groups signed utxos of config assets by signed_by (the tx hash).
// If txHash is set, only that tx is returned, and it must exist.
func (e *env) listSignedTxs(txHash string) ([]*signedTx, error) {
	signed, err := e.listUTXOs(e.cfg.Assets, mixin.UTXOStateSigned)
	if err != nil {
		return nil, err
	}

	var txs []*signedTx
	byHash := map[string]*signedTx{}
	for _, assetID := range e.cfg.Assets {
		for _, u := range signed[assetID] {
			if txHash != "" && u.SignedBy != txHash {
				continue
			}

			tx, ok := byHash[u.SignedBy]
			if !ok {
				tx = &signedTx{hash: u.SignedBy, assetID: u.AssetID, raw: u.SignedTx}
				byHash[u.SignedBy] = tx
				txs = append(txs, tx)
			}
			tx.utxos = append(tx.utxos, u)
		}
	}

	if txHash != "" && len(txs) == 0 {
		return nil, fmt.Errorf("signed tx %s not found", txHash)
	}

	return txs, nil
}

// signed: list signed txs with their transfer info.
// Receivers only exist in the multisig request (outputs of the raw tx are ghost keys), so the request
// is fetched with CreateMultisig(sign, signed_tx), the same call mtg-signer makes; nothing is signed.
func runSigned(args []string) error {
	fs := flag.NewFlagSet("signed", flag.ExitOnError)
	txFlag := fs.String("tx", "", "only show this tx (signed_by hash), default all signed txs of config assets")
	since := fs.Duration("since", defaultSignedSince, sinceUsage)
	e, stop, err := setup(fs, args)
	if err != nil {
		return err
	}
	defer stop()
	e.signedSince = *since

	txs, err := e.listSignedTxs(strings.ToLower(strings.TrimSpace(*txFlag)))
	if err != nil {
		return err
	}

	fmt.Printf("%d signed txs\n", len(txs))
	for _, tx := range txs {
		fmt.Println()
		printSignedTx(e, tx)
	}

	return nil
}

func printSignedTx(e *env, tx *signedTx) {
	var signedAt time.Time
	for _, u := range tx.utxos {
		if u.UpdatedAt.After(signedAt) {
			signedAt = u.UpdatedAt
		}
	}

	w := newTable()
	defer w.Flush()

	fmt.Fprintf(w, "tx\t%s\n", tx.hash)
	fmt.Fprintf(w, "asset\t%s\n", tx.assetID)
	fmt.Fprintf(w, "signed_at\t%s\n", signedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "inputs\t%d utxos, %s\n", len(tx.utxos), sumAmount(tx.utxos))

	if raw, err := mixinnet.TransactionFromRaw(tx.raw); err != nil {
		fmt.Fprintf(w, "outputs\tdecode signed_tx failed: %v\n", err)
	} else {
		amounts := make([]string, len(raw.Outputs))
		for i, o := range raw.Outputs {
			amounts[i] = o.Amount.String()
		}
		fmt.Fprintf(w, "outputs\t%s\n", strings.Join(amounts, ", "))
	}

	req, err := e.client.CreateMultisig(e.ctx, mixin.MultisigActionSign, tx.raw)
	if err != nil {
		fmt.Fprintf(w, "request\tfailed: %v\n", err)
		return
	}

	printRequest(w, e, req)
}

// printRequest prints the users & transfer info of a multisig request
func printRequest(w io.Writer, e *env, req *mixin.MultisigRequest) {
	fmt.Fprintf(w, "request\t%s\n", req.RequestID)
	fmt.Fprintf(w, "amount\t%s\n", req.Amount)
	fmt.Fprintf(w, "senders\t%s%s\n", strings.Join(req.Senders, ", "), e.membersLabel(req.Senders))
	fmt.Fprintf(w, "receivers\t%s%s\n", strings.Join(req.Receivers, ", "), e.membersLabel(req.Receivers))
	fmt.Fprintf(w, "signers\t%d/%d %s\n", len(req.Signers), req.Threshold, strings.Join(req.Signers, ", "))
	fmt.Fprintf(w, "memo\t%s\n", req.Memo)
}

// membersLabel tells whether members are the config receiver or the group itself (change back)
func (e *env) membersLabel(members []string) string {
	if len(members) == 0 {
		return ""
	}

	switch membersKey(members) {
	case membersKey(e.cfg.Receiver.Members):
		return " (config receiver)"
	case membersKey(e.cfg.Group.Members):
		return " (group itself)"
	}
	return ""
}

// membersKey is the normalized & sorted members, for comparing member lists
func membersKey(list []string) string {
	sorted := make([]string, len(list))
	for i, m := range list {
		sorted[i] = normalizeUUID(m)
	}
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}
