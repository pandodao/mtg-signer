package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/fox-one/mixin-sdk-go/v2"
	"github.com/fox-one/mixin-sdk-go/v2/mixinnet"
	"github.com/shopspring/decimal"
)

// at most 150 utxos as inputs per tx, below the legacy tx slice limit (mixinnet.SliceCountLimit, 256)
const maxInputsPerTx = 150

// listUTXOs returns legacy multisig outputs of the group in the given state, grouped by asset id,
// each list sorted by created_at asc. Unspent utxos are read from db if configured, otherwise scanned
// from the beginning via the mixin api; signed utxos always come from the mixin api, scanned from
// now - signedSince like mtg-signer does.
func (e *env) listUTXOs(assets []string, state string) (map[string][]*mixin.MultisigUTXO, error) {
	var (
		result map[string][]*mixin.MultisigUTXO
		err    error
	)

	switch {
	case state == mixin.UTXOStateSigned:
		result, err = listUTXOsFromAPI(e.ctx, e.client, e.cfg.Group, assets, state, time.Now().Add(-e.signedSince))
	case e.db != nil:
		result, err = listUnspentFromDB(e.ctx, e.db, e.cfg.Group, assets)
	default:
		result, err = listUTXOsFromAPI(e.ctx, e.client, e.cfg.Group, assets, state, time.Time{})
	}
	if err != nil {
		return nil, err
	}

	for _, list := range result {
		sort.Slice(list, func(i, j int) bool {
			return list[i].CreatedAt.Before(list[j].CreatedAt)
		})
	}

	return result, nil
}

// listUnspentFromDB reads unspent utxos from the outputs table of the mtg node. The table schemas
// supported are listed in detectOutputsSchema.
func listUnspentFromDB(ctx context.Context, db *sql.DB, group Group, assets []string) (map[string][]*mixin.MultisigUTXO, error) {
	schema, err := detectOutputsSchema(ctx, db)
	if err != nil {
		return nil, err
	}

	query := "SELECT " + schema.columns + " FROM outputs" +
		" WHERE " + schema.unspent + " AND asset_id IN (?" + strings.Repeat(",?", len(assets)-1) + ") ORDER BY id"
	args := make([]any, len(assets))
	for i, a := range assets {
		args[i] = a
	}

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query outputs: %w", err)
	}
	defer rows.Close()

	result := map[string][]*mixin.MultisigUTXO{}
	for rows.Next() {
		u, err := schema.scan(rows, group)
		if err != nil {
			return nil, err
		}

		// the state in the rings data json is the one when synced, the row is filtered as unspent
		u.State = mixin.UTXOStateUnspent
		result[u.AssetID] = append(result[u.AssetID], u)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read outputs: %w", err)
	}

	slog.Info("read unspent outputs from db", slog.Int("assets", len(result)))
	return result, nil
}

// outputsSchema tells how to read unspent utxos from an outputs table
type outputsSchema struct {
	columns string // selected columns, read by scan
	unspent string // where clause of unspent rows, without args
	scan    func(*sql.Rows, Group) (*mixin.MultisigUTXO, error)
}

// detectOutputsSchema tells the schema of the outputs table by its columns:
//   - leaf: transaction_hash, output_index & state columns
//   - swapnode (legacy, before the safe migration): transaction_hash, output_index & spent_by columns,
//     no state; spent_by is set once an output is assigned to a transfer
//   - rings: the raw utxo json in the data column, plus the state column
//
// leaf & swapnode have no members / threshold, they come from the group config; rings checks them
// against the group config.
func detectOutputsSchema(ctx context.Context, db *sql.DB) (*outputsSchema, error) {
	rows, err := db.QueryContext(ctx, "SELECT * FROM outputs LIMIT 0")
	if err != nil {
		return nil, fmt.Errorf("query outputs: %w", err)
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("read outputs columns: %w", err)
	}

	has := map[string]bool{}
	for _, c := range columns {
		has[c] = true
	}

	const (
		columnsList  = "trace_id, created_at, asset_id, amount, transaction_hash, output_index"
		stateUnspent = "state = '" + mixin.UTXOStateUnspent + "'"
	)

	switch {
	case has["transaction_hash"] && has["output_index"] && has["state"]:
		slog.Info("outputs table schema: leaf, unspent by state column")
		return &outputsSchema{columns: columnsList, unspent: stateUnspent, scan: scanOutputColumns}, nil
	case has["transaction_hash"] && has["output_index"] && has["spent_by"]:
		slog.Info("outputs table schema: swapnode, unspent by spent_by is null")
		return &outputsSchema{columns: columnsList, unspent: "spent_by IS NULL", scan: scanOutputColumns}, nil
	case has["data"] && has["state"]:
		slog.Info("outputs table schema: rings, utxo json in data column")
		return &outputsSchema{columns: "data", unspent: stateUnspent, scan: scanOutputData}, nil
	}

	return nil, fmt.Errorf("unknown outputs table, need transaction_hash & output_index with state or spent_by, or data & state columns, got %s", strings.Join(columns, ", "))
}

// scanOutputColumns scans a row of trace_id, created_at, asset_id, amount, transaction_hash, output_index
func scanOutputColumns(rows *sql.Rows, group Group) (*mixin.MultisigUTXO, error) {
	var (
		u            = mixin.MultisigUTXO{Members: group.Members, Threshold: group.Threshold}
		amount, hash string
	)

	if err := rows.Scan(&u.UTXOID, &u.CreatedAt, &u.AssetID, &amount, &hash, &u.OutputIndex); err != nil {
		return nil, fmt.Errorf("scan outputs: %w", err)
	}

	var err error
	if u.Amount, err = decimal.NewFromString(amount); err != nil {
		return nil, fmt.Errorf("output %s: invalid amount %q: %w", u.UTXOID, amount, err)
	}

	if u.TransactionHash, err = mixinnet.HashFromString(hash); err != nil {
		return nil, fmt.Errorf("output %s: invalid transaction_hash %q: %w", u.UTXOID, hash, err)
	}

	return &u, nil
}

// scanOutputData scans a row of the data column, the raw multisig utxo json
func scanOutputData(rows *sql.Rows, group Group) (*mixin.MultisigUTXO, error) {
	var data []byte
	if err := rows.Scan(&data); err != nil {
		return nil, fmt.Errorf("scan outputs: %w", err)
	}

	var u mixin.MultisigUTXO
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, fmt.Errorf("decode outputs data: %w", err)
	}

	if u.TransactionHash == (mixinnet.Hash{}) {
		return nil, fmt.Errorf("output %s: no transaction_hash in data", u.UTXOID)
	}

	if u.Threshold != group.Threshold || membersKey(u.Members) != membersKey(group.Members) {
		return nil, fmt.Errorf("output %s belongs to %d/%s, not the group", u.UTXOID, u.Threshold, strings.Join(u.Members, ","))
	}

	return &u, nil
}

// listUTXOsFromAPI scans legacy multisig outputs of the group in the given state via the mixin api,
// paged by updated_at asc from offset. The api has no asset filter, so every asset of the group is
// paged through and filtered here.
//
// With an offset the request matches mtg-signer (no state param, filtered locally). Without an offset
// the state param is required, otherwise the whole history would be paged through; on a large group
// that query can still exceed the 10s sdk timeout.
func listUTXOsFromAPI(ctx context.Context, client *mixin.Client, group Group, assets []string, state string, offset time.Time) (map[string][]*mixin.MultisigUTXO, error) {
	opt := mixin.ListMultisigOutputsOption{
		Members:   group.Members,
		Threshold: group.Threshold,
		Offset:    offset,
		Limit:     500,
	}

	if offset.IsZero() {
		opt.State = state
	}

	log := slog.With(slog.String("state", state))
	if !offset.IsZero() {
		log = log.With(slog.Time("since", offset))
	}
	log.Info("scan multisig outputs from network")

	var (
		seen   = map[string]bool{}
		result = map[string][]*mixin.MultisigUTXO{}
	)

	for {
		outputs, err := client.ListMultisigOutputs(ctx, opt)
		if err != nil {
			return nil, fmt.Errorf("ListMultisigOutputs: %w", err)
		}

		added := 0
		for _, output := range outputs {
			opt.Offset = output.UpdatedAt
			if seen[output.UTXOID] {
				continue
			}

			seen[output.UTXOID] = true
			added++

			if output.State == state && govalidator.IsIn(output.AssetID, assets...) {
				result[output.AssetID] = append(result[output.AssetID], output)
			}
		}

		slog.Info("scan multisig outputs", slog.String("state", state), slog.Time("offset", opt.Offset), slog.Int("count", len(outputs)), slog.Int("new", added))

		if len(outputs) < opt.Limit || added == 0 {
			break
		}
	}

	return result, nil
}

func sumAmount(utxos []*mixin.MultisigUTXO) decimal.Decimal {
	var total decimal.Decimal
	for _, u := range utxos {
		total = total.Add(u.Amount)
	}
	return total
}

// transfer builds a legacy tx spending utxos, sending amount to receiver and the change back to the group,
// then creates & signs the multisig request. The tx is broadcast only if the threshold is already reached;
// otherwise other members must sign the same request.
type txResult struct {
	Hash    string
	AssetID string
	Inputs  []*mixin.MultisigUTXO
	Request *mixin.MultisigRequest // after this node signed
	Sent    bool
}

// printTxResults prints the multisig txs created by sweep / transfer, with the request info
func printTxResults(e *env, results []*txResult) {
	for _, r := range results {
		state := "signed, waiting for other members"
		if r.Sent {
			state = "sent"
		}

		fmt.Println()
		w := newTable()
		fmt.Fprintf(w, "tx\t%s\n", r.Hash)
		fmt.Fprintf(w, "asset\t%s\n", r.AssetID)
		fmt.Fprintf(w, "inputs\t%d utxos, %s\n", len(r.Inputs), sumAmount(r.Inputs))
		printRequest(w, e, r.Request)
		fmt.Fprintf(w, "state\t%s\n", state)
		_ = w.Flush()
	}
}

// transfer returns a non-nil result once this node has signed the request, even if the broadcast fails after that.
func transfer(e *env, utxos []*mixin.MultisigUTXO, receiver *mixin.MixAddress, amount decimal.Decimal, memo string) (*txResult, error) {
	for _, u := range utxos {
		// NewLegacyTransactionBuilder panics if members order differs between utxos
		sort.Strings(u.Members)
	}

	b := mixin.NewLegacyTransactionBuilder(utxos)
	b.Memo = memo

	// MakeTransaction appends the change output to the inputs' group address
	tx, err := e.client.MakeTransaction(e.ctx, b, []*mixin.TransactionOutput{
		{Address: receiver, Amount: amount},
	})
	if err != nil {
		return nil, fmt.Errorf("MakeTransaction: %w", err)
	}

	hash, err := tx.TransactionHash()
	if err != nil {
		return nil, fmt.Errorf("hash tx: %w", err)
	}

	raw, err := tx.Dump()
	if err != nil {
		return nil, fmt.Errorf("dump tx: %w", err)
	}

	req, err := e.client.CreateMultisig(e.ctx, mixin.MultisigActionSign, raw)
	if err != nil {
		return nil, fmt.Errorf("CreateMultisig: %w", err)
	}

	log := slog.With(
		slog.String("tx", hash.String()),
		slog.String("asset_id", utxos[0].AssetID),
		slog.String("request_id", req.RequestID),
		slog.Int("inputs", len(utxos)),
		slog.String("amount", amount.String()),
		slog.String("change", b.TotalInputAmount().Sub(amount).String()),
	)

	if !govalidator.IsIn(e.client.ClientID, req.Signers...) {
		if req, err = e.client.SignMultisig(e.ctx, req.RequestID, e.cfg.Dapp.Pin); err != nil {
			return nil, fmt.Errorf("SignMultisig: %w", err)
		}
	}

	log.Info("multisig signed", slog.Int("signers", len(req.Signers)), slog.Int("threshold", int(req.Threshold)))

	result := &txResult{
		Hash:    hash.String(),
		AssetID: utxos[0].AssetID,
		Inputs:  utxos,
		Request: req,
	}

	if len(req.Signers) < int(req.Threshold) {
		return result, nil
	}

	if _, err := mixinnet.NewClient(mixinnet.DefaultLegacyConfig).SendRawTransaction(e.ctx, req.RawTransaction); err != nil {
		return result, fmt.Errorf("SendRawTransaction: %w", err)
	}

	result.Sent = true
	log.Info("SendRawTransaction")
	return result, nil
}
