// mtg-sweep manages legacy multisig UTXOs of an MTG group on the Mixin legacy network.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/fox-one/mixin-sdk-go/v2"
	"github.com/fox-one/mixin-sdk-go/v2/mixinnet"
	"github.com/go-sql-driver/mysql"
	"gopkg.in/yaml.v3"
)

// Config is the mtg-signer config (dapp & group, see ../../config.go) plus the sweep fields
type (
	Config struct {
		Dapp  Dapp  `yaml:"dapp"`
		Group Group `yaml:"group"`

		Assets   []string `yaml:"assets"`
		Receiver Group    `yaml:"receiver"`
		DB       DB       `yaml:"db"`
	}

	Dapp struct {
		ClientID        string `yaml:"client_id"`
		SessionID       string `yaml:"session_id"`
		PrivateKey      string `yaml:"private_key"`
		PinToken        string `yaml:"pin_token"`
		Pin             string `yaml:"pin"`
		PinSeed         string `yaml:"pin_seed"`
		PrivateKeySeed  string `yaml:"private_key_seed"`
		ServerPublicKey string `yaml:"server_public_key"`
	}

	// Group.sign_threshold of the mtg-signer config is not used here and ignored
	Group struct {
		Members   Members `yaml:"members"`
		Threshold uint8   `yaml:"threshold"`
	}

	// DB is optional, utxos are read from its outputs table instead of the mixin api if set
	DB struct {
		DSN string `yaml:"dsn"`
	}
)

// Members is a list of member ids, written as "- client_id: <uuid>" in yaml
type Members []string

func (m *Members) UnmarshalYAML(node *yaml.Node) error {
	var items []struct {
		ClientID string `yaml:"client_id"`
	}
	if err := node.Decode(&items); err != nil {
		return err
	}

	*m = make(Members, len(items))
	for i, item := range items {
		(*m)[i] = item.ClientID
	}
	return nil
}

const usage = `usage: mtg-sweep [--config config.yaml] <command> [flags]

commands:
  list      count & sum unspent / signed utxos of each asset
  sweep     transfer all unspent utxos of each asset to receiver
  transfer  transfer a given amount of one asset to receiver
  signed    list signed (pending) txs with their transfer info
  cancel    unlock signed multisig requests, utxos go back to unspent

--config can also be given after the command, default config.yaml.
run "mtg-sweep <command> -h" for flags
`

// configPath is set by the global --config flag, and is the default of each command's --config
var configPath = "config.yaml"

func main() {
	global := flag.NewFlagSet("mtg-sweep", flag.ExitOnError)
	global.StringVar(&configPath, "config", configPath, "config file path")
	global.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	_ = global.Parse(os.Args[1:])

	if global.NArg() < 1 {
		global.Usage()
		os.Exit(2)
	}

	commands := map[string]func([]string) error{
		"list":     runList,
		"sweep":    runSweep,
		"transfer": runTransfer,
		"signed":   runSigned,
		"cancel":   runCancel,
	}

	name := global.Arg(0)
	cmd, ok := commands[name]
	if !ok {
		global.Usage()
		os.Exit(2)
	}

	if err := cmd(global.Args()[1:]); err != nil {
		slog.Error("mtg-sweep "+name+" failed", slog.Any("err", err))
		os.Exit(1)
	}
}

type env struct {
	cfg    *Config
	client *mixin.Client
	db     *sql.DB // nil if not configured
	ctx    context.Context

	// signed utxos are scanned from now - signedSince, set by list / cancel
	signedSince time.Duration
}

// setup parses flags, loads config and inits the mixin client.
// The returned stop func must be called to release the signal handler.
func setup(fs *flag.FlagSet, args []string) (*env, func(), error) {
	configPath := fs.String("config", configPath, "config file path")
	_ = fs.Parse(args)

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}

	client, err := mixin.NewFromKeystore(&mixin.Keystore{
		ClientID:          cfg.Dapp.ClientID,
		SessionID:         cfg.Dapp.SessionID,
		PrivateKey:        cfg.Dapp.PrivateKey,
		PinToken:          cfg.Dapp.PinToken,
		ServerPublicKey:   cfg.Dapp.ServerPublicKey,
		SessionPrivateKey: cfg.Dapp.PrivateKeySeed,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init mixin client: %w", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	e := &env{cfg: cfg, client: client, ctx: ctx}
	stop := func() {
		cancel()
		if e.db != nil {
			_ = e.db.Close()
		}
	}

	if cfg.DB.DSN != "" {
		dsn, err := mysql.ParseDSN(cfg.DB.DSN)
		if err != nil {
			stop()
			return nil, nil, fmt.Errorf("invalid db dsn: %w", err)
		}

		// created_at is scanned into time.Time
		dsn.ParseTime = true

		if e.db, err = sql.Open("mysql", dsn.FormatDSN()); err == nil {
			err = e.db.PingContext(ctx)
		}
		if err != nil {
			stop()
			return nil, nil, fmt.Errorf("connect db: %w", err)
		}

		// log addr & db name only, the dsn contains the password
		slog.Info("utxo source: unspent from db, signed from network",
			slog.String("addr", dsn.Addr), slog.String("db", dsn.DBName), slog.String("table", "outputs"))
	} else {
		slog.Info("utxo source: network", slog.String("api", "mixin legacy multisig outputs"))
	}

	return e, stop, nil
}

// checkSigner must pass before creating any multisig request:
// SignMultisig / UnlockMultisig panic on missing pin_token or malformed pin.
func (e *env) checkSigner() error {
	if !govalidator.IsIn(e.client.ClientID, e.cfg.Group.Members...) {
		return fmt.Errorf("client %s is not a member of group", e.client.ClientID)
	}

	if e.cfg.Dapp.PinToken == "" && e.cfg.Dapp.ServerPublicKey == "" {
		return errors.New("pin_token or server_public_key is required")
	}

	if err := mixin.ValidatePinPattern(e.cfg.Dapp.Pin); err != nil {
		return fmt.Errorf("invalid pin or pin_seed: %w", err)
	}

	return nil
}

func (e *env) receiver() (*mixin.MixAddress, error) {
	g := e.cfg.Receiver
	if len(g.Members) == 0 {
		return nil, errors.New("receiver is not configured")
	}

	if g.Threshold == e.cfg.Group.Threshold && strings.Join(g.Members, ",") == strings.Join(e.cfg.Group.Members, ",") {
		return nil, errors.New("receiver is the same as group")
	}

	return mixin.NewMixAddress(g.Members, g.Threshold)
}

func loadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cfg Config
	if err := yaml.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, err
	}

	if cfg.Dapp.PinSeed != "" {
		key, err := mixinnet.KeyFromSeed(cfg.Dapp.PinSeed)
		if err != nil {
			return nil, fmt.Errorf("invalid pin_seed: %w", err)
		}
		cfg.Dapp.Pin = key.String()
	}

	if len(cfg.Assets) == 0 {
		return nil, errors.New("assets is empty")
	}

	seen := map[string]bool{}
	for i, id := range cfg.Assets {
		id = normalizeUUID(id)
		if !govalidator.IsUUID(id) {
			return nil, fmt.Errorf("invalid asset id: %q", cfg.Assets[i])
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate asset id: %s", id)
		}
		seen[id] = true
		cfg.Assets[i] = id
	}

	if err := normalizeGroup(&cfg.Group); err != nil {
		return nil, fmt.Errorf("invalid group: %w", err)
	}

	// receiver is only required by sweep & transfer
	if len(cfg.Receiver.Members) > 0 {
		if err := normalizeGroup(&cfg.Receiver); err != nil {
			return nil, fmt.Errorf("invalid receiver: %w", err)
		}
	}

	return &cfg, nil
}

func normalizeUUID(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// normalizeGroup lowercases & sorts members, since members hash is computed on the raw strings
func normalizeGroup(g *Group) error {
	seen := map[string]bool{}
	for i, m := range g.Members {
		m = normalizeUUID(m)
		if !govalidator.IsUUID(m) {
			return fmt.Errorf("invalid member %q", g.Members[i])
		}
		if seen[m] {
			return fmt.Errorf("duplicate member %s", m)
		}
		seen[m] = true
		g.Members[i] = m
	}

	if len(g.Members) == 0 || g.Threshold < 1 || int(g.Threshold) > len(g.Members) {
		return fmt.Errorf("%d members, threshold %d", len(g.Members), g.Threshold)
	}

	sort.Strings(g.Members)
	return nil
}
