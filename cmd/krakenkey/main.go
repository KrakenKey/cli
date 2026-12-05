package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	flag "github.com/spf13/pflag"

	"github.com/krakenkey/cli/internal/account"
	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/auth"
	"github.com/krakenkey/cli/internal/cert"
	"github.com/krakenkey/cli/internal/config"
	"github.com/krakenkey/cli/internal/csr"
	"github.com/krakenkey/cli/internal/domain"
	"github.com/krakenkey/cli/internal/endpoint"
	"github.com/krakenkey/cli/internal/output"
)

// version is injected at build time via -ldflags.
var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	args := os.Args[1:]

	// Handle bare version/help before flag parsing.
	if len(args) == 0 {
		printUsage()
		return 0
	}
	if args[0] == "version" {
		fmt.Printf("krakenkey-cli %s\n", version)
		return 0
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printUsage()
		return 0
	}

	// Global flags.
	globalFS := flag.NewFlagSet("krakenkey", flag.ContinueOnError)
	globalFS.SetOutput(os.Stderr)
	globalFS.SetInterspersed(false)
	var (
		apiURL    string
		apiKey    string
		outputFmt string
		noColor   bool
		verbose   bool
	)
	globalFS.StringVar(&apiURL, "api-url", "", "API base URL (env: KK_API_URL)")
	globalFS.StringVar(&apiKey, "api-key", "", "API key (env: KK_API_KEY)")
	globalFS.StringVar(&outputFmt, "output", "", "Output format: text or json (env: KK_OUTPUT)")
	globalFS.BoolVar(&noColor, "no-color", false, "Disable colored output")
	globalFS.BoolVar(&verbose, "verbose", false, "Enable verbose logging")
	globalFS.Bool("version", false, "Print version and exit")

	if err := globalFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	// --version flag.
	if versionFlag, _ := globalFS.GetBool("version"); versionFlag {
		fmt.Printf("krakenkey-cli %s\n", version)
		return 0
	}

	remaining := globalFS.Args()
	if len(remaining) == 0 {
		printUsage()
		return 0
	}

	// Load configuration.
	cfg, err := config.Load(config.Flags{
		APIURL:  apiURL,
		APIKey:  apiKey,
		Output:  outputFmt,
		NoColor: noColor,
		Verbose: verbose,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: load config: %s\n", err)
		return 5
	}

	printer := output.New(cfg.Output, noColor)
	client := api.NewClient(cfg.APIURL, cfg.APIKey, version, runtime.GOOS, runtime.GOARCH)
	ctx := context.Background()

	cmd := remaining[0]
	subArgs := remaining[1:]

	var cmdErr error
	switch cmd {
	case "auth":
		cmdErr = runAuth(ctx, client, printer, cfg, subArgs)
	case "domain":
		cmdErr = runDomain(ctx, client, printer, subArgs)
	case "account":
		cmdErr = runAccount(ctx, client, printer, subArgs)
	case "cert":
		cmdErr = runCert(ctx, client, printer, cfg, subArgs)
	case "endpoint":
		cmdErr = runEndpoint(ctx, client, printer, subArgs)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q — run 'krakenkey help'\n", cmd)
		return 1
	}

	return exitCode(printer, cmdErr)
}

// exitCode prints the error and returns the appropriate exit code.
func exitCode(printer *output.Printer, err error) int {
	// A subcommand's --help returns pflag.ErrHelp after printing usage; that
	// is a successful run, not an error.
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	printer.Error("%s", err)
	switch err.(type) {
	case *api.ErrAuth:
		return 2
	case *api.ErrNotFound:
		return 3
	case *api.ErrRateLimit:
		return 4
	case *api.ErrConfig:
		return 5
	default:
		return 1
	}
}

// parseNoFlags parses the arguments of a subcommand that takes no flags, so
// --help prints its usage (and exits 0 through exitCode) and an unknown flag
// is an error instead of being ignored.
func parseNoFlags(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintf(os.Stderr, "Usage: krakenkey %s\n", name) }
	return fs.Parse(args)
}

// requireAPIKey ensures cfg.APIKey is set, returning an ErrConfig if not.
func requireAPIKey(cfg *config.Config) error {
	if cfg.APIKey == "" {
		return &api.ErrConfig{Message: "not logged in — run 'krakenkey auth login' or set KK_API_KEY"}
	}
	return nil
}

// mustInt parses s as an int, printing usage and exiting on failure.
func mustInt(fs *flag.FlagSet, s, name string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s must be an integer, got %q\n", name, s)
		fs.Usage()
		return 0, false
	}
	return n, true
}

// stringsFlag accumulates repeated flag values (e.g. --san a --san b).
type stringsFlag []string

func (f *stringsFlag) String() string     { return strings.Join(*f, ",") }
func (f *stringsFlag) Set(v string) error { *f = append(*f, v); return nil }
func (f *stringsFlag) Type() string       { return "value" }

// triBoolFlag is a *bool flag that is nil when not specified.
type triBoolFlag struct{ val *bool }

func (f *triBoolFlag) String() string {
	if f.val == nil {
		return ""
	}
	return strconv.FormatBool(*f.val)
}
func (f *triBoolFlag) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	f.val = &b
	return nil
}
func (f *triBoolFlag) IsBoolFlag() bool { return true }
func (f *triBoolFlag) Type() string     { return "bool" }

// addTriBoolFlag registers f on fs. pflag ignores IsBoolFlag, so NoOptDefVal
// is what makes a bare --name mean true; the value must be given as
// --name=false (a separate argument is not consumed).
func addTriBoolFlag(fs *flag.FlagSet, f *triBoolFlag, name, usage string) {
	fs.Var(f, name, usage)
	fs.Lookup(name).NoOptDefVal = "true"
}

// ── auth ─────────────────────────────────────────────────────────────────────

func runAuth(ctx context.Context, client *api.Client, printer *output.Printer, cfg *config.Config, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(authUsage)
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "login":
		fs := flag.NewFlagSet("auth login", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			key       string
			web       bool
			noBrowser bool
		)
		fs.StringVar(&key, "api-key", "", "API key to save")
		fs.BoolVar(&web, "web", false, "Sign in through the dashboard in a browser instead of pasting a key")
		fs.BoolVar(&noBrowser, "no-browser", false, "With --web, print the link without trying to open a browser")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey auth login [--api-key <key> | --web [--no-browser]]\n")
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if web {
			if key != "" {
				return &api.ErrConfig{Message: "use either --api-key or --web, not both"}
			}
			anon := api.NewClient(cfg.APIURL, "", version, runtime.GOOS, runtime.GOARCH)
			tok, err := auth.RunWebLogin(ctx, anon, auth.WebLoginOptions{OpenBrowser: !noBrowser})
			if err != nil {
				return err
			}
			webClient := api.NewClient(cfg.APIURL, tok.APIKey, version, runtime.GOOS, runtime.GOARCH)
			if err := auth.RunLogin(ctx, webClient, printer, tok.APIKey); err != nil {
				return err
			}
			printer.JSON(map[string]string{"keyId": tok.ID, "keyName": tok.Name})
			printer.Info("Created API key %q; revoke it under API Keys in the dashboard", tok.Name)
			return nil
		}
		if key == "" {
			fmt.Fprint(os.Stderr, "Enter API key: ")
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				key = strings.TrimSpace(scanner.Text())
			}
		}
		if key == "" {
			return &api.ErrConfig{Message: "API key cannot be empty"}
		}
		// Create a client with the key under test.
		tempClient := api.NewClient(cfg.APIURL, key, version, runtime.GOOS, runtime.GOARCH)
		return auth.RunLogin(ctx, tempClient, printer, key)

	case "logout":
		if err := parseNoFlags("auth logout", subArgs); err != nil {
			return err
		}
		return auth.RunLogout(printer)

	case "status":
		if err := parseNoFlags("auth status", subArgs); err != nil {
			return err
		}
		if err := requireAPIKey(cfg); err != nil {
			return err
		}
		return auth.RunStatus(ctx, client, printer)

	case "keys":
		return runAuthKeys(ctx, client, printer, subArgs)

	default:
		return fmt.Errorf("unknown auth subcommand %q — run 'krakenkey auth --help'", sub)
	}
}

func runAuthKeys(ctx context.Context, client *api.Client, printer *output.Printer, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print("Usage: krakenkey auth keys <list|create|delete> [flags]\n")
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		if err := parseNoFlags("auth keys list", subArgs); err != nil {
			return err
		}
		return auth.RunKeysList(ctx, client, printer)

	case "create":
		fs := flag.NewFlagSet("auth keys create", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var name, expiresAt string
		fs.StringVar(&name, "name", "", "Name for the API key (required)")
		fs.StringVar(&expiresAt, "expires-at", "", "Expiry date in ISO 8601 format (optional)")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey auth keys create --name <name> [--expires-at <date>]\n")
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if name == "" {
			return &api.ErrConfig{Message: "--name is required"}
		}
		var exp *string
		if expiresAt != "" {
			exp = &expiresAt
		}
		return auth.RunKeysCreate(ctx, client, printer, name, exp)

	case "delete":
		fs := flag.NewFlagSet("auth keys delete", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey auth keys delete <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "API key ID is required"}
		}
		return auth.RunKeysDelete(ctx, client, printer, fs.Arg(0))

	default:
		return fmt.Errorf("unknown keys subcommand %q", sub)
	}
}

// ── domain ───────────────────────────────────────────────────────────────────

func runDomain(ctx context.Context, client *api.Client, printer *output.Printer, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(domainUsage)
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "add":
		fs := flag.NewFlagSet("domain add", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey domain add <hostname>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "hostname is required"}
		}
		return domain.RunAdd(ctx, client, printer, fs.Arg(0))

	case "list":
		if err := parseNoFlags("domain list", subArgs); err != nil {
			return err
		}
		return domain.RunList(ctx, client, printer)

	case "show":
		fs := flag.NewFlagSet("domain show", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey domain show <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "domain ID is required"}
		}
		return domain.RunShow(ctx, client, printer, fs.Arg(0))

	case "verify":
		fs := flag.NewFlagSet("domain verify", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey domain verify <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "domain ID is required"}
		}
		return domain.RunVerify(ctx, client, printer, fs.Arg(0))

	case "check":
		fs := flag.NewFlagSet("domain check", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			resolver     string
			wait         bool
			pollInterval = 30 * time.Second
			pollTimeout  = 15 * time.Minute
		)
		fs.StringVar(&resolver, "resolver", "", "DNS server to query, e.g. 1.1.1.1 (default: system resolver)")
		fs.BoolVar(&wait, "wait", false, "Wait until every record is in place")
		fs.DurationVar(&pollInterval, "poll-interval", pollInterval, "How often to re-check")
		fs.DurationVar(&pollTimeout, "poll-timeout", pollTimeout, "Maximum time to wait")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey domain check <name> [<name>...] [--resolver ip] [--wait]\n")
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "at least one certificate name is required"}
		}
		return domain.RunCheck(ctx, client, printer, domain.CheckOptions{
			Names:        fs.Args(),
			Resolver:     domain.NewResolver(resolver),
			Wait:         wait,
			PollInterval: pollInterval,
			PollTimeout:  pollTimeout,
		})

	case "delete":
		fs := flag.NewFlagSet("domain delete", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey domain delete <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "domain ID is required"}
		}
		return domain.RunDelete(ctx, client, printer, fs.Arg(0))

	default:
		return fmt.Errorf("unknown domain subcommand %q — run 'krakenkey domain --help'", sub)
	}
}

// ── account ──────────────────────────────────────────────────────────────────

func runAccount(ctx context.Context, client *api.Client, printer *output.Printer, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(accountUsage)
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "show":
		if err := parseNoFlags("account show", subArgs); err != nil {
			return err
		}
		return account.RunShow(ctx, client, printer)
	case "plan":
		if err := parseNoFlags("account plan", subArgs); err != nil {
			return err
		}
		return account.RunPlan(ctx, client, printer)
	default:
		return fmt.Errorf("unknown account subcommand %q — run 'krakenkey account --help'", sub)
	}
}

// ── cert ─────────────────────────────────────────────────────────────────────

func runCert(ctx context.Context, client *api.Client, printer *output.Printer, cfg *config.Config, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(certUsage)
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		fs := flag.NewFlagSet("cert list", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var status string
		fs.StringVar(&status, "status", "", "Filter by status (pending|issuing|issued|failed|renewing|revoking|revoked)")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		return cert.RunList(ctx, client, printer, status)

	case "show":
		fs := flag.NewFlagSet("cert show", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		return cert.RunShow(ctx, client, printer, id)

	case "download":
		fs := flag.NewFlagSet("cert download", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var outPath, format string
		fs.StringVar(&outPath, "out", "", "Output file path (default: ./<cn>.crt)")
		fs.StringVar(&format, "format", "cert", "PEM format: cert (leaf only), chain (intermediates), fullchain (leaf + intermediates)")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		return cert.RunDownload(ctx, client, printer, id, outPath, format)

	case "issue":
		fs := flag.NewFlagSet("cert issue", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			domainFlag   string
			sans         stringsFlag
			keyType      string
			org, ou      string
			locality     string
			state        string
			country      string
			keyOut       string
			csrOut       string
			out          string
			chainOut     string
			fullchainOut string
			autoRenew    triBoolFlag
			wait         bool
			pollInterval = 15 * time.Second
			pollTimeout  = 10 * time.Minute
		)
		fs.StringVar(&domainFlag, "domain", "", "Primary domain (CN) for the certificate (required)")
		fs.Var(&sans, "san", "Additional SAN (repeat for multiple)")
		fs.StringVar(&keyType, "key-type", csr.DefaultKeyType, "Key type: "+strings.Join(csr.KeyTypes, ", "))
		fs.StringVar(&org, "org", "", "Organization (O)")
		fs.StringVar(&ou, "ou", "", "Organizational unit (OU)")
		fs.StringVar(&locality, "locality", "", "Locality (L)")
		fs.StringVar(&state, "state", "", "State or province (ST)")
		fs.StringVar(&country, "country", "", "Country code (C, e.g. US)")
		fs.StringVar(&keyOut, "key-out", "", "Private key output path (default: ./<domain>.key)")
		fs.StringVar(&csrOut, "csr-out", "", "CSR output path (default: ./<domain>.csr)")
		fs.StringVar(&out, "out", "", "Certificate output path (default: ./<domain>.crt)")
		fs.StringVar(&chainOut, "chain-out", "", "Chain output path (default: ./<domain>.chain.crt)")
		fs.StringVar(&fullchainOut, "fullchain-out", "", "Full chain output path (default: ./<domain>.fullchain.crt)")
		addTriBoolFlag(fs, &autoRenew, "auto-renew", "Enable or disable automatic renewal (default: on; use --auto-renew=false to turn it off)")
		fs.BoolVar(&wait, "wait", false, "Wait for issuance to complete")
		fs.DurationVar(&pollInterval, "poll-interval", pollInterval, "How often to poll for status")
		fs.DurationVar(&pollTimeout, "poll-timeout", pollTimeout, "Maximum time to wait")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey cert issue --domain <domain> [flags]\n")
			fs.PrintDefaults()
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if domainFlag == "" {
			return &api.ErrConfig{Message: "--domain is required"}
		}
		return cert.RunIssue(ctx, client, printer, cert.IssueOptions{
			Domain:       domainFlag,
			SANs:         []string(sans),
			KeyType:      keyType,
			Org:          org,
			OU:           ou,
			Locality:     locality,
			State:        state,
			Country:      country,
			KeyOut:       keyOut,
			CSROut:       csrOut,
			Out:          out,
			ChainOut:     chainOut,
			FullchainOut: fullchainOut,
			AutoRenew:    autoRenew.val,
			Wait:         wait,
			PollInterval: pollInterval,
			PollTimeout:  pollTimeout,
		})

	case "submit":
		fs := flag.NewFlagSet("cert submit", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			csrPath      string
			out          string
			chainOut     string
			fullchainOut string
			autoRenew    triBoolFlag
			wait         bool
			pollInterval = 15 * time.Second
			pollTimeout  = 10 * time.Minute
		)
		fs.StringVar(&csrPath, "csr", "", "Path to CSR PEM file (required)")
		fs.StringVar(&out, "out", "", "Certificate output path (default: ./<cn>.crt)")
		fs.StringVar(&chainOut, "chain-out", "", "Chain output path (default: ./<cn>.chain.crt)")
		fs.StringVar(&fullchainOut, "fullchain-out", "", "Full chain output path (default: ./<cn>.fullchain.crt)")
		addTriBoolFlag(fs, &autoRenew, "auto-renew", "Enable or disable automatic renewal (default: on; use --auto-renew=false to turn it off)")
		fs.BoolVar(&wait, "wait", false, "Wait for issuance to complete")
		fs.DurationVar(&pollInterval, "poll-interval", pollInterval, "How often to poll for status")
		fs.DurationVar(&pollTimeout, "poll-timeout", pollTimeout, "Maximum time to wait")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey cert submit --csr <path> [flags]\n")
			fs.PrintDefaults()
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if csrPath == "" {
			return &api.ErrConfig{Message: "--csr is required"}
		}
		return cert.RunSubmit(ctx, client, printer, cert.SubmitOptions{
			CSRPath:      csrPath,
			Out:          out,
			ChainOut:     chainOut,
			FullchainOut: fullchainOut,
			AutoRenew:    autoRenew.val,
			Wait:         wait,
			PollInterval: pollInterval,
			PollTimeout:  pollTimeout,
		})

	case "renew":
		fs := flag.NewFlagSet("cert renew", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			out          string
			chainOut     string
			fullchainOut string
			ifDue        bool
			newKey       bool
			keyType      string
			keyOut       string
			csrOut       string
			wait         bool
			pollInterval = 15 * time.Second
			pollTimeout  = 10 * time.Minute
		)
		fs.BoolVar(&ifDue, "if-due", false, "Only renew if the certificate is inside the plan's renewal window and not already renewing; otherwise exit 0 (safe for cron/systemd timers). With --wait, a renewal already running is waited for")
		fs.BoolVar(&newKey, "new-key", false, "Renew with a newly generated private key instead of the current one; the key is installed at --key-out together with the renewed certificate once the renewal succeeded. Requires --wait")
		fs.StringVar(&keyType, "key-type", csr.DefaultKeyType, "Key type for --new-key: "+strings.Join(csr.KeyTypes, ", "))
		fs.StringVar(&keyOut, "key-out", "", "Private key path for --new-key; the new key replaces the key there (default: ./<cn>.key)")
		fs.StringVar(&csrOut, "csr-out", "", "CSR output path for --new-key (default: ./<cn>.csr)")
		fs.StringVar(&out, "out", "", "Certificate output path, used with --wait (default: ./<cn>.crt)")
		fs.StringVar(&chainOut, "chain-out", "", "Chain output path, used with --wait (default: ./<cn>.chain.crt)")
		fs.StringVar(&fullchainOut, "fullchain-out", "", "Full chain output path, used with --wait (default: ./<cn>.fullchain.crt)")
		fs.BoolVar(&wait, "wait", false, "Wait for renewal to complete and save the renewed certificate")
		fs.DurationVar(&pollInterval, "poll-interval", pollInterval, "How often to poll for status")
		fs.DurationVar(&pollTimeout, "poll-timeout", pollTimeout, "Maximum time to wait")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey cert renew <id> [--if-due] [--wait] [--new-key [--key-type <type>] [--key-out <path>]] [flags]\n")
			fs.PrintDefaults()
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		if !newKey {
			for _, name := range []string{"key-type", "key-out", "csr-out"} {
				if fs.Changed(name) {
					return &api.ErrConfig{Message: "--" + name + " is only used with --new-key"}
				}
			}
		} else {
			if !wait {
				return &api.ErrConfig{Message: "--new-key needs --wait: the new key is installed only once the renewed certificate is ready"}
			}
			if !csr.ValidKeyType(keyType) {
				return &api.ErrConfig{Message: csr.UnsupportedKeyTypeError(keyType).Error()}
			}
		}
		return cert.RunRenew(ctx, client, printer, id, cert.RenewOptions{
			Out:          out,
			ChainOut:     chainOut,
			FullchainOut: fullchainOut,
			IfDue:        ifDue,
			NewKey:       newKey,
			KeyType:      keyType,
			KeyOut:       keyOut,
			CSROut:       csrOut,
			Wait:         wait,
			PollInterval: pollInterval,
			PollTimeout:  pollTimeout,
		})

	case "revoke":
		fs := flag.NewFlagSet("cert revoke", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var reasonFlag int
		fs.IntVar(&reasonFlag, "reason", -1, "RFC 5280 revocation reason code (optional, 0–10)")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		var reason *int
		if reasonFlag >= 0 {
			r := reasonFlag
			reason = &r
		}
		return cert.RunRevoke(ctx, client, printer, id, reason)

	case "retry":
		fs := flag.NewFlagSet("cert retry", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			out          string
			chainOut     string
			fullchainOut string
			wait         bool
			pollInterval = 15 * time.Second
			pollTimeout  = 10 * time.Minute
		)
		fs.StringVar(&out, "out", "", "Certificate output path, used with --wait (default: ./<cn>.crt)")
		fs.StringVar(&chainOut, "chain-out", "", "Chain output path, used with --wait (default: ./<cn>.chain.crt)")
		fs.StringVar(&fullchainOut, "fullchain-out", "", "Full chain output path, used with --wait (default: ./<cn>.fullchain.crt)")
		fs.BoolVar(&wait, "wait", false, "Wait for issuance or renewal to complete and save the certificate")
		fs.DurationVar(&pollInterval, "poll-interval", pollInterval, "How often to poll for status")
		fs.DurationVar(&pollTimeout, "poll-timeout", pollTimeout, "Maximum time to wait")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey cert retry <id> [--wait] [flags]\n")
			fs.PrintDefaults()
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		return cert.RunRetry(ctx, client, printer, id, cert.RetryOptions{
			Out:          out,
			ChainOut:     chainOut,
			FullchainOut: fullchainOut,
			Wait:         wait,
			PollInterval: pollInterval,
			PollTimeout:  pollTimeout,
		})

	case "delete":
		fs := flag.NewFlagSet("cert delete", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		return cert.RunDelete(ctx, client, printer, id)

	case "update":
		fs := flag.NewFlagSet("cert update", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var autoRenewFlag triBoolFlag
		addTriBoolFlag(fs, &autoRenewFlag, "auto-renew", "Enable or disable auto-renewal (use --auto-renew=true or --auto-renew=false)")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey cert update <id> [--auto-renew=true|false]\n")
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "certificate ID is required"}
		}
		id, ok := mustInt(fs, fs.Arg(0), "certificate ID")
		if !ok {
			return &api.ErrConfig{Message: "certificate ID must be an integer"}
		}
		return cert.RunUpdate(ctx, client, printer, id, autoRenewFlag.val)

	default:
		return fmt.Errorf("unknown cert subcommand %q — run 'krakenkey cert --help'", sub)
	}
}

// ── endpoint ──────────────────────────────────────────────────────────────────

func runEndpoint(ctx context.Context, client *api.Client, printer *output.Printer, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(endpointUsage)
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "add":
		fs := flag.NewFlagSet("endpoint add", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var (
			port      int
			sniFlag   string
			labelFlag string
			probes    stringsFlag
		)
		fs.IntVar(&port, "port", 443, "Port to monitor (default: 443)")
		fs.StringVar(&sniFlag, "sni", "", "SNI override (optional)")
		fs.StringVar(&labelFlag, "label", "", "Label (optional)")
		fs.Var(&probes, "probe", "Connected probe ID to assign (repeat for multiple)")
		fs.Usage = func() {
			fmt.Fprint(os.Stderr, "Usage: krakenkey endpoint add <host> [--port 443] [--sni host] [--label name] [--probe id]\n")
		}
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "hostname is required"}
		}
		var sni, label *string
		if sniFlag != "" {
			sni = &sniFlag
		}
		if labelFlag != "" {
			label = &labelFlag
		}
		return endpoint.RunAdd(ctx, client, printer, fs.Arg(0), port, sni, label, []string(probes))

	case "probes":
		if err := parseNoFlags("endpoint probes", subArgs); err != nil {
			return err
		}
		return endpoint.RunListProbes(ctx, client, printer)

	case "list":
		if err := parseNoFlags("endpoint list", subArgs); err != nil {
			return err
		}
		return endpoint.RunList(ctx, client, printer)

	case "show":
		fs := flag.NewFlagSet("endpoint show", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey endpoint show <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "endpoint ID is required"}
		}
		return endpoint.RunShow(ctx, client, printer, fs.Arg(0))

	case "enable":
		fs := flag.NewFlagSet("endpoint enable", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey endpoint enable <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "endpoint ID is required"}
		}
		return endpoint.RunEnable(ctx, client, printer, fs.Arg(0))

	case "disable":
		fs := flag.NewFlagSet("endpoint disable", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey endpoint disable <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "endpoint ID is required"}
		}
		return endpoint.RunDisable(ctx, client, printer, fs.Arg(0))

	case "delete":
		fs := flag.NewFlagSet("endpoint delete", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey endpoint delete <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "endpoint ID is required"}
		}
		return endpoint.RunDelete(ctx, client, printer, fs.Arg(0))

	case "scan":
		fs := flag.NewFlagSet("endpoint scan", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: krakenkey endpoint scan <id>\n") }
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return &api.ErrConfig{Message: "endpoint ID is required"}
		}
		return endpoint.RunScan(ctx, client, printer, fs.Arg(0))

	case "region":
		return runEndpointRegion(ctx, client, printer, subArgs)

	case "probe":
		return runEndpointProbe(ctx, client, printer, subArgs)

	default:
		return fmt.Errorf("unknown endpoint subcommand %q — run 'krakenkey endpoint --help'", sub)
	}
}

func runEndpointRegion(ctx context.Context, client *api.Client, printer *output.Printer, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print("Usage: krakenkey endpoint region <add|remove> <endpoint-id> <region>\n")
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "add":
		if len(subArgs) < 2 {
			return &api.ErrConfig{Message: "endpoint ID and region are required"}
		}
		return endpoint.RunAddRegion(ctx, client, printer, subArgs[0], subArgs[1])

	case "remove":
		if len(subArgs) < 2 {
			return &api.ErrConfig{Message: "endpoint ID and region are required"}
		}
		return endpoint.RunRemoveRegion(ctx, client, printer, subArgs[0], subArgs[1])

	default:
		return fmt.Errorf("unknown region subcommand %q — use 'add' or 'remove'", sub)
	}
}

func runEndpointProbe(ctx context.Context, client *api.Client, printer *output.Printer, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print("Usage: krakenkey endpoint probe <add|remove> <endpoint-id> <probe-id>\n")
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "add":
		if len(subArgs) < 2 {
			return &api.ErrConfig{Message: "endpoint ID and probe ID are required"}
		}
		return endpoint.RunAssignProbe(ctx, client, printer, subArgs[0], subArgs[1])

	case "remove":
		if len(subArgs) < 2 {
			return &api.ErrConfig{Message: "endpoint ID and probe ID are required"}
		}
		return endpoint.RunUnassignProbe(ctx, client, printer, subArgs[0], subArgs[1])

	default:
		return fmt.Errorf("unknown probe subcommand %q — use 'add' or 'remove'", sub)
	}
}

// ── usage strings ─────────────────────────────────────────────────────────────

func printUsage() {
	fmt.Print(`krakenkey-cli — TLS certificate management from your terminal

Usage:
  krakenkey [global flags] <command> [subcommand] [flags]

Commands:
  auth        Manage authentication and API keys
  cert        Certificate lifecycle management
  domain      Domain registration and verification
  endpoint    Endpoint monitoring management
  account     Account and subscription info
  version     Print version and exit

Global Flags:
  --api-url string    API base URL (env: KK_API_URL, default: https://api.krakenkey.io)
  --api-key string    API key (env: KK_API_KEY)
  --output string     Output format: text, json (env: KK_OUTPUT, default: text)
  --no-color          Disable colored output
  --verbose           Enable verbose logging
  --version           Print version and exit

Run 'krakenkey <command> --help' for command-specific help.
`)
}

const authUsage = `Manage authentication and API keys.

Usage:
  krakenkey auth <subcommand> [flags]

Subcommands:
  login             Save an API key to the config file (--web: approve in a browser)
  logout            Remove the stored API key
  status            Show current user and resource counts
  keys list         List API keys
  keys create       Create a new API key (needs a dashboard session)
  keys delete       Delete an API key (needs a dashboard session)

The API refuses keys create and keys delete when called with an API key,
which is all the CLI has. To get a key, run auth login --web and approve it
in the dashboard. To revoke one, use API Keys in the dashboard.

Examples:
  krakenkey auth login --web
  krakenkey auth login --api-key kk_...
  krakenkey auth status
  krakenkey auth keys list
`

const domainUsage = `Register and verify domains.

Usage:
  krakenkey domain <subcommand> [flags]

Subcommands:
  add <hostname>      Register a domain and print the DNS records it needs
  list                List all registered domains
  show <id>           Show domain details
  check <name>...     Check the TXT and _acme-challenge CNAME records for certificate names
  verify <id>         Trigger DNS TXT verification
  delete <id>         Delete a domain

Examples:
  krakenkey domain add example.com
  krakenkey domain check example.com www.example.com --wait
  krakenkey domain verify <id>
`

const accountUsage = `View account and subscription info.

Usage:
  krakenkey account <subcommand>

Subcommands:
  show    Show profile details
  plan    Show subscription and billing info
`

const certUsage = `Certificate lifecycle management.

Usage:
  krakenkey cert <subcommand> [flags]

Subcommands:
  issue     Generate a key + CSR locally, submit, and optionally wait
  submit    Submit an existing CSR file
  list      List certificates
  show      Show certificate details
  download  Download the certificate PEM
  renew     Trigger manual renewal (--wait saves the renewed cert, --new-key moves it to a new key)
  revoke    Revoke a certificate
  retry     Retry a failed issuance or renewal (--wait saves the cert)
  update    Update certificate settings
  delete    Delete a certificate

Examples:
  krakenkey cert issue --domain example.com --wait
  krakenkey cert submit --csr ./example.csr --wait
  krakenkey cert list --status issued
  krakenkey cert download 42 --out ./example.crt
  krakenkey cert renew 42 --wait --fullchain-out ./example.fullchain.crt
  krakenkey cert retry 42 --wait --fullchain-out ./example.fullchain.crt
  krakenkey cert update 42 --auto-renew=true
  krakenkey cert renew 42 --if-due --wait   # for cron/systemd timers
  krakenkey cert renew 42 --new-key --wait --key-out ./example.key --fullchain-out ./example.fullchain.crt
`

const endpointUsage = `Manage monitored endpoints.

Usage:
  krakenkey endpoint <subcommand> [flags]

Subcommands:
  add <host>                  Add a monitored endpoint
  list                        List all endpoints
  show <id>                   Show endpoint details
  scan <id>                   Request an on-demand scan
  probes                      List your connected probes
  enable <id>                 Enable a disabled endpoint
  disable <id>                Disable an endpoint
  delete <id>                 Delete an endpoint
  probe add <id> <probe-id>   Assign a connected probe
  probe remove <id> <probe-id> Remove a connected probe
  region add <id> <region>    Add a hosted probe region
  region remove <id> <region> Remove a hosted probe region

Examples:
  krakenkey endpoint probes
  krakenkey endpoint add example.com --port 443 --label "Production" --probe <probe-id>
  krakenkey endpoint scan <id>
  krakenkey endpoint probe add <id> <probe-id>
  krakenkey endpoint region add <id> us-east-1
  krakenkey endpoint list
`
