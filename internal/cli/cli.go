// Package cli implements subclean's command-line interface: flag parsing,
// subcommand routing, target collection, report dispatch and Unix exit codes.
package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/queaxtra/subclean/internal/audit"
	"github.com/queaxtra/subclean/internal/report"
)

// Exit codes, following Unix conventions.
const (
	ExitClean      = 0 // no high/critical findings and every check completed
	ExitVulnerable = 1 // at least one high/critical finding
	ExitError      = 2 // usage, I/O, interruption, or inconclusive checks
)

// commandChecks maps each scan subcommand to the checks it enables.
// An empty slice means "all checks" (audit.AllChecks).
var commandChecks = map[string][]string{
	"scan":     nil,
	"takeover": {audit.CheckTakeover},
	"mailsec":  {audit.CheckMailsec},
	"zonexfr":  {audit.CheckZoneXFR},
	"rdap":     {audit.CheckRDAP},
}

// App holds the streams and hooks of one CLI invocation. The zero value is
// usable after calling defaults; New wires the process stdio and build version.
type App struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Version string
	Now     func() time.Time
	// NewAuditor builds the auditor once flags are parsed. Nil selects
	// audit.New; tests set it to inject mock resolvers and HTTP servers.
	NewAuditor func(opts audit.Options) *audit.Auditor
}

// New returns an App wired to the process standard streams and build version.
func New() *App {
	return &App{
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Version: ResolveVersion(),
		Now:     time.Now,
	}
}

// ResolveVersion reports the module version recorded by the Go toolchain
// (for example "1.2.0" after `go install ...@v1.2.0`), or "dev" for local
// builds.
func ResolveVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		v := info.Main.Version
		if v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
	}
	return "dev"
}

func (a *App) defaults() {
	if a.Stdin == nil {
		a.Stdin = strings.NewReader("")
	}
	if a.Stdout == nil {
		a.Stdout = io.Discard
	}
	if a.Stderr == nil {
		a.Stderr = io.Discard
	}
	if a.Version == "" {
		a.Version = "dev"
	}
	if a.Now == nil {
		a.Now = time.Now
	}
}

// Run executes one CLI invocation and returns its exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	a.defaults()
	if len(args) > 0 {
		switch args[0] {
		case "version", "-version", "--version":
			fmt.Fprintf(a.Stdout, "subclean %s\n", a.Version)
			return ExitClean
		case "help", "-h", "--help":
			a.printUsage(a.Stdout)
			return ExitClean
		}
	}
	command := "scan"
	rest := args
	if len(args) > 0 {
		if _, ok := commandChecks[args[0]]; ok {
			command = args[0]
			rest = args[1:]
		}
	}
	return a.runCommand(ctx, command, rest)
}

func (a *App) runCommand(ctx context.Context, command string, args []string) int {
	fs := flag.NewFlagSet("subclean "+command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	var (
		file          string
		concurrency   int
		timeout       time.Duration
		jsonOut       bool
		selectors     string
		expiryWarn    time.Duration
		debug         bool
		discover      bool
		discoverLimit int
	)
	fs.StringVar(&file, "f", "", "read targets from file ('-' for stdin)")
	fs.IntVar(&concurrency, "c", 25, "maximum concurrent target scans")
	fs.DurationVar(&timeout, "timeout", 15*time.Second, "per-target timeout")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON")
	fs.StringVar(&selectors, "selectors", "", "comma-separated DKIM selectors to probe")
	fs.DurationVar(&expiryWarn, "expiry-warn", 720*time.Hour, "warn when a domain expires within this duration")
	fs.BoolVar(&debug, "debug", false, "write structured debug logs to stderr")
	fs.BoolVar(&discover, "discover", false, "discover subdomains via crt.sh and scan them for takeover")
	fs.IntVar(&discoverLimit, "discover-limit", 100, "maximum discovered subdomains to scan per target")

	if err := fs.Parse(reorderArgs(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			a.printUsage(a.Stdout)
			return ExitClean
		}
		fmt.Fprintf(a.Stderr, "subclean: %v\nRun 'subclean help' for usage.\n", err)
		return ExitError
	}

	switch {
	case concurrency < 1:
		fmt.Fprintln(a.Stderr, "subclean: -c must be at least 1")
		return ExitError
	case timeout <= 0:
		fmt.Fprintln(a.Stderr, "subclean: -timeout must be positive")
		return ExitError
	case expiryWarn <= 0:
		fmt.Fprintln(a.Stderr, "subclean: -expiry-warn must be positive")
		return ExitError
	case discoverLimit < 1:
		fmt.Fprintln(a.Stderr, "subclean: -discover-limit must be at least 1")
		return ExitError
	case discover && command != "scan" && command != "takeover":
		fmt.Fprintln(a.Stderr, "subclean: -discover is only supported with scan and takeover")
		return ExitError
	}

	domains, err := a.collectTargets(fs.Args(), file)
	if err != nil {
		fmt.Fprintf(a.Stderr, "subclean: %v\n", err)
		return ExitError
	}

	level := slog.LevelError
	if debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(a.Stderr, &slog.HandlerOptions{Level: level}))

	opts := audit.Options{
		Checks:        commandChecks[command],
		Timeout:       timeout,
		ExpiryWarn:    expiryWarn,
		DKIMSelectors: parseSelectors(selectors),
		Logger:        logger,
		Discover:      discover,
		DiscoverLimit: discoverLimit,
	}
	buildAuditor := a.NewAuditor
	if buildAuditor == nil {
		buildAuditor = audit.New
	}
	auditor := buildAuditor(opts)

	started := time.Now()
	results := auditor.AuditAll(ctx, domains, concurrency)
	elapsed := time.Since(started)

	doc := report.Build(a.Version, a.Now(), elapsed, results)
	if jsonOut {
		err = report.WriteJSON(a.Stdout, doc)
	} else {
		err = report.WriteText(a.Stdout, doc)
	}
	if err != nil {
		fmt.Fprintf(a.Stderr, "subclean: write report: %v\n", err)
		return ExitError
	}

	if ctx.Err() != nil {
		fmt.Fprintln(a.Stderr, "subclean: interrupted; scan canceled")
		return ExitError
	}
	for _, r := range results {
		if r.Vulnerable {
			return ExitVulnerable
		}
	}
	if audit.SummaryError(results) {
		fmt.Fprintln(a.Stderr, "subclean: one or more checks could not complete; see the report")
		return ExitError
	}
	return ExitClean
}

// valueFlags are the flags that consume a separate value argument; they must
// stay paired with their value when arguments are reordered.
var valueFlags = map[string]bool{
	"f":              true,
	"c":              true,
	"timeout":        true,
	"selectors":      true,
	"expiry-warn":    true,
	"discover-limit": true,
}

// reorderArgs moves flag arguments ahead of positional target domains so
// flags may appear after domains (for example "subclean example.com --json").
// Everything after a "--" terminator stays positional, and a "--" separator
// is kept before the positional block so dash-prefixed targets remain
// positional.
func reorderArgs(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	if len(positional) == 0 {
		return flags
	}
	out := make([]string, 0, len(flags)+1+len(positional))
	out = append(out, flags...)
	out = append(out, "--")
	out = append(out, positional...)
	return out
}

func parseSelectors(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// collectTargets merges positional arguments, a -f file, and piped stdin,
// normalizes domains, and removes duplicates while preserving input order.
func (a *App) collectTargets(positional []string, file string) ([]string, error) {
	var raw []string
	raw = append(raw, positional...)

	switch {
	case file == "-":
		lines, err := scanLines(a.Stdin)
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		raw = append(raw, lines...)
	case file != "":
		f, err := os.Open(file)
		if err != nil {
			return nil, fmt.Errorf("open targets file: %w", err)
		}
		defer f.Close()
		lines, err := scanLines(f)
		if err != nil {
			return nil, fmt.Errorf("read targets file %s: %w", file, err)
		}
		raw = append(raw, lines...)
	case len(positional) == 0:
		if !a.stdinIsPipe() {
			return nil, errors.New("no targets given: pass domains, use -f file, or pipe targets on stdin")
		}
		lines, err := scanLines(a.Stdin)
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		raw = append(raw, lines...)
	}

	if len(raw) == 0 {
		return nil, errors.New("no targets given: pass domains, use -f file, or pipe targets on stdin")
	}

	seen := make(map[string]bool, len(raw))
	var domains []string
	for _, candidate := range raw {
		domain, err := normalizeDomain(candidate)
		if err != nil {
			return nil, fmt.Errorf("invalid target %q: %v", candidate, err)
		}
		if seen[domain] {
			continue
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		return nil, errors.New("no targets given: pass domains, use -f file, or pipe targets on stdin")
	}
	return domains, nil
}

// scanLines reads whitespace-separated targets, ignoring blank lines and
// '#' comments (full-line or trailing).
func scanLines(r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var out []string
	for scanner.Scan() {
		line := scanner.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.Fields(line)...)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (a *App) stdinIsPipe() bool {
	if a.Stdin == nil {
		return false
	}
	if f, ok := a.Stdin.(*os.File); ok {
		info, err := f.Stat()
		if err != nil {
			return false
		}
		return info.Mode()&os.ModeCharDevice == 0
	}
	return true
}

// normalizeDomain accepts a domain (or a pasted URL) and returns a lowercase
// FQDN without a trailing dot.
func normalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty value")
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" {
		return "", errors.New("empty host")
	}
	if len(s) > 253 {
		return "", errors.New("hostname exceeds 253 bytes")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", errors.New("not a fully qualified domain (missing a dot)")
	}
	for _, label := range labels {
		if len(label) == 0 {
			return "", errors.New("empty label (consecutive dots)")
		}
		if len(label) > 63 {
			return "", fmt.Errorf("label %q exceeds 63 bytes", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("label %q starts or ends with '-'", label)
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			return "", fmt.Errorf("invalid character %q (use punycode for internationalized names)", r)
		}
	}
	return s, nil
}

func (a *App) printUsage(w io.Writer) {
	fmt.Fprint(w, `subclean: domain and DNS security hygiene auditor

Usage:
  subclean [flags] <domain>...
  subclean <command> [flags] [domain...]
  subclean < targets.txt

Commands:
  scan      Full audit (default): takeover, email auth, zone transfer, registration
  takeover  Subdomain takeover: CNAME chains + provider HTTP fingerprints
  mailsec   SPF syntax/qualifiers, DMARC policy and DKIM key checks
  zonexfr   Open AXFR zone transfer probe against authoritative nameservers
  rdap      Registration status and expiry via RDAP (WHOIS fallback)
  version   Print the version
  help      Show this help

Flags:
  -f file        Read targets from a file, one per line ('-' reads stdin)
  -c n           Maximum concurrent target scans (default 25)
  -timeout d     Per-target timeout (default 15s)
  -json          Emit machine-readable JSON
  -selectors s   Comma-separated DKIM selectors to probe (default: common set)
  -expiry-warn d Warn when a registration expires within d (default 720h)
  -discover      Discover subdomains via crt.sh and scan them for takeover
  -discover-limit n
                 Maximum discovered subdomains to scan per target (default 100)
  -debug         Write structured debug logs to stderr

Exit codes:
  0  clean: no high/critical findings and every check completed
  1  vulnerabilities detected (at least one high/critical finding)
  2  execution error: bad usage, I/O failure, interrupted, or a check that
     could not complete without a confirmed vulnerability
`)
}
