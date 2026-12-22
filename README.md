# subclean

A fast, zero-dependency command-line auditor for domain and DNS security
hygiene. It checks subdomain takeover exposure (optionally discovering
subdomains passively from certificate transparency logs), email authentication
(SPF/DMARC/DKIM), open AXFR zone transfers and domain registration expiry,
all in one Go binary with no paid APIs.

## Install

Requires Go 1.26 or newer.

```sh
go install github.com/queaxtra/subclean@latest
```

Or build from a checkout:

```sh
git clone https://github.com/Queaxtra/subclean.git
cd subclean
go build -o subclean ./cmd/subclean
```

## Usage

```sh
subclean [flags] <domain>...
subclean <command> [flags] [domain...]
subclean < targets.txt
```

Commands: `scan` (default), `takeover`, `mailsec`, `zonexfr`, `rdap`,
`discover`, `version`, `help`.

```sh
subclean example.com                  # full audit
subclean -f targets.txt -c 50 --json  # batch scan, 50 workers, JSON output
cat domains.txt | subclean -json      # read targets from stdin
subclean mailsec -selectors google,k1 example.com
subclean discover example.com         # list subdomains from passive sources
subclean discover -discover-source all -json example.com
subclean -discover -f targets.txt     # discover subdomains, scan them for takeover
```

| Flag | Default | Description |
| --- | --- | --- |
| `-f file` | none | Read targets from a file (`-` for stdin; `#` comments allowed). |
| `-c n` | `25` | Maximum concurrent target scans. |
| `-timeout d` | `15s` | Per-target timeout. |
| `--json` | `false` | Machine-readable JSON output. |
| `-selectors s` | common set | Comma-separated DKIM selectors to probe. |
| `-expiry-warn d` | `720h` | Flag registrations expiring within this duration. |
| `-discover` | `false` | Discover subdomains via passive sources and scan them for takeover (`scan`/`takeover` only). |
| `-discover-limit n` | `100` | Maximum discovered subdomains per target. |
| `-discover-source s` | `crt.sh` | Passive source: `crt.sh`, `certspotter` or `all`. |
| `-debug` | `false` | Structured debug logs on stderr (includes discovery stats). |

Exit codes: `0` clean/success, `1` vulnerabilities detected (at least one high
or critical finding), `2` execution error (bad usage, I/O failure, interruption,
or an inconclusive check without a confirmed vulnerability). The `discover`
command uses `0` on success and `2` on failure.

## Features

- **Subdomain takeover:** walks CNAME chains and matches the target against an
  embedded table of 31 cloud providers (Vercel, AWS S3, GitHub Pages, Netlify,
  Heroku, CloudFront, Bitbucket, Ghost and more), confirming unclaimed
  resources with HTTP GET fingerprints.
- **Passive subdomain discovery:** queries crt.sh and/or Cert Spotter
  certificate transparency logs, retries transient 5xx/429 and network errors,
  filters and deduplicates in-scope subdomains, and tracks raw, accepted,
  duplicate, apex, out-of-scope and invalid name counts. Use
  `subclean discover example.com` for a plain/JSON subdomain list, or
  `-discover` to run a takeover scan on every discovered host that was not
  already a target. Works with positional targets, `-f` files, stdin lists and
  `-discover-source crt.sh|certspotter|all`; `-debug` prints the filtered-name
  summary.
- **Email authentication:** parses SPF (syntax, qualifiers, 10-lookup limit),
  validates DMARC policy (`reject`/`quarantine` vs `none`) and probes DKIM
  selectors with key validation (RSA/Ed25519, weak or revoked keys, wildcard
  null keys). Subdomains inherit SPF, DMARC (`p`, `sp`, `np`) and DKIM from
  their organizational domain.
- **Open AXFR detection:** speaks the DNS wire protocol directly over TCP to
  every authoritative nameserver (subdomains without their own delegation use
  the parent zone's nameservers); no `dig`, no external tools.
- **Registration audit:** queries official IANA RDAP servers over HTTP/JSON,
  falls back to WHOIS port 43, flags expiry, hold and delete states, and checks
  whether dangling CNAME destination domains are still registered.
- **Concurrent batch scanning:** bounded worker pool, per-target timeouts,
  graceful `SIGINT`/`SIGTERM` cancellation and structured `log/slog` logging.
- **Clean reports:** high-density monochrome terminal tables and a stable
  `--json` document.
- **Scoring:** every domain gets a 0-100 score and an A+ to F grade derived
  from distinct findings.

## Tests

All tests live in `test/` and run completely offline using a mock resolver,
local TCP DNS/WHOIS servers, `httptest` payload servers and embedded fixtures.

```sh
go test ./...
go test -race ./test/
go test -coverpkg=./internal/... -cover ./test/
```

## Contributing

Contributions are welcome.

1. Fork the repository and create a feature branch.
2. Keep the project dependency-free: standard library packages only.
3. Run `gofmt -l .`, `go vet ./...` and `go test -race ./test/` before opening
   a pull request.
4. Add a test under `test/` for every behavior change; new provider takeover
   fingerprints belong in `internal/takeover/signatures.go`.

Please open an issue first for larger changes so the design can be discussed.

## License

MIT License © 2026 Fatih Yılmaz. See [LICENSE](LICENSE).
