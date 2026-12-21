# subclean

**Domain and DNS security hygiene auditor in a single zero-dependency Go binary.**

`subclean` checks four things that quietly break domains every day: subdomain
takeovers, email spoofing exposure (SPF/DMARC/DKIM), open AXFR zone transfers,
and domain registration expiry. It never calls a paid API, ships no third-party
Go modules, and runs every check concurrently against a batch of targets.

```
subclean dev · 1 target · 0 vulnerable · 118ms · 2026-12-21 21:12 UTC

example.com — A+ (100/100)
┌───────────────┬────────┬──────────────────────────────────────────────────────────┐
│ CHECK         │ STATUS │ DETAIL                                                   │
├───────────────┼────────┼──────────────────────────────────────────────────────────┤
│ Takeover      │ PASS   │ no CNAME record                                          │
│ SPF           │ PASS   │ v=spf1 -all                                              │
│ DMARC         │ PASS   │ p=reject sp=reject                                       │
│ DKIM          │ PASS   │ wildcard null key (every selector revoked)               │
│ Zone transfer │ PASS   │ 2/2 nameserver(s) answered, AXFR refused                 │
│ Registration  │ PASS   │ expires 2027-08-13 (234 days left), RESERVED-Internet A… │
└───────────────┴────────┴──────────────────────────────────────────────────────────┘
  Findings:
    INFO      mailsec.dkim_wildcard_revoked  Wildcard null DKIM key: every selector is revoked by policy
              *._domainkey.example.com answers with an empty p= tag, so no selector can be used to verify signatures.
    INFO      mailsec.dmarc_no_rua  DMARC record has no rua= aggregate reporting address
```

## Install

Requires Go 1.26 or newer.

```sh
go install github.com/queaxtra/subclean@latest
```

The module ships two equivalent `main` packages so both of these work:

```sh
go install github.com/queaxtra/subclean@latest
go install github.com/queaxtra/subclean/cmd/subclean@latest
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

| Command | What it runs |
| --- | --- |
| `scan` (default) | All four checks |
| `takeover` | Subdomain takeover: CNAME chains + provider HTTP fingerprints |
| `mailsec` | SPF syntax/qualifiers, DMARC policy, DKIM key records |
| `zonexfr` | Open AXFR probe against authoritative nameservers |
| `rdap` | Registration status and expiry via RDAP (WHOIS fallback) |
| `version` | Print the version |
| `help` | Show help |

If the first argument is not a command, `scan` is assumed, so
`subclean example.com` and `subclean scan example.com` are the same.

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-f file` | – | Read targets from a file, one per line (`-` reads stdin). Blank lines and `#` comments are ignored. |
| `-c n` | `25` | Maximum concurrent target scans. |
| `-timeout d` | `15s` | Total budget per target across all checks. |
| `-json` | `false` | Machine-readable JSON instead of terminal tables. |
| `-selectors s` | common set | Comma-separated DKIM selectors to probe. |
| `-expiry-warn d` | `720h` | Flag registrations expiring within this duration. |
| `-debug` | `false` | Structured `log/slog` debug logs on stderr. |

Both `-flag` and `--flag` forms are accepted. Targets can come from positional
arguments, `-f targets.txt`, piped stdin, or any mix; duplicates are removed and
the first-seen order is preserved. Domains are normalized (lowercase, trailing
dot removed, pasted URLs reduced to their hostname).

### Examples

```sh
# Single domain
subclean example.com

# Batch scan from a file with 50 workers
subclean -c 50 -f targets.txt

# Pipe a list from another tool
cat domains.txt | subclean -json > report.json

# Only validate email authentication, with extra DKIM selectors
subclean mailsec -selectors google,selector1,k1,my-selector example.com

# AXFR probe only, with JSON output
subclean zonexfr -json example.com
```

Because `-json` is stable and additive, it composes well with `jq`:

```sh
subclean -json -f targets.txt | jq -r '.results[] | select(.vulnerable) | "\(.domain) \(.score)"'
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean: no high/critical findings and every check completed. |
| `1` | Vulnerabilities detected: at least one high or critical finding. |
| `2` | Execution error: bad usage, unreadable input, interrupted (`SIGINT`/`SIGTERM`), or a check could not complete while no vulnerability was confirmed. |

If one target is vulnerable and another has a failed check, exit code is `1`
(vulnerabilities take precedence). `SIGINT`/`SIGTERM` cancel in-flight work via
the context, mark unfinished targets as canceled in the report, and exit `2`.

## What each check does

### Subdomain takeover (`internal/takeover`)

1. Walks the CNAME chain hop by hop (up to 8 hops, loop detection included).
2. Resolves the final target: NXDOMAIN/NODATA means the CNAME is dangling.
3. Matches the target hostname against an embedded provider signature table
   (Vercel, AWS S3, GitHub Pages, Netlify, Heroku, CloudFront, Azure App
   Service, Google Cloud Storage, AWS Elastic Beanstalk, Shopify, Surge.sh,
   Fly.io, Pantheon, GitLab Pages, Zendesk, WordPress.com). Patterns support
   label wildcards, so regional S3 website endpoints match too.
4. For a resolving target at a known provider, sends `GET https://<target>/`
   and compares status, body substrings and headers with that provider's
   unclaimed-resource fingerprints (for example Vercel's
   `DEPLOYMENT_NOT_FOUND`, S3's `NoSuchBucket`, or CloudFront's 403
   `The request could not be satisfied`). The response body is capped at
   128 KiB. Providers that remove DNS for unclaimed resources (Elastic
   Beanstalk) are flagged critical directly on NXDOMAIN.

Findings:

| Code | Severity | When |
| --- | --- | --- |
| `takeover.fingerprint` | critical | HTTP response matches an unclaimed-resource fingerprint. |
| `takeover.dangling` | high/critical | CNAME to a known provider does not resolve (critical when the provider removes DNS, e.g. Elastic Beanstalk). |
| `takeover.dangling_unknown` | high | CNAME target does not resolve and is not a known provider. |
| `takeover.cname_loop` | low | CNAME chain loops. |
| `takeover.provider_cname` / `takeover.cname` | info | CNAME points at a provider / live target and no takeover was confirmed. |

A dangling CNAME destination domain is additionally passed to the RDAP check
(registrable part only) to see whether its registration lapsed.

### Email authentication (`internal/mailsec`)

- **SPF** — parses the record against RFC 7208 term syntax: `all`, `include`,
  `a`, `mx`, `ptr`, `exists`, `ip4`, `ip6`, `redirect`, `exp`, qualifiers and
  the 10-term DNS lookup limit. Flags `+all` (critical), `?all` (high),
  `~all` (low), missing/duplicate/invalid records and records over 450
  characters.
- **DMARC** — parses tags (`v`, `p`, `sp`, `pct`, `rua`, `ruf`, `adkim`,
  `aspf`). `p=quarantine` and `p=reject` pass; `p=none` is a high finding
  because spoofed mail is still delivered; `pct<100`, missing `rua`, invalid
  and duplicate records are reported.
- **DKIM** — probes the common selector set concurrently
  (`default`, `google`, `selector1`, `selector2`, `k1`, `k2`, `s1`, `s2`,
  `mail`, `dkim`, `mandrill`, `protonmail`, `amazonses`, `20230601`, or your
  own via `-selectors`). Public keys are decoded and validated (RSA via
  SPKI/PKCS#1, Ed25519 raw or SPKI); weak RSA keys (<2048 low, <1024 medium),
  revoked (`p=` empty) and malformed records are flagged. A random unpublished
  selector is also probed, so a wildcard null key (`*._domainkey` answering
  `v=DKIM1; p=`) is recognized as one informational policy note instead of
  fourteen fake "revoked selector" warnings.
- **Subdomains** — when a scanned host is below the registrable domain and has
  no records of its own, SPF, DMARC and DKIM fall back to the organizational
  domain. DMARC inheritance applies `sp=` (or `p=`); inherited records show
  `[from example.com]` in the report and `source_domain` in JSON.

### AXFR zone transfer (`internal/zonexfr`)

Resolves the domain's NS records, resolves each nameserver to IPs, then speaks
the DNS wire protocol directly over TCP (port 53, configurable `Port`): builds
an `AXFR` query, reads length-prefixed messages until the closing SOA, and
decodes answers with compression-pointer and bounds checks. A transfer that
returns records with `NOERROR` is an open zone leak. Refused/`NOTAUTH`
responses are healthy; unreachable nameservers are recorded individually and
only fail the check when no nameserver answered at all.

### Registration audit (`internal/rdap`)

- Fetches the official IANA RDAP bootstrap registry
  (`https://data.iana.org/rdap/dns.json`) once per run, caches it, and queries
  the TLD's RDAP base URL over pure HTTP/JSON. Works on the registrable domain,
  so auditing `www.example.com` checks `example.com`.
- Parses statuses, `registration` / `expiration` / `last changed` events, the
  registrar's vCard `fn`, and `secureDNS.delegationSigned`.
- Falls back to raw WHOIS on port 43 (IANA referral via `whois.iana.org`, then
  the TLD's WHOIS server) when a TLD has no RDAP endpoint or the RDAP request
  fails. Common WHOIS date layouts and "no match" replies are recognized.
- Findings: expired registration (critical), expiring within the warning
  threshold (high), `pending delete`/`redemptionPeriod` (high), client/server
  hold (medium), pending transfer (low), not registered (high).
- The same checker audits the registrable domain of dangling CNAME targets
  (`dangling_domains` in JSON).

## Scoring

Each domain starts at 100 points. Every **distinct finding code** is penalized
once at its highest severity, so a family of related observations (several weak
DKIM selectors) counts as one issue instead of compounding without bound.

| Severity | Penalty | Grades |
| --- | --- | --- |
| `critical` | −50 | 95–100 `A+`, 85–94 `A`, 70–84 `B`, 55–69 `C`, 40–54 `D`, 0–39 `F` |
| `high` | −25 | |
| `medium` | −10 | A result is **vulnerable** when it has any high or critical finding. |
| `low` | −3 | |
| `info` | 0 | |

## JSON output

`-json` emits one document:

```json
{
  "tool": "subclean",
  "version": "1.2.3",
  "generated_at": "2026-12-21T21:00:00Z",
  "summary": {
    "targets": 2,
    "vulnerable": 1,
    "clean": 1,
    "errored": 0,
    "canceled": 0,
    "grades": {"A+": 1, "A": 0, "B": 0, "C": 0, "D": 0, "F": 1},
    "duration_ms": 412
  },
  "results": [
    {
      "domain": "vuln.example.test",
      "score": "F",
      "points": 25,
      "vulnerable": true,
      "duration_ms": 121,
      "findings": [
        {
          "code": "takeover.fingerprint",
          "severity": "critical",
          "title": "Subdomain takeover: vuln.example.test serves an unclaimed Vercel resource",
          "detail": "CNAME → unclaimed.vercel-dns.com; GET https://unclaimed.vercel-dns.com/ returned HTTP 404 matching a Vercel unclaimed-resource fingerprint"
        }
      ],
      "takeover": { "host": "vuln.example.test", "target": "unclaimed.vercel-dns.com", "provider": "Vercel", "fingerprint_matched": true, "vulnerable": true, "probe_status": 404 },
      "mail": { "domain": "vuln.example.test", "spf": { "record": "v=spf1 +all", "all_qualifier": "+", "all": true, "lookups": 0 }, "dmarc": { "record": "", "valid": false }, "dkim": { "selectors_probed": 14 } },
      "zonexfr": { "domain": "vuln.example.test", "nameservers": [{ "host": "ns1.vuln.example.test", "reachable": true, "rcode": "REFUSED", "axfr_allowed": false }], "vulnerable": false },
      "rdap": { "domain": "vuln.example.test", "source": "rdap", "found": true, "registrar": "Example Registrar, Inc.", "expires": "2027-01-05T00:00:00Z", "days_left": 15 },
      "errors": { "rdap": "…" }
    }
  ]
}
```

`severity` is a lowercase string on the wire and also decodes from numeric
ranks. `errors` (per check) and `canceled` only appear when relevant.

## Architecture

```
.
├── main.go                      # alias entry so `go install github.com/queaxtra/subclean@latest` works
├── cmd/subclean/main.go         # entry point: OS signal handling, stdio, exit code
├── internal/
│   ├── cli/                     # flag parsing, subcommand routing, target collection, report dispatch
│   ├── resolver/                # Resolver interface (LookupCNAME, LookupTXT, LookupNS, LookupIP) + net.Resolver wrapper
│   ├── domainname/              # registrable-domain helper (compact multi-label suffix table)
│   ├── finding/                 # shared Finding type + Severity (JSON as lowercase names)
│   ├── takeover/                # CNAME chain walker, embedded provider signature table, HTTP fingerprints
│   ├── mailsec/                 # SPF parser, DMARC parser, DKIM selector prober
│   ├── zonexfr/                 # AXFR auditor + minimal DNS wire codec (TCP, compression pointers)
│   ├── rdap/                    # IANA bootstrap, RDAP HTTP/JSON client, WHOIS port 43 fallback
│   ├── audit/                   # concurrent orchestrator, worker pool, scoring and grading
│   └── report/                  # monochrome terminal tables + JSON document
└── test/                        # entire test suite: mocks, fixtures, mock DNS/WHOIS/HTTP servers
```

Design notes:

- **Zero third-party modules.** `go.mod` has no `require` lines. Everything is
  built on `net`, `net/http`, `crypto/tls`, `crypto/x509`, `encoding/json`,
  `log/slog`, `sync`, `slices`, `maps` and friends.
- **Interface-driven DNS.** All DNS work goes through `resolver.Resolver`
  (`LookupCNAME`, `LookupTXT`, `LookupNS`, `LookupIP`). `resolver.DNS` wraps
  `net.Resolver` with a per-lookup timeout; the audit `Options` lets tests
  substitute a mock resolver and reroute TCP dialers to local listeners.
- **Concurrency.** `AuditAll` is a fixed-size worker pool (`sync.WaitGroup.Go`)
  with results placed at their input index; each domain runs its checks as
  concurrent goroutines under one context timeout; DKIM selectors run
  concurrently as well. Since external modules are off the table, the
  orchestrator uses `context.WithTimeout` + `sync.WaitGroup.Go` directly rather
  than `golang.org/x/sync/errgroup`, and never lets one failing check cancel the
  others.
- **Strict errors, no panics.** DNS "not found" answers are separated from
  transport failures (`resolver.IsNotFound`). A check that cannot determine an
  answer returns a partial result plus an error, which is recorded under
  `errors` and surfaced as exit code `2` unless a vulnerability was confirmed.
  `errors.AsType`, `slices`, `maps` and modern `for range` loops are used
  throughout; there is no `log` package usage, only `log/slog`.
- **Monochrome output.** Terminal tables use Unicode box-drawing characters and
  no ANSI codes; long cells are truncated with an ellipsis and rows stay
  aligned. Output is deterministic apart from the header timestamp/duration.

## Testing

Every test lives in `test/` and runs completely offline:

```sh
go test ./...
go test -race ./test/
go test -coverpkg=./internal/... -cover ./test/
```

The suite provides:

- `test/mock_test.go` — a concurrency-safe mock `Resolver` (CNAME chains, TXT
  with wildcard suffix support, NS, IP, injected errors), an HTTP transport
  that reroutes provider probes to `httptest.Server`, and finding assertions.
- `test/fixtures/` — embedded fixtures: RSA-1024/2048 DKIM records, provider
  404/403 payloads (Vercel, GitHub Pages, Heroku, Netlify, S3, CloudFront),
  RDAP bootstrap/domain JSON, WHOIS responses.
- `test/zonexfr_test.go` — a real TCP DNS mock server plus wire-format builders
  exercising open, refused, truncated, compressed-name, malformed, silent
  (timeout) and multi-nameserver transfers.
- `test/rdap_test.go` — `httptest.Server` RDAP bootstrap/domain endpoints and
  local TCP WHOIS servers (IANA referral + registry) driven through a mock
  dialer.
- `test/takeover_test.go`, `test/mailsec_test.go`, `test/audit_test.go`,
  `test/report_test.go`, `test/cli_test.go` — table-driven coverage of each
  checker, worker-pool concurrency bounds, cancellation, scoring boundaries,
  table alignment, JSON round-trips and CLI exit codes.

## Limitations

- The provider signature table is embedded and finite. Fingerprints change as
  providers update their error pages; adding a provider is a matter of appending
  a `takeover.Signature` with CNAME patterns and HTTP fingerprints.
- `domainname.BaseDomain` uses a compact list of common multi-label public
  suffixes, not the full Public Suffix List.
- Internationalized domain names must be supplied in punycode (`xn--…`).
- SPF validation is static: it enforces syntax, qualifiers and the 10-lookup
  rule without resolving `include`/`redirect` targets or counting void lookups.
- AXFR probes need outbound TCP/53, which some networks block; the report marks
  such nameservers as unreachable rather than clean.
- RDAP endpoints can rate-limit; when both RDAP and WHOIS fail the check is
  reported as an error (exit `2` unless another finding makes the target
  vulnerable).
