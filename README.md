# cors-hunter

> License: MIT · 14 tests passing · single binary, zero cargo dependencies.

CORS misconfiguration scanner for authorised web security testing — finds
reflected origins, trusted `null` origins, wildcard-with-credentials,
subdomain/lookalike trust and broken preflight handling, and explains
exactly how to fix each one. Rust edition of
[cors-hunter](https://github.com/MrVempiree/cors-hunter) by Lavish Gangwar
([MrVempiree](https://github.com/MrVempiree)).

> **Authorised use only.** Use it **only** on systems you own or have
> explicit, written permission to test (for example, an in-scope
> bug-bounty target). Unauthorised scanning may be illegal in your
> jurisdiction. See [Responsible use](#responsible-use).

## Problem

A single permissive CORS rule — a reflected `Origin`, a trusted `null`
origin, or `*` combined with credentials — lets any website read
authenticated API responses from a victim's browser. These
misconfigurations are easy to ship and hard to spot by reading config.
cors-hunter probes a live target with attacker-controlled origins and
reports exactly which rule is broken and how to fix it.

## Features

- **Eight targeted checks** — arbitrary `Origin` reflection (critical with
  credentials), trusted `null` origin, wildcard `*` (escalated with
  credentials), whole-subdomain trust, lookalike-domain trust, preflight
  origin reflection, preflight header reflection, and dynamic
  `Access-Control-Allow-Origin` without `Vary: Origin`. Duplicate
  `Access-Control-Allow-Origin` headers are flagged too.
- **Severity with reasoning** — every finding shows request/response
  evidence and concrete remediation.
- **Three report formats** — terminal, JSON and Markdown (`-o` to file).
- **CI-friendly** — `--fail-on` exit codes (default `high`).
- **Safe by design** — read-only GET/OPTIONS probes only, redirects not
  followed, only absolute `http://`/`https://` targets accepted
  (`file://` etc. refused before any request), duplicate targets
  de-duplicated, `--timeout` per request, response body capped at 1 MiB.
- **Zero cargo dependencies** — `http://` uses std TCP; `https://` uses
  the system `curl` binary (argument array, never a shell) because the
  Rust standard library has no TLS.

## Install

Requires a Rust toolchain (cargo); HTTPS targets also need the system
`curl` binary. Zero cargo dependencies.

```bash
git clone https://github.com/MrVempiree/cors-hunter.git
cd cors-hunter
cargo build --release
```

## Quick start

```bash
./target/release/cors-hunter https://api.example.com/data
./target/release/cors-hunter --file targets.txt --format markdown -o cors-report.md
./target/release/cors-hunter https://api.example.com --format json --fail-on critical
```

Exit codes: `0` = nothing at/above `--fail-on`, `1` = gate tripped,
`2` = usage error.

## Example

Real output captured on 2026-12-21 against a local test server on
`127.0.0.1` that reflects any `Origin` with credentials (no external
target was scanned), trimmed as marked:

```text
$ cargo run --quiet -- http://127.0.0.1:8766/data
[CRITICAL] Arbitrary Origin reflected
    URL:    http://127.0.0.1:8766/data
    Detail: The server reflects an arbitrary Origin header in Access-Control-Allow-Origin and allows credentials, so any website can read authenticated responses from a victim's browser.
    request_origin: https://evil.attacker.example
    access_control_allow_origin: https://evil.attacker.example
    access_control_allow_credentials: true
    Fix:    Replace dynamic Origin reflection with a strict server-side allowlist of trusted origins. Never combine a reflected/wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true.

... (3 more findings trimmed: trusted null origin, preflight reflection, missing Vary: Origin)

4 finding(s) total.
$ echo $?
1
```

## Tests

```bash
cargo test
```

14 tests: every check against stubbed HTTP, URL/scheme validation,
raw-response parsing (chunked bodies, duplicate headers), report
rendering, and an end-to-end scan over real HTTP against a loopback
misconfigured server. No external network calls.

## Limitations

- CORS only: it checks `Access-Control-*` behaviour, not the rest of
  your API's authorisation. A clean cors-hunter run does not mean the
  API is safe.
- `https://` targets are fetched through the system `curl` binary
  (argument array, never a shell) because the Rust standard library
  has no TLS; without `curl`, HTTPS targets cannot be scanned.
- Read-only GET/OPTIONS probes with redirects not followed, so flaws
  that only appear after a redirect or on write methods are out of
  scope. Confirm findings manually before reporting.

## Responsible use

Use it **only** on systems you own or have explicit, written
permission to test (for example, an in-scope bug-bounty target).
Unauthorised scanning may be illegal in your jurisdiction. The author
accepts no liability for misuse.

## License

MIT — see [LICENSE](LICENSE).
