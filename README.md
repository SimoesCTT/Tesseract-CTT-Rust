# Tesseract CTT


<!-- payhip-funnel -->
> **▶ Get Linux Tesseract ready to use:** [Buy on Payhip — instant download](https://payhip.com/b/25RIu?utm_source=github&utm_medium=readme&utm_campaign=Tesseract-CTT-Rust) · Support: amexsimoes@gmail.com
> Prefer building from source? This repo has you covered — see the install/build docs below.
<!-- /payhip-funnel -->

![Tesseract CTT](assets/banner.svg)

[![CI](https://github.com/SimoesCTT/Tesseract-CTT-Rust/actions/workflows/ci.yml/badge.svg)](https://github.com/SimoesCTT/Tesseract-CTT-Rust/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2021-orange)
![Licence](https://img.shields.io/badge/licence-source--available-blue)

**Evidence-driven SQL-injection verification in Rust — for explicitly authorized targets only.**

Tesseract CTT is the Rust implementation of Americo Simoes's CTT-informed
web security scanner, ported from his original C project (bundled under
`reference/original-c/` for audit and parity). It uses conservative,
non-destructive verification probes and reports **candidates for manual
validation — never proof**.

## What it does

- URL query parameter extraction and explicit `--param` selection.
- First HTML form discovery when the target URL has no query parameters,
  with form action resolution inside the explicitly authorized hostname.
- GET and form-urlencoded POST; form `method` auto-detected unless
  `--method` overrides. Text/hidden inputs, checked checkbox/radio,
  textarea, and select controls parsed; disabled/submit/file skipped.
  Tag scanning is quote-aware (`>` inside attribute values), tag names
  must match whole (`<formatting>` is not a form), and boolean
  attributes count only as attribute names, not words inside values.
  Commented-out, script/style-embedded, and `<template>` forms are not
  markup a browser would submit and are ignored, as are controls spelled
  inside a textarea's literal-text value.
- Reproducible baseline sampling, database-error fingerprinting (54
  phrase signatures plus ORA-NNNNN and SQLSTATE[XXXXX] patterns across
  MySQL/MariaDB, PostgreSQL, SQLite, SQL Server/Access, Oracle, Sybase,
  DB2, Informix, Firebird, H2, Derby, and HSQLDB, most-specific first),
  constant-marker UNION behaviour, and paired Boolean branch differentials
  with repeat checks. Fingerprints are phrase-shaped, not bare product
  names, and are measured against a benign-page corpus in tests so
  documentation mentioning a database does not match.
- Response normalization suppressing whitespace, script/style/comment
  noise, and exact probe reflection during differential comparison.
- Scope host validation (`--authorize-host` must exactly match), no
  automatic redirects, rate limiting, bounded timeouts, optional
  isolated-lab TLS override.
- JSON and SARIF 2.1.0 reporting (`--json` / `--sarif`, for CI and
  code-scanning upload; SARIF results are `warning`/`review` candidates
  with stable partial fingerprints and a query-stripped target URI),
  WAF indicator heuristics, and CTT evidence scoring —
  faithful Rust ports of the original C convergence and amplification
  equations, included as per-finding and aggregate metrics.
- CI-meaningful exit codes: `0` clean/inconclusive, `1` candidate
  findings, `2` error.

## Quick start

```bash
cargo test --all-targets
cargo build --release

# Local lab only — target must be a system you are authorized to assess:
./target/release/tesseract \
  --url 'http://127.0.0.1:3000/rest/products/search?q=1' \
  --authorize-host 127.0.0.1 \
  --json tesseract-report.json --sarif tesseract-report.sarif
echo "exit: $?"   # 1 = candidate findings, 0 = inconclusive, 2 = error
```

Check `tesseract --help` for all options.

## Safety and honest status

- **Authorized targets only.** The scanner requires `--authorize-host` to
  exactly match the URL hostname and rejects form actions leaving that host.
- Findings are candidates. A DB parser error, HTTP 500, body change, or
  elapsed time alone is not sufficient evidence; manual validation required.
- Deliberately excluded: destructive SQL statements, time-delay probes,
  automated database enumeration, schema/row extraction, secret
  collection. The original C file contains such behaviours; they are
  retained only as source reference and never executed by the Rust scanner.
- The 587 kHz value and CTT formulas are computational model
  constants/metadata from Americo's CTT model — evidence-fusion scoring,
  not claims of physical resonance or causal quantum effects.
- Status: 0.6.5 (59 tests; 0.6.1 was the first Cargo-verified release). It is a
  focused verification utility, not a sqlmap replacement: no extraction,
  no enumeration, single-host scope, first-form discovery only.

## Source provenance

`reference/original-c/` contains the recovered C implementation and header
from the original source RPM; `PORTING_NOTES.md` records the porting map
and deliberate safety exclusions. The C model check can be run with
`reference/original-c/tests/run-ctt-model-check.sh` (needs GCC and
libcurl headers).

## Licence

The Rust implementation is under the **Tesseract CTT Source-Available
Licence 1.0**: individuals may use, modify, and redistribute it, but Linux
distributions (including Fedora/Copr) need prior written permission to
package it. The bundled reference C source remains GPL-2.0-or-later.
See `LICENSE` and `LICENSING.md`.

## More from SimoesCTT

- [UniC](https://github.com/SimoesCTT/UniC) — pure-Rust compiler, seven back ends
- [ferrilint](https://github.com/SimoesCTT/ferrilint) — RPM/ELF security auditor
- [AERA OS](https://github.com/SimoesCTT/aera) — bare-metal Rust operating system
- [Constantine](https://github.com/SimoesCTT/Constantine-Rust-Platform) — pure-Rust robotics platform
- [ferrifirm](https://github.com/SimoesCTT/ferrifirm) — bare-metal x86-64 Rust firmware

## Install

### Build from source

```sh
git clone https://github.com/SimoesCTT/Tesseract-CTT-Rust.git
cd Tesseract-CTT-Rust
cargo build --release --locked
./target/release/tesseract --help
```

### Packages

Author-published Linux packages (dnf/zypper repository) are being set up at
<https://github.com/SimoesCTT/packages>. These are published by the author
directly; Linux distributions (including Fedora/Copr and openSUSE) may not
package or redistribute this software without prior written permission, per
the licence in `LICENSE` (see `LICENSING.md` where present). Individual use
is permitted under that licence.
