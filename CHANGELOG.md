# Changelog

## 0.6.5 — non-markup form discovery

- Form discovery now blanks regions that are not markup a browser would
  submit before scanning: HTML comments, `<script>`/`<style>` contents,
  and `<template>` contents (inert until cloned by script, which
  discovery does not run; nested templates handled). A commented-out or
  JS-string `<form>` ahead of the real one is no longer discovered, and
  commented-out inputs inside a real form are no longer probed.
  Unterminated comments/scripts swallow the rest of the page, as a
  browser parses them.
- Masking is quote-aware (`<!--` inside a quoted attribute value masks
  nothing) and preserves byte length/offsets. `<textarea>`/`<title>`
  contents are literal text: a textarea's value survives verbatim, and
  an `<input>`/`<select>` spelled inside it is data, not a control.
- 59 tests (5 new: commented-out forms/inputs, script/style/template
  forms, unterminated non-markup, textarea literal text, mask length and
  attribute-value preservation).

## 0.6.4 — form discovery robustness

- HTML form discovery now scans tags quote-aware: a `>` inside a quoted
  attribute value (`value="2 > 1"`, `title="a>b"` before the action) no
  longer truncates the tag and loses the action, method, or field value.
- Tag names must match whole: `<formatting>` is not a `<form>` and
  `<inputx>` is not an input control (same for textarea/select/option).
  Spaced close tags (`</form >`) are accepted, and discovery stops there.
- Boolean attributes (`disabled`, `checked`, `selected`, `multiple`)
  count only as attribute names: `value="not disabled"` no longer
  disables a field and `data-note="checked"` no longer checks a box.
  Disabled textarea/select controls are now skipped like disabled inputs.
- Form action and field names are HTML-entity decoded, so
  `action="/search?a=1&amp;b=2"` resolves as a browser would submit it.
- 54 tests (5 new form-discovery tests: tag-name prefix collisions,
  quoted `>`, boolean words inside values, disabled textarea/select,
  spaced close tags).

## 0.6.3 — SARIF report format

- `--sarif <path>` writes a SARIF 2.1.0 report alongside (or instead of)
  the JSON report, for CI gating and code-scanning upload (e.g. GitHub
  code scanning). Error/union/Boolean techniques map to stable rule ids
  (`tesseract/error-based-sqli-candidate`, `tesseract/union-based-sqli-candidate`,
  `tesseract/boolean-based-sqli-candidate`, plus a generic fallback);
  every result is level `warning`, kind `review`, because findings are
  candidates for manual validation, never verdicts.
- Results carry the query-stripped target URI (parameter values never
  leak into an upload), the parameter as a logical location, confidence
  and CTT metrics as properties, and an FNV-1a partial fingerprint keyed
  on target/method/parameter/technique so the same candidate deduplicates
  across runs even when evidence wording or scores change.
- 49 tests (5 new SARIF tests: envelope/empty results, rule/location/
  level mapping, technique-prefix rule selection, fingerprint stability,
  JSON escaping round-trip). Exit codes unchanged.

## 0.6.2 — database-error fingerprint corpus

- Database-error fingerprinting expanded from 15 substring signatures to
  54 phrase signatures plus two pattern fingerprints (any Oracle
  `ORA-NNNNN` code and a well-formed `SQLSTATE[XXXXX]` class), covering
  MySQL/MariaDB, PostgreSQL, SQLite, SQL Server/Access, Oracle, Sybase,
  DB2, Informix, Firebird, H2, Derby, and HSQLDB. Entries are ordered
  most-specific first, so a body matching several is labelled by the
  actual DBMS rather than a generic JDBC/ODBC/SQLSTATE wrapper.
- Signatures narrowed to error-shaped phrases: bare `sql syntax`,
  `sqlite error`, and `postgresql error` no longer match documentation
  or marketing pages that merely mention a database.
- Lab corpus tests: 33 realistic leaked-error bodies fingerprinted with
  the expected DBMS label; 14 benign pages (tutorials, error-code docs,
  generic 500s) produce zero fingerprints. 44 tests total.
- A fingerprint remains diagnostic evidence only: a candidate still
  requires a clean baseline and a reproduced signal.

## 0.6.1 — first verified build

- First release actually compiled and tested with Cargo (the 0.6.0 bundle
  was packaged without a Rust toolchain): fixed the `Method: PartialEq`
  compile error in tests; 40 tests passing, zero warnings.
- Exit codes are now CI-meaningful: `0` clean/inconclusive, `1` candidate
  findings present, `2` error.
- Form-discovery request now honours `--insecure-tls` and sends the same
  user-agent as assessment requests; user-agent version tracks the crate.
- Duplicate `--param` values are de-duplicated.
- Added numeric parity tests against the original C convergence and
  amplification equations.
- Licence: Rust implementation moved to the Tesseract CTT
  Source-Available Licence 1.0 (no Linux-distribution packaging without
  written permission); bundled reference C remains GPL-2.0-or-later.
  See `LICENSING.md`.
- README, banner, contributor/security docs, issue templates, and CI.

## 0.6.0 — source-grounded Rust port (unverified bundle)

- Rust port of the recovered C project's parameter handling and CTT
  convergence/amplification equations.
- Non-destructive verification profile: baseline sampling, DB-error
  fingerprinting, constant-marker UNION check, paired Boolean
  differentials with repeat checks, response normalization, scope host
  validation, rate limiting, JSON reporting, WAF heuristics.
- Destructive statements, time-delay probes, enumeration, and extraction
  deliberately excluded.
