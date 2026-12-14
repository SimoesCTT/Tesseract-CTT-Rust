# Changelog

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
