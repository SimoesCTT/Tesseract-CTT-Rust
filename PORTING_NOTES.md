# Source-grounded port notes — Tesseract CTT Rust 0.6.0

## Source material recovered and bundled

The original `sqlmap-ctt-1.0.0` C source archive was recovered from the supplied Fedora source RPM. The actual C files and header are now bundled at `reference/original-c/` (not just the license or a prose summary):

- `src/sqlmap-ctt.c`
- `src/ctt_amplification.c`
- `src/ctt_convergence.c`
- `src/ctt_entropy.c`
- `src/ctt_resonance.c`
- `include/sqlmap_ctt.h`
- original `Makefile`, spec, and GPL license

## Port map

| Original C source behavior | Rust component | Status |
|---|---|---|
| `ctt_entropy_generate()` from OS entropy | `OsRng` for probe nonce | Ported via safe Rust API |
| `ctt_convergence_analyze()` | `ctt::original_convergence()` | Equation directly ported; finite input guards added |
| `ctt_amplification_prioritize()` | `ctt::amplification()` and finding metrics | Equation ported as prioritization metadata |
| resonance init defaults | report resonance level | Initial state ported |
| query parameter parser | `url::Url::query_pairs()` | Ported with decoding/duplicate support |
| HTML form parser | `first_html_form()` | Rust parser handles supported common form controls |
| URL/form body builders | `Runner::sample()` | Ported through `url` + `reqwest` |
| response callback | `reqwest::Response` buffering | HTTP layer replaced with Rust client |
| C source's detection predicates | baseline/error/marker/stable Boolean differential | Reworked; syntax error/500 alone is not verdict |
| `enumerate_database()` and destructive payload set | not executed in Rust | Deliberately excluded from non-destructive authorized assessment profile |

## C model check

`reference/original-c/tests/run-ctt-model-check.sh` compiles the original C convergence function using GCC and executes assertions against empty input, finite positive output, and negative-latency handling. This ran successfully in the packaging environment (`Original C CTT model check: PASS`).

This check validates the recovered C model compilation, **not** the Rust Cargo build. Rust compiler/Cargo/rustfmt are absent in the packaging environment. Run the Cargo commands in README on the openSUSE host for Rust build/test verification.

## Scope and honest status

This package is the source-grounded Rust implementation of the explicitly non-destructive scanner path. It is not byte-for-byte feature parity with every behavior in the original C file: automated database enumeration and destructive probes remain intentionally absent. A candidate is evidence for manual validation, not a proof. CTT model constants are computational metadata, not physical causation claims.
