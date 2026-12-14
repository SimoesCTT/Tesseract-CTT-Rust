# Contributing

Thanks for your interest in Tesseract CTT.

- Only ever test against systems you own or are explicitly authorized to
  assess. Contributions must preserve the non-destructive profile: no
  destructive statements, time-delay probes, schema/row extraction, or
  automated enumeration.
- Findings are candidates, not proof — keep evidence language honest and
  the CTT model labelled as computational scoring, not physical claims.
- Run `cargo test --all-targets` and keep warnings at zero.
- The reference C source under `reference/original-c/` is GPL-2.0-or-later
  and kept for audit/parity; the Rust code is under the Tesseract CTT
  Source-Available Licence 1.0 (see `LICENSING.md`).
