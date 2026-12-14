# Licensing

Tesseract CTT's Rust implementation (`src/`, documentation, and assets) is
distributed under the **Tesseract CTT Source-Available Licence 1.0** (see
`LICENSE`). It is source-available, not open source: individuals may use,
copy, modify, and redistribute it — including building and running it on
Linux for their own purposes — but **Linux distributions** (including
Fedora and Copr) may not package, bundle, distribute, or offer it or
derivatives without Americo Simoes's prior written permission.

Why: Americo reports that Fedora packagers and maintainers banned him from
Fedora and Copr after he published ferrilint, officially citing the code
of conduct; he believes the real motive was turf protection, and that his
Copr packages remain hosted while he cannot log in to maintain them. This
licence model — the same one used for UniC, ferrilint, AERA OS, and
Constantine — keeps individual use open while reserving distribution
packaging to his explicit permission.

## Bundled reference C source

`reference/original-c/` is the recovered original C implementation
(`sqlmap-ctt` 1.0.0, authored by Americo Simoes). It remains under the
**GNU General Public License, version 2 or later**, exactly as originally
distributed; see `reference/original-c/LICENSE`. The custom licence above
does not restrict that material.

Earlier copies of the Rust implementation distributed under
GPL-3.0-or-later retain their GPL rights. Third-party dependencies keep
their own licences.
