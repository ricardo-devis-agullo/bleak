# Third-party notices

bleak is released under the MIT License (see [LICENSE](LICENSE)). It is a port of, or derives
from, the following works.

## gitleaks (MIT)

bleak reimplements gitleaks' behaviour, command line and report formats, ports its detector,
decoder, allowlist, baseline and source logic, and embeds its default configuration
(`config/default_config.blood`, generated verbatim from gitleaks' `config/gitleaks.toml`).
Several tests are ported from gitleaks' test suite.

- Copyright (c) 2019 Zachary Rice
- MIT License
- Source: <https://github.com/gitleaks/gitleaks> (v8.30.1)

## go-gitdiff (MIT)

`sources/gitdiff.blood` is a port of the patch parser in gitleaks' fork of go-gitdiff.

- Copyright (c) 2019 Billy Keyes
- MIT License
- Source: <https://github.com/gitleaks/go-gitdiff> (v0.9.1), forked from <https://github.com/bluekeyes/go-gitdiff>

## filetype (MIT)

`sources/filetype.blood` ports the magic-number matchers that h2non/filetype classifies as
`application/*`, which gitleaks uses to skip binary files.

- Copyright (c) Tomas Aparicio
- MIT License
- Source: <https://github.com/h2non/filetype> (v1.1.3)

## Blood standard library and packages (MIT, Unicode License V3)

Release binaries are compiled with the Blood toolchain and include its runtime, standard library
and the `regex` and `toml` packages.

- Copyright (c) 2026 Anomaly
- MIT License
- Source: <https://github.com/anomalyco/blood> (v0.0.23)

The Unicode character data in Blood's `regex` package is Copyright © 1991-2026 Unicode, Inc.,
licensed under the Unicode License V3; see [UNICODE-LICENSE.txt](UNICODE-LICENSE.txt).
