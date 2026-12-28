<p align="center">
  <img src="assets/banner.svg" alt="bleak: gitleaks, ported to Blood" width="470">
</p>

<p align="center">
  <a href="../../releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/ricardo-devis-agullo/bleak?color=d10f2e"></a>
  <a href="../../actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ricardo-devis-agullo/bleak/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-7d0019"></a>
</p>

# bleak

bleak is a port of [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 to the
[Blood](https://github.com/anomalyco/blood) programming language. It finds secrets (API keys,
tokens, private keys, passwords) in directories, files, standard input and git history.

It aims to behave exactly like gitleaks: the same 222 default rules, the same findings, the same
JSON, CSV, SARIF and JUnit reports, the same command line, configuration files, `.gitleaksignore`,
baselines and exit codes. It is faster, especially on large and minified files; see
[Benchmarks](#benchmarks).

bleak is not affiliated with the gitleaks project. All credit for the rules and the detection
design goes to gitleaks and its contributors.

> **Status:** early (0.x). Blood itself is pre-alpha.
> Compare bleak with gitleaks on your own inputs before relying on it.

## Install

Download a binary for your platform from the [releases](../../releases) page and check it
against `SHA256SUMS.txt`:

| Platform | Archive |
|---|---|
| Linux x86-64 (x86-64-v3, AVX2) | `bleak-<version>-linux-x64.tar.gz` |
| Linux arm64 (Armv8.2 with dot product) | `bleak-<version>-linux-arm64.tar.gz` |
| macOS Apple silicon | `bleak-<version>-macos-arm64.tar.gz` |
| Windows x86-64 | `bleak-<version>-windows-x64.zip` |

```sh
tar -xzf bleak-0.1.0-macos-arm64.tar.gz
./bleak-0.1.0-macos-arm64/bleak version
```

On macOS, a downloaded binary may need `xattr -d com.apple.quarantine bleak` before it runs.

## Use

bleak takes gitleaks' commands and flags:

```sh
bleak dir .                                   # scan a directory (aliases: files, directory)
bleak dir src -f json -r report.json          # write a JSON report
bleak git . --log-opts="origin/main..HEAD"    # scan git history
cat file.txt | bleak stdin                    # scan standard input
bleak dir . --redact -v                       # print findings, with secrets redacted
```

Configuration works as in gitleaks: `--config`, `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML`, a
`.gitleaks.toml` in the scanned directory, then the embedded default. Allowlists,
`[extend] useDefault`, `.gitleaksignore`, `--baseline-path`, `gitleaks:allow` comments,
`--enable-rule`, `--max-decode-depth` and `--exit-code` behave as in gitleaks.
`bleak --help` lists every flag.

## Differences from gitleaks

- Findings are sorted (by file, commit, line, column, rule). gitleaks reports them in a
  nondeterministic order.
- Archive scanning (`--max-archive-depth`) is not implemented yet: archives are skipped as
  binary files, which is what gitleaks does by default.
- The `template` report format is not supported.
- gitleaks identifies archives by file name before scanning, and a name containing `.br` (for
  example `app.browser.js`) is treated as a Brotli archive and skipped. bleak scans such files.
- Unicode case folding in `(?i)` patterns covers ASCII only. gitleaks also folds, for example,
  the Kelvin sign `K` to `k`.
- On Windows, a file whose ACL denies read access is skipped with a warning. gitleaks run as
  Administrator can still read such a file.
- Log output and the banner differ in wording.

If you find any other difference, please [open an issue](../../issues) with a minimal input.

## Benchmarks

Median wall time against the official gitleaks 8.30.1 release on an Apple M1 Pro, default
settings (decode depth 5), warm cache. Findings were identical in all 26 corpus scans.

| workload | gitleaks | bleak | faster |
|---|---:|---:|---:|
| 71 MB of npm packages | 3.09 s | 0.25 s | 12.3× |
| vscode 1.107.1 | 6.29 s | 0.47 s | 13.5× |
| kubernetes 1.34.9 | 7.38 s | 0.93 s | 8.0× |
| one 50 MB minified file | 3.83 s | 0.20 s | 19.6× |
| 50,000 tiny files | 2.87 s | 0.88 s | 3.2× |
| gitleaks git history | 0.89 s | 0.59 s | 1.5× |

Part of the gap on small inputs is startup: the official release uses the go-re2 regex engine,
which takes about 0.3 s to start, while bleak's rules are compiled into the binary. Git history is
bounded by `git` itself, and bleak does not yet expand archives (`--max-archive-depth`).

See [BENCHMARKS.md](BENCHMARKS.md) for the method, corpora, every number and the caveats.

## Use as a Blood library

```sh
blood pkg add github:ricardo-devis-agullo/bleak@v0.1.0
```

```blood
fn scan(text: str) -> Vec<bleak.Finding> fails { bleak.config.ConfigError } {
    let detector = bleak.detect.Detector.new(bleak.config.load_default()?, bleak.detect.Options {})
    let scratch = detector.scratch()
    detector.detect(bleak.Fragment { raw: text.clone(), file_path: "input.txt" }, mut scratch)
}
```

`bleak.sources` walks directories, cuts files into gitleaks' fragments and streams git history;
`bleak.report` writes the report formats and applies `.gitleaksignore` and baselines.

## Build from source

Install Blood (the version pinned in `package.blood`) and Clang 16 or newer, then:

```sh
blood pkg fetch
blood test
blood build bleak.main -o bleak
```

The first build takes a minute or two: the default rules' regular expressions are compiled at
build time, which keeps startup to a few milliseconds.

## Contributing

Issues are welcome. This repository does not accept pull requests; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, like gitleaks. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
