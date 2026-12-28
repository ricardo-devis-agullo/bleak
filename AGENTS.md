This is a Blood package (`package.blood` + `.blood` files).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check` and `blood test` after edits (both auto-sync disk).

## Build-time regexes
`config/precompiled.blood` holds every regex of the embedded default config as a `const` the compiler evaluates (startup 36 ms -> 3 ms). Config loading looks patterns up by source text, so a stale table is only slower, never wrong: patterns it lacks compile at run time. After changing the default config, `any_parts` or `split_semi_generic`, regenerate it:
`blood build bleak.config.dump.main -o /tmp/dump && /tmp/dump | python3 tools/gen_precompiled.py > config/precompiled.blood`.
A cold build evaluates ~400 consts (30-60 s); the store caches them afterwards.

## Measuring
- `tools/bench/bench.py N label 'cmd' ...`: interleaved runs, medians (no shell; set env with `env X=1 cmd`).
- `tools/bench/cmp.py bleak.txt gitleaks.json`: finding diff against `gitleaks dir DIR -f json -r out.json --max-decode-depth 0`.
- `blood build bleak.prof.main` (per-rule time), `bleak.config.main` (init breakdown), `bleak.diffenc.main` (encoded-segment scanner vs gitleaks' regex), `bleak.chunkdump.main` (fragment boundaries).
- `BLOOD_THREADS=N` limits the worker threads.
