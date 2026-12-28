#!/usr/bin/env bash
# Scan a planted fake key with a built bleak binary: exit code, rule, path and redaction.
set -euo pipefail
bleak="$1"
work=$(mktemp -d)
mkdir -p "$work/src/app"
key="AKIA""LALEMEL33243OLIA"
printf 'const a = 1;\nconst key = "%s";\n' "$key" > "$work/src/app/index.js"
cd "$work/src"
set +e
"$bleak" dir . --no-banner -l error --redact -f json -r "$work/report.json"
code=$?
set -e
[ "$code" = 1 ] || { echo "expected exit code 1 for a leak, got $code" >&2; exit 1; }
grep -q '"RuleID": "aws-access-token"' "$work/report.json"
grep -q '"File": "app/index.js"' "$work/report.json"
if grep -q "$key" "$work/report.json"; then echo "the secret was not redacted" >&2; exit 1; fi
printf 'nothing here\n' > "$work/src/app/index.js"
"$bleak" dir . --no-banner -l error
echo "smoke test passed"
