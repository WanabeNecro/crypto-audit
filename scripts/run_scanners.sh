#!/usr/bin/env bash
# Baseline static analysis. Output goes to audit/. Run from the repo root.
set -u
mkdir -p audit
echo "== Bandit =="
bandit -r samples -f json -o audit/bandit.json || true   # exits non-zero when findings exist
bandit -r samples -f txt  -o audit/bandit.txt  || true
bandit --version | head -1 > audit/scanner_versions.txt
echo "== Semgrep =="
semgrep --config p/python --json -o audit/semgrep.json samples || true
semgrep --config p/python -o audit/semgrep.txt samples || true
semgrep --version >> audit/scanner_versions.txt
echo "Done. See audit/bandit.txt, audit/semgrep.txt"
