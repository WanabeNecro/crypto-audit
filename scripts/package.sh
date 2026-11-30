#!/usr/bin/env bash
# Build submission zips in ./submission/. Run from repo root after the report PDF exists.
set -e
rm -rf submission && mkdir -p submission
zip -r submission/transcripts.zip transcripts -x "*.gitkeep"
zip -r submission/artifacts.zip README.md requirements.txt prompts samples audit exploits scripts notes \
    report/main.tex -x "*.gitkeep" "*__pycache__*"
[ -f report/main.pdf ] && cp report/main.pdf submission/report.pdf || echo "WARNING: report/main.pdf not found"
ls -l submission
echo "Upload: report.pdf, artifacts.zip, transcripts.zip. Paste notes/ai_usage_comment.txt as the Canvas comment."
