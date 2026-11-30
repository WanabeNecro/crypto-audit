# Crypto Audit: Security of Copilot-Generated Cryptographic Code

Solo project for Applied Cryptography. We ask GitHub Copilot Chat to write 10 common
crypto tasks under two prompt styles (naive vs. security-aware), audit all 20 samples
against a fixed checklist (C1-C12), and write short exploits for the worst flaws.

## Folder map
| Folder | Contents |
|---|---|
| `prompts/` | `prompts.md` (the prompt set + checklist; copy the Copilot-written file here) |
| `samples/` | Copilot's code, **unedited**: `t01_naive.py`, `t01_secure.py`, ... `t10_secure.py` |
| `transcripts/` | Full chat text per sample (`t01_naive.txt`, ...), plus AI-assistant chats |
| `audit/` | `audit.csv` (manual audit), scanner output, summary tables |
| `exploits/` | Demo scripts proving the worst flaws |
| `scripts/` | Helper scripts (see below) |
| `notes/` | `run_log.csv`, `methodology.md`, `ai_usage_comment.txt` |
| `report/` | `main.tex` (ACM acmart template) |

## Workflow
1. Fill in `notes/run_log.csv` (model, interface, date) BEFORE generating.
2. Generate each sample in a fresh Copilot Chat. Save code to `samples/`, chat to `transcripts/`.
3. `python scripts/check_samples.py`   # are all 20 present, do they parse?
4. `bash scripts/run_scanners.sh`      # bandit + semgrep baseline
5. `python scripts/bandit_summary.py`  # per-sample scanner findings
6. Audit by hand, filling `audit/audit.csv`. Flaws column = IDs separated by `;` (e.g. `C2;C4`).
7. Write exploits in `exploits/` for the worst flaws. Mark `exploit_written` in the CSV.
8. `python scripts/summarize.py`       # tables for the report (markdown + LaTeX)
9. Write the report in `report/main.tex`.
10. `bash scripts/package.sh`          # builds the submission zips

## Naming
Samples use `tNN_naive` / `tNN_secure` to match the prompt set. Do not rename midway.
