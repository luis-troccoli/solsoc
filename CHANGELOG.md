# Changelog

All notable changes to SolSOC are documented here.

## [1.5.0] — 2026-09-13

### Added
- **Onboarding wizard** — on first run, SolSOC prompts for organization context (industry, size, infrastructure, compliance, business hours, remote work policy, high-value assets). Saved to `~/.solsoc/config.toml`. Never shown again unless you run `solsoc config`.
- **`solsoc config`** — manage your organization context at any time. `--show` to display current config, `--reset` to re-run the wizard.
- **`--context` flag** — override the saved context for a single run: `solsoc triage alerts.json --context "healthcare, on-premise"`.
- **Context-aware triage** — the LLM now receives your organization context on every alert, enabling significantly more accurate verdicts. A 3am login is very different in a "no remote work" bank vs. a global tech company.
- **Live feed notifications** — `solsoc watch` now shows compact, color-coded notification lines per alert instead of full tables. `🚨 TRUE_POSITIVE CRITICAL` in red, `⚠️ NEEDS_REVIEW` in yellow, `✅ FALSE_POSITIVE` in green — each with timestamp and recommended action. Analysts can monitor at a glance without missing critical alerts.
- 7 new unit tests (146 total, all passing).

## [1.4.0] — 2026-09-13

### Added
- **`--since` shortcut** (`--since 15h`, `--since 8h`, `--since 30m`, `--since 2d`) — available on both `triage` and `pull`. Designed for the shift-handoff use case: arriving analysts can run `solsoc pull wazuh --since 15h` to triage everything that happened while they were away, without calculating timestamps manually. Supports hours (`h`), minutes (`m`), and days (`d`), including decimals (`1.5h`).
- **`--limit` default raised from 50 to 100** on `solsoc pull` — more practical for real SOC environments. Use `--limit N` to set any value; use `solsoc watch` for continuous monitoring without a limit.
- 13 new unit tests (139 total, all passing).

### Notes on `--limit` vs `solsoc watch`
`--limit` on `solsoc pull` controls how many alerts are fetched from the SIEM in a single run — useful for one-off reviews (shift handoffs, incident investigations). For continuous monitoring, `solsoc watch` is the right tool: it polls the SIEM at a configurable interval and only processes new alerts since the last run, so there's never a large volume spike.

## [1.3.0] — 2026-09-13

### Added
- **`solsoc interactive`** — triage alerts one by one: review each LLM verdict and accept, reject (FP), mark as NEEDS_REVIEW, skip, or quit. Analyst decisions saved to JSON and SQLite for future use with `solsoc tune`.
- **`solsoc schedule`** — schedule automated triage runs via cron (Linux/macOS) or Windows Task Scheduler. Supports `--interval 6h` (relative) and `--at "8:00am,8:00pm"` (fixed times, 12h or 24h). Sub-commands: `add`, `list`, `stop`. Email and webhook notifications on completion.
- **`.solsocignore`** — create a `.solsocignore` file in your project directory to permanently skip alerts that are always noise in your environment. Supports `title:`, `source:`, `id:`, and `severity:` rules, combinable on the same line. Use `--no-ignore` to bypass.
- **`solsoc stats`** — aggregated statistics from all past triage sessions (stored in `~/.solsoc/solsoc.db`). Shows total runs, TP/FP/review counts, TP rate, top MITRE techniques, and breakdown by SIEM. Filter with `--last N` (days) and `--siem`.
- **SQLite persistence** — every triage run is automatically saved to `~/.solsoc/solsoc.db`. Powers `solsoc stats` and analyst correction tracking from `solsoc interactive`.
- 22 new unit tests (126 total, all passing).

## [1.2.0] — 2026-09-13

### Improved
- **Reinforced prompt — ambiguous examples (#14)** — added 2 new few-shot examples covering hard-to-classify cases: a suspicious off-hours login from a potential Tor exit node (NEEDS_REVIEW, confidence 45%) and a scheduled task pointing to a Temp directory executable (NEEDS_REVIEW, confidence 38%). These examples guide the LLM through genuinely ambiguous scenarios that the original 3 examples did not cover.
- **Reasoning field (#15)** — the LLM now returns a `"reasoning"` field with 2-4 sentences of step-by-step thinking before the verdict. Makes every result auditable and transparent — analysts can see exactly why a verdict was reached, not just what it was. Shown in HTML output below the reason line. Included in JSON export.
- **MITRE format fix (#16)** — corrected instruction format from `<n>` to `<Name>` to prevent LLMs from outputting literal `<n>` in technique names.
- **Temporal context (#17)** — added explicit instructions for off-hours awareness: the reasoning process now includes a dedicated step for timestamp evaluation, and `build_user_prompt` explicitly flags when no timestamp is provided so the LLM doesn't invent timing assumptions. Off-hours activity (nights, weekends) is now treated as a significant suspicion indicator.
- 3 new unit tests (104 total, all passing).

## [1.1.0] — 2026-09-13

### Added
- **Output filters** (`--filter verdict=TP`, `--filter severity=HIGH`) — filter triage results by verdict or severity after processing. Aliases supported (tp, fp, review, info, med). Combinable, available on both `triage` and `pull`.
- **Time range filter** (`--from "8:00am" --to "4:00pm"`) — filter alerts by timestamp before triaging. Supports 12h (am/pm), 24h, and `YYYY-MM-DD HH:MMam` formats. Available on `triage` and `pull`.
- **`solsoc explain <alert-id>`** — generates a deep-dive investigation guide for any alert from a previous triage run (JSON output required). Covers attack context, investigation steps, containment, and what to hunt for next.
- **Slack / Teams webhook** (`--webhook`, `SLACK_WEBHOOK_URL`, `TEAMS_WEBHOOK_URL`) — sends a structured summary notification to a Slack or Teams channel after triage. Auto-highlights CRITICAL/HIGH true positives. Available on `triage`, `pull`, and `watch`.
- **`solsoc watch`** — continuously monitors a SIEM and triages new alerts as they arrive, at a configurable interval (`--interval`). Sends webhook notifications automatically on CRITICAL/HIGH TPs. Press Ctrl+C to stop.
- **`solsoc report`** — generates a daily or weekly executive summary HTML report from a JSON triage results file. Includes TP/FP/review breakdown, top MITRE techniques, and full results table.
- **Reinforced prompt** — rewrote `SYSTEM_PROMPT` with chain-of-thought reasoning instructions, 3 few-shot examples (TP, FP, NEEDS_REVIEW), anti-hallucination rules, and a more specific senior analyst role. Significantly improves consistency across all LLMs.
- 30 new unit tests (101 total, all passing).

## [1.0.0] — 2026-09-10

### Added
- **Wazuh API integration** (`solsoc pull wazuh`) — pull alerts directly from Wazuh REST API. Authenticates via Bearer token, maps rule levels (1–15) to severity, supports SSL verification toggle.
- **Microsoft Sentinel integration** (`solsoc pull sentinel`) — pull incidents via Azure SDK. Supports both service principal (tenant/client/secret) and `az login` session (DefaultAzureCredential). Install Azure extras with `pip install "solsoc[sentinel]"`.
- **Splunk integration** (`solsoc pull splunk`) — pull results via Splunk REST API using async search jobs. Supports custom SPL queries via `--query` or `SPLUNK_QUERY` env var.
- **`solsoc pull` command** — new CLI subcommand that fetches, triages, and reports in one step. Supports all output formats (`table`, `json`, `html`) and `--batch` control.
- All credentials configurable via `.env` file or CLI flags (CLI overrides `.env`).
- 27 new unit tests (71 total, all passing).

## [0.3.0] — 2026-09-10

### Added
- **MITRE ATT&CK mapping** — each alert is now mapped to the most specific ATT&CK technique (e.g. `T1110.001 - Password Guessing`). Shown in terminal output and HTML report. Set to `null` for false positives or alerts with no applicable technique.
- **HTML report output** (`--format html`, `--output report.html`) — a self-contained, shareable HTML file with a summary stats row and a full color-coded results table. Auto-detected from `.html` file extension on `--output`.
- 11 new unit tests (44 total, all passing).

## [0.2.0] — 2026-09-10

### Added
- **Batch size control** (`--batch N`, default: 10) — limits how many alerts are sent to the LLM per batch, preventing rate-limit bursts on large alert sets. Use `--batch 1` for the safest mode.
- **Confidence score** — the LLM now returns a 0–100 confidence score alongside each verdict. Shown as a color-coded column in the terminal output (green ≥80%, yellow 50–79%, red <50%) and included in JSON export.
- **Progress bar** — Rich progress bar displays real-time triage progress when processing multiple alerts.
- 22 new unit tests (33 total, all passing).

## [0.1.0] — 2026-09-09

### Initial release
- AI-powered SOC alert triage via CLI (`solsoc triage <file>`)
- Auto-detects JSON and CSV alert formats (Wazuh, Splunk, Microsoft Sentinel, generic)
- Supports OpenAI, Anthropic (Claude), and Google Gemini — configurable via `--provider`
- Verdict per alert: `TRUE_POSITIVE`, `FALSE_POSITIVE`, or `NEEDS_REVIEW`
- Severity assessment independent from the SIEM's reported severity
- Rich terminal table output and JSON export (`--format json`, `--output <file>`)
- stdin support: `cat alerts.json | solsoc triage -`
- Example alert files for Wazuh, Splunk, and Microsoft Sentinel in `examples/`
- GitHub Actions CI (Python 3.9–3.12 matrix + ruff lint)
- MIT with Commons Clause license
