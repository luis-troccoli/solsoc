# Changelog

All notable changes to SolSOC are documented here.

## [2.0.0] — 2026-12-27

### Fixed
- **Wazuh** — alerts are read from the Wazuh indexer (`wazuh-alerts-*`, port 9200). The server API on port 55000 does not expose alerts. **Update `WAZUH_URL`, `WAZUH_USER` and `WAZUH_PASSWORD` to your indexer's.**
- **Microsoft Sentinel** — incidents come from the Azure REST API (`2024-03-01`) instead of the SDK, newest first, with clear errors for missing roles and wrong workspaces.
- **Splunk** — oneshot search instead of job polling. The default query is now `search index=notable` (Enterprise Security), and `{limit}` is no longer replaced in custom queries: the limit is added for you.
- **JSON parser** — reads Wazuh's native `alerts.json` (one object per line) and OpenSearch exports, and maps Wazuh rule levels to severities.
- **REST API** — `POST /triage` and `POST /explain` rejected every request with a 422. `/health` reports the real version.
- **`.env`** — read from the folder you run SolSOC in. A pip install only looked inside `site-packages`. `SOLSOC_API_KEY` and `SOLSOC_DB_PATH` set in `.env` now apply from the start; the API was open until its first triage.
- **Correlation and watchlist** — hosts and users are read from nested fields, such as Wazuh's `agent.name` and `data.dstuser`. Wazuh alerts were never grouped or scored by host.
- **`solsoc stats --siem`** — ignores upper and lower case.
- **Sentinel extra and Docker image** — both failed to install because they asked for an Azure package version that does not exist. SolSOC no longer needs that package.
- **Gemini** — the default model is `gemini-3.8-flash` (was `gemini-1.5-flash`). `explain`, `--correlate` and `patterns` failed with Gemini and now work.

### Added
- Connectors accept a `since` cursor (oldest first, so bursts larger than the limit are not skipped) and `test_connection()`.

## [1.9.1] — 2026-09-15

### Added
- **Threat scoring & watchlist (`solsoc watchlist`)** — every triage run automatically scores hosts and users based on TRUE_POSITIVE results. Scores decay over 30 days (exponential half-life). Entities above the threshold (100 pts) appear on the watchlist and are flagged automatically in future triage prompts: "web-01 is on the watchlist — threat score: 847 (12 TPs in the last 30 days)." Scoring: CRITICAL=100pts, HIGH=50pts, MEDIUM=20pts, LOW=5pts.

```bash
solsoc watchlist                    # all entities with scores
solsoc watchlist --top 10           # top 10 most risky
solsoc watchlist --host web-01      # history for a specific host
solsoc watchlist --user john.smith  # history for a specific user
solsoc watchlist --type host        # only hosts
solsoc watchlist --last 7           # last 7 days only
```

- 13 new unit tests (229 total, all passing).

## [1.9.0] — 2026-09-15

### Added
- **`solsoc patterns` — attack pattern detection** — analyzes triage history in SQLite and detects multi-stage attack progressions across separate sessions. Looks for MITRE technique chains that suggest coordinated campaigns (e.g. Initial Access → Lateral Movement → Exfiltration). Each detected pattern gets a narrative LLM assessment: "what happened, in what order, and what the attacker was likely trying to achieve." Requires at least 2 separate triage sessions and 2 distinct MITRE technique stages by default.

```bash
solsoc patterns                      # last 7 days
solsoc patterns --last 14            # last 14 days
solsoc patterns --last 30 --min-sessions 3
```

- 12 new unit tests (216 total, all passing).

## [1.8.0] — 2026-09-15

### Added
- **Alert correlation (`--correlate`)** — groups related alerts into incidents based on shared host, user, and time window. Each incident gets a combined LLM assessment: "what is happening across these alerts as a whole" rather than individual verdicts. Use `--correlate-window N` to control the time window in minutes (default: 15). Output shows incidents as grouped panels with MITRE techniques, combined severity, and a single recommended action per incident. Uncorrelated alerts are shown separately.

```bash
solsoc triage alerts.json --correlate
solsoc triage alerts.json --correlate --correlate-window 30
solsoc pull wazuh --since 8h --correlate
```

- 16 new unit tests (204 total, all passing).

## [1.7.2] — 2026-09-15

### Added
- **`Dockerfile` + `docker-compose.yml`** — production-ready deployment. Services included: `solsoc-api` (REST API on `:8080`), `solsoc-watch-wazuh`, `solsoc-watch-sentinel`, `solsoc-watch-splunk` (one container per SIEM), `solsoc-watch-multi` (Wazuh + Sentinel in a single container), and `n8n` (workflow automation connected to SolSOC API). All share a persistent SQLite volume.
- **`.dockerignore`** — keeps image size minimal.
- **`solsoc watch` multi-SIEM** — now accepts multiple SIEMs in one command: `solsoc watch wazuh sentinel --interval 60`. Fetches in parallel using the same `fetch_all` engine as `solsoc pull`.

## [1.7.1] — 2026-09-15

### Added
- **`solsoc tune`** — analyzes your interactive triage history (SQLite) to detect patterns where you consistently override the LLM. For each pattern (minimum 3 occurrences), SolSOC suggests a concrete fix and asks Y/N before applying: FP patterns get a `.solsocignore` rule added automatically; escalation patterns get a context update suggestion. The more you use `solsoc interactive`, the better `solsoc tune` gets.
- **API expanded (`solsoc serve`)** — new endpoints: `POST /explain` (deep-dive explanation for any alert), `GET /sessions` (list all past sessions), `GET /sessions/{id}` (results for a specific session), `DELETE /sessions/{id}` (delete a session). API key authentication via `X-API-Key` header — set `SOLSOC_API_KEY` in `.env` (leave blank for open localhost access).
- 11 new unit tests (188 total, all passing).

## [1.7.0] — 2026-09-15

### Added
- **Ticket export (#1)** (`--ticket jira|pagerduty|servicenow`) — automatically creates tickets for every TRUE_POSITIVE after triage. Each ticket includes verdict, severity, confidence, MITRE technique, reason, recommended action, and LLM reasoning. Credentials configured via `.env`. Works on both `triage` and `pull`.
- **Multiple SIEMs in parallel (#5)** — `solsoc pull wazuh sentinel splunk` now accepts multiple SIEM names in one command. Alerts are fetched in parallel using `concurrent.futures`, deduplicated by ID, and triaged as a unified set.
- **`solsoc serve` — REST API (#13)** — starts a local FastAPI server with Swagger UI at `/docs`. Endpoints: `POST /triage`, `GET /stats`, `GET /health`. Enables integration with n8n, Shuffle, Zapier, or any HTTP client. Install extras with `pip install 'solsoc[api]'`.
- 11 new unit tests (177 total, all passing).

## [1.6.0] — 2026-09-15

### Added
- **Threat intelligence auto-enrichment (#12)** — if `VIRUSTOTAL_API_KEY` and/or `ABUSEIPDB_API_KEY` are set in `.env`, SolSOC automatically extracts IPs, domains, and file hashes from each alert and queries the respective TI sources before sending the alert to the LLM. The enrichment context ("203.0.113.45 — AbuseIPDB: 89% confidence, 312 reports in last 30 days") is injected into the prompt, significantly improving verdict accuracy. No flag needed — just add the API keys. Both services have free tiers (VirusTotal: 4 req/min, AbuseIPDB: 1000 req/day).
- **`--executive` flag (#10)** — generates a plain-English briefing instead of the technical triage table. No jargon, no alert IDs, no "TRUE_POSITIVE" — just "3 threats confirmed today, the most critical was an unauthorized access attempt on the payments server at 2am." Available in terminal output and as an HTML file (`--executive --output briefing.html`). Designed to be sent directly to a CISO or manager.
- 20 new unit tests (166 total, all passing).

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
