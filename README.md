<p align="center">
  <img src="https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/solsoc-logo.jpg" alt="SolSOC logo" />
</p>

<h1 align="center">SolSOC</h1>

<p align="center">
  <strong>AI-powered SOC alert triage. Cut through the noise, surface what matters.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/license-MIT%20with%20Commons%20Clause-green" />
  <img src="https://github.com/luis-troccoli/solsoc/actions/workflows/ci.yml/badge.svg" />
  <img src="https://img.shields.io/github/v/release/luis-troccoli/solsoc" />
</p>

---

SolSOC is an open-source CLI that takes a batch of SIEM alerts, sends each one to an LLM of your choice, and returns a structured verdict: **TRUE_POSITIVE**, **FALSE_POSITIVE**, or **NEEDS_REVIEW** — with a severity assessment, a one-line reason, and a recommended next action.

No vendor lock-in. No enterprise license. You bring your own API key.

---

## The problem

SOC analysts face hundreds of alerts every shift. Most are false positives or low-value noise. Manually triaging each one is slow, repetitive, and exhausting — and it's exactly the kind of work that causes real threats to slip through.

Enterprise SIEMs like Splunk ES Premier and Microsoft Sentinel now ship AI triage agents — but they cost thousands per month and are locked to their own ecosystems.

SolSOC brings the same capability to any team, for free, regardless of which SIEM they use.

---

## Features

| Feature | Description |
|---|---|
| 🔍 Auto-detects format | Supports JSON and CSV — no flags needed for common exports |
| 🏢 Context-aware triage | Organization context (industry, compliance, business hours) injected into every LLM prompt for more accurate verdicts |
| 🧙 Onboarding wizard | Set up your org context once on first run — never asked again |
| 🌐 Threat intelligence | Auto-enriches alerts with VirusTotal and AbuseIPDB reputation data — just add API keys to `.env` |
| 📣 Executive briefing | `--executive` — plain-English output for CISOs and managers, no technical jargon |
| 🔌 Direct SIEM pull | `solsoc pull wazuh sentinel splunk` — fetch from one or multiple SIEMs in parallel |
| 👁️ Live monitoring | `solsoc watch wazuh sentinel` — continuously monitor one or more SIEMs simultaneously |
| 🎫 Ticket export | `--ticket jira\|pagerduty\|servicenow` — auto-creates tickets for every TRUE_POSITIVE |
| 🛰️ REST API | `solsoc serve` — local FastAPI server with Swagger UI for HTTP integrations |
| 🐳 Docker ready | `Dockerfile` + `docker-compose.yml` — deploy with n8n for full automation |
| 🔗 Alert correlation | `--correlate` — groups related alerts into incidents by host/user/time and generates a combined LLM assessment |
| 🎯 Threat scoring | `solsoc watchlist` — auto-scores hosts and users from TP history, flags repeat offenders with decaying scores |
| 🤖 Multi-LLM | OpenAI, Anthropic (Claude), and Google Gemini — configurable per run |
| 🧠 Reinforced prompt | Chain-of-thought reasoning, 4 few-shot examples (including ambiguous cases), temporal awareness, and anti-hallucination rules |
| 🔍 Auditable reasoning | Every verdict includes a `reasoning` field showing the LLM's step-by-step thinking |
| 📊 Structured verdicts | TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW with severity + reason + action |
| 🎯 MITRE ATT&CK mapping | Each alert is mapped to the most specific ATT&CK sub-technique |
| 📈 Confidence score | 0–100% confidence per verdict, color-coded in terminal output |
| 🔎 Output filters | `--filter verdict=TP --filter severity=HIGH` — show only what matters |
| 🕐 Time range filter | `--from "8:00am" --to "4:00pm"` — triage alerts from a specific window |
| 🚫 `.solsocignore` | Skip alerts that are always noise in your environment |
| 👁️ Interactive mode | `solsoc interactive` — review each LLM verdict one by one and override if needed |
| 📅 Scheduled runs | `solsoc schedule` — automate triage via cron or Windows Task Scheduler |
| 📊 Stats & history | `solsoc stats` — aggregated stats from all past sessions stored in SQLite |
| 🔍 Alert explain | `solsoc explain <id>` — deep-dive investigation guide for any alert |
| 🔔 Slack / Teams webhook | Auto-notify your team channel after every triage run |
| 📋 Executive reports | `solsoc report --period daily/weekly` — shareable HTML summary for your manager |
| 🖥️ Rich terminal output | Color-coded table with summary stats and progress bar |
| 📄 JSON export | Machine-readable output for piping into scripts or SOAR playbooks |
| 🌐 HTML report | Shareable visual report for your team or manager (`--format html`) |
| 📦 Batch control | `--batch N` limits API calls per batch to avoid rate-limit bursts |
| 📥 stdin support | Pipe alerts directly: `cat alerts.json \| solsoc triage -` |

---

## Quick start

```bash
pip install solsoc
```

Create a file named `.env` in the folder you will run SolSOC from, with your API key:

```env
ANTHROPIC_API_KEY="your_anthropic_key_here"
```

```bash
solsoc triage alerts.json
```

That's it.

---

## Installation

### From PyPI (recommended)

```bash
pip install solsoc
```

### REST API extras

```bash
pip install "solsoc[api]"
```

### Microsoft Sentinel extras

```bash
pip install "solsoc[sentinel]"
```

Only needed if you sign in to Sentinel with `az login`. A service principal works without it.

### Docker

```bash
cp .env.example .env
# Add your API keys to .env

# REST API on :8080
docker compose up solsoc-api

# Watch a single SIEM continuously
docker compose up solsoc-watch-wazuh

# Watch multiple SIEMs in separate containers
docker compose up solsoc-watch-wazuh solsoc-watch-sentinel

# One container watching Wazuh + Sentinel in parallel
docker compose up solsoc-watch-multi

# Full stack — API + n8n workflow automation
docker compose up
```

Swagger UI: `http://localhost:8080/docs` · n8n editor: `http://localhost:5678`

All containers share a persistent SQLite volume — `solsoc stats` sees data from every container.

### From source

```bash
git clone https://github.com/luis-troccoli/solsoc.git
cd solsoc
pip install -e .
```

---

## Configuration

Create a `.env` file in the folder you run SolSOC from and add at least one API key. [`.env.example`](https://github.com/luis-troccoli/solsoc/blob/main/.env.example) lists every setting:

```env
ANTHROPIC_API_KEY="your_anthropic_key_here"
OPENAI_API_KEY="your_openai_key_here"
GEMINI_API_KEY="your_gemini_key_here"
```

Get your keys here:
- Anthropic — https://console.anthropic.com
- OpenAI — https://platform.openai.com
- Google Gemini — https://aistudio.google.com

---

## Usage

### First run — onboarding wizard

The first time you run any SolSOC command, a setup wizard appears:

```
Welcome to SolSOC! Let's set up your environment context.

  Industry / sector: financial services
  Organization size: 2000 employees
  Infrastructure: Azure
  Compliance frameworks: SOC 2, DORA
  Business hours: 8:00am-6:00pm CET
  Remote work policy: no
  High-value assets: payment-server-*, db-prod-*

✓ Configuration saved to ~/.solsoc/config.toml
```

Every question is optional — press Enter to skip. This context is injected into every triage prompt automatically. A 3am login means something very different in a "no remote work" bank than in a global tech company.

```bash
# Update your config anytime
solsoc config

# Show current config
solsoc config --show

# Override context for a single run
solsoc triage alerts.json --context "healthcare, on-premise, 24/7 operations"
```

### Basic triage

```bash
# JSON file (auto-detects format)
solsoc triage alerts.json

# CSV export from Splunk
solsoc triage splunk_export.csv

# From stdin
cat alerts.json | solsoc triage -
```

### Choose your LLM

```bash
solsoc triage alerts.json --provider anthropic   # default
solsoc triage alerts.json --provider openai
solsoc triage alerts.json --provider gemini
```

### Filter results

```bash
# Show only true positives
solsoc triage alerts.json --filter verdict=TP

# Combine filters
solsoc triage alerts.json --filter verdict=TP --filter severity=HIGH

# Works with pull too
solsoc pull wazuh --filter verdict=TP --filter severity=CRITICAL
```

### Filter by time range

```bash
solsoc triage alerts.json --from "8:00am" --to "12:00pm"
solsoc pull wazuh --from "10:00pm" --to "6:00am"
solsoc triage alerts.json --from "2026-09-10 8:00am" --to "2026-09-10 4:00pm"
solsoc triage alerts.json --from "08:00" --to "16:00"
```

### Shift handoff — review what happened while you were away

```bash
# Just arrived? Triage everything from the last 15 hours
solsoc pull wazuh --since 15h

# Last 8 hours, only true positives
solsoc pull sentinel --since 8h --filter verdict=TP

# Works with triage too
solsoc triage alerts.json --since 8h
```

> **Tip:** For continuous monitoring during your shift, use `solsoc watch` — it polls the SIEM at a configurable interval and only processes new alerts since the last run.

### Executive briefing for managers

```bash
# Plain-English summary in terminal — no technical jargon
solsoc triage alerts.json --executive

# Save as HTML to send to your CISO or manager
solsoc triage alerts.json --executive --output briefing.html
```

Instead of a technical table, you get:

> *"Out of 12 security alerts analyzed, 2 were confirmed as real threats requiring attention — including 1 critical issue requiring immediate action. 3 are currently under investigation. 7 were identified as false alarms."*

### Threat intelligence enrichment

Add your API keys to `.env` and SolSOC automatically enriches every alert with external reputation data before triaging:

```env
VIRUSTOTAL_API_KEY="your_key"    # https://virustotal.com (free tier: 4 req/min)
ABUSEIPDB_API_KEY="your_key"     # https://abuseipdb.com (free tier: 1000 req/day)
```

No flags needed — if the keys are present, enrichment runs automatically. SolSOC extracts IPs, domains, and file hashes from each alert and injects the reputation context into the LLM prompt:

```
203.0.113.45 — AbuseIPDB: 89% confidence, 312 reports in last 30 days (country: RU)
203.0.113.45 — VirusTotal: 12 malicious, 3 suspicious out of 89 engines
```

### Export to ticket

```bash
# Create Jira tickets for all TRUE_POSITIVEs after triage
solsoc triage alerts.json --ticket jira

# PagerDuty
solsoc triage alerts.json --ticket pagerduty

# ServiceNow
solsoc triage alerts.json --ticket servicenow
```

Configure credentials in `.env` (see `.env.example`).

### Pull from multiple SIEMs at once

```bash
# Fetch from Wazuh and Sentinel in parallel, triage unified results
solsoc pull wazuh sentinel --since 15h

# All three SIEMs
solsoc pull wazuh sentinel splunk --limit 100 --filter verdict=TP
```

### Live monitoring

```bash
# Monitor a single SIEM
solsoc watch wazuh --interval 60

# Monitor multiple SIEMs simultaneously in one command
solsoc watch wazuh sentinel --interval 60

# All three SIEMs in parallel
solsoc watch wazuh sentinel splunk --interval 30

# With Slack notifications for critical findings
solsoc watch sentinel --interval 120 --webhook https://hooks.slack.com/services/xxx
```

### REST API

```bash
solsoc serve                 # http://localhost:8080
solsoc serve --port 9000     # custom port
```

Needs the `api` extra (see [Installation](#installation)). Open `http://localhost:8080/docs` for interactive Swagger UI.

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Service status and version |
| `POST` | `/triage` | Triage a list of alerts |
| `POST` | `/explain` | Deep-dive explanation for an alert |
| `GET` | `/sessions` | List all past triage sessions |
| `GET` | `/sessions/{id}` | Results for a specific session |
| `DELETE` | `/sessions/{id}` | Delete a session |
| `GET` | `/stats` | Aggregated stats |

Set `SOLSOC_API_KEY` in `.env` to require `X-API-Key` header on all requests.

```bash
curl -X POST http://localhost:8080/triage \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-key" \
  -d '{"alerts": [{"id": "a1", "title": "Brute force detected"}], "provider": "anthropic"}'
```

### Threat scoring & watchlist

Every triage run automatically scores hosts and users based on TRUE_POSITIVE results. Scores decay over 30 days. Entities above the threshold appear on the watchlist and are flagged automatically in future triage prompts.

```bash
solsoc watchlist                      # all entities with scores
solsoc watchlist --top 10             # top 10 most risky
solsoc watchlist --host web-server-01 # history for a specific host
solsoc watchlist --user john.smith    # history for a specific user
solsoc watchlist --type host --last 7 # hosts only, last 7 days
```

See the [watchlist screenshot](#screenshots).

Watchlisted entities are automatically flagged in future triage prompts — the LLM receives context like "web-server-01 is on the watchlist — threat score: 150 (2 TRUE_POSITIVE(s) in the last 30 days)" before analyzing any new alert involving that entity.

### Attack pattern detection

```bash
# Detect multi-stage attack patterns across the last 7 days
solsoc patterns

# Extend the lookback window
solsoc patterns --last 14
solsoc patterns --last 30 --min-sessions 3
```

SolSOC analyzes your triage history and looks for MITRE technique progressions that suggest a coordinated attack campaign across time. See the [patterns screenshot](#screenshots).

Requires at least 2 separate triage sessions and 2 distinct MITRE technique stages.

### Alert correlation

```bash
# Group related alerts into incidents and generate a combined assessment
solsoc triage alerts.json --correlate

# Custom time window (default: 15 minutes)
solsoc triage alerts.json --correlate --correlate-window 30

# Try it on the sample incident
solsoc triage examples/incident_alerts.json --correlate
```

Instead of seeing 10 individual alerts, you see incidents. See the [correlation screenshot](#screenshots).

Alerts are grouped when they share the same host or user within the time window. Each incident gets a combined LLM assessment that treats the alerts as one story, not individual events.

> **Current limits:** `--correlate` works with `solsoc triage`, not with `pull` or `watch`. Correlation and the watchlist read the host and user from top-level fields such as `host`, `hostname`, `user` or `username`. Nested ones, such as Wazuh's `agent.name`, are not read yet.

### Auto-tune — improve accuracy over time

```bash
solsoc tune
```

SolSOC analyzes your `solsoc interactive` history and detects patterns where you consistently override the LLM. For each pattern it suggests a fix and asks before applying:

```
Pattern 1 of 2
─────────────────────────────────────────
Observation: LLM said TRUE_POSITIVE — you marked FALSE_POSITIVE 8 times
             Alert pattern: "Antivirus definition update"
Suggestion:  Add to .solsocignore:
               title:"Antivirus definition update"

Apply this suggestion? [Y/n]: y
✅ Rule added to .solsocignore
```

### Interactive triage

```bash
solsoc interactive alerts.json
solsoc interactive alerts.json --output session.json
```

Commands: `A` Accept · `R` Reject (FP) · `N` Needs review · `S` Skip · `Q` Quit

### Suppress known noise with `.solsocignore`

Create a `.solsocignore` file in your project directory:

```
# Skip AV updates — always noise in this environment
title:"Antivirus definition update"

# Skip successful logins from the jump host
title:"User login success" source:jump-host-01

# Skip a specific alert by ID
id:wazuh-1748392500.56789
```

```bash
solsoc triage alerts.json           # .solsocignore applied automatically
solsoc triage alerts.json --no-ignore   # bypass for this run
```

### Scheduled runs

```bash
solsoc schedule add wazuh --interval 6h
solsoc schedule add sentinel --at "8:00am,8:00pm"
solsoc schedule add wazuh --interval 6h --webhook https://hooks.slack.com/...
solsoc schedule add sentinel --at "8:00am" --email security@company.com
solsoc schedule list
solsoc schedule stop wazuh
solsoc schedule stop --all
```

### Stats

```bash
solsoc stats
solsoc stats --last 7
solsoc stats --siem WAZUH
solsoc stats --last 30 --siem SENTINEL
```

### Explain an alert

```bash
solsoc triage alerts.json --format json --output results.json
solsoc explain wazuh-001 --from-file results.json
solsoc explain sentinel-a1b2c3 --from-file results.json --provider openai
```

### Export results

```bash
solsoc triage alerts.json --format json --output results.json
solsoc triage alerts.json --format html --output report.html
```

### Executive reports

```bash
solsoc triage alerts.json --format json --output results.json
solsoc report results.json --period daily --output daily-report.html
solsoc report results.json --period weekly --output weekly-report.html
```

---

## SIEM integrations

### Wazuh

```bash
solsoc pull wazuh --limit 100
solsoc pull wazuh --url https://wazuh.example.com:9200 --username indexer-user --password secret
solsoc pull wazuh --url https://wazuh.example.com:9200 --format html --output report.html
solsoc pull wazuh --url https://wazuh.example.com:9200 --no-verify-ssl
```

Use the Wazuh **indexer** URL (port 9200) and an indexer user. The server API on port 55000 does not expose alerts.

**Required:** `WAZUH_URL`, `WAZUH_USER`, `WAZUH_PASSWORD`
**Optional:** `WAZUH_VERIFY_SSL` (default: `true`)

---

### Microsoft Sentinel

```bash
solsoc pull sentinel --limit 50
solsoc pull sentinel \
  --subscription-id your-sub-id \
  --resource-group your-rg \
  --workspace-name your-workspace
```

**Required:** `SENTINEL_SUBSCRIPTION_ID`, `SENTINEL_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_NAME`
**Service principal:** `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`. Without them SolSOC uses your `az login` session, which needs the `sentinel` extra.

---

### Splunk

```bash
solsoc pull splunk --limit 100
solsoc pull splunk \
  --url https://splunk.example.com:8089 \
  --username admin \
  --password secret \
  --query 'search index=security sourcetype=alert severity=high earliest=-1h'
```

**Required:** `SPLUNK_URL`, `SPLUNK_USER`, `SPLUNK_PASSWORD`
**Optional:** `SPLUNK_QUERY` (default: `search index=notable`, the Enterprise Security notable events), `SPLUNK_VERIFY_SSL`

---

## Output

### Terminal

Wazuh alerts:

![SolSOC terminal output — Wazuh](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/wazuh-report-screenshot.png)

Sentinel alerts:

![SolSOC terminal output — Sentinel](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/sentinel-report-screenshot.png)

### HTML report

```bash
solsoc triage alerts.json --format html --output report.html
```

![SolSOC HTML report](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/html-report-screenshot.png)

### JSON

```json
{
  "total": 5,
  "true_positives": 2,
  "false_positives": 1,
  "needs_review": 2,
  "provider": "anthropic",
  "results": [
    {
      "alert_id": "wazuh-001",
      "alert_title": "Brute force attack detected",
      "verdict": "TRUE_POSITIVE",
      "severity": "HIGH",
      "reasoning": "15 failed SSH attempts against root from a single external IP in 30 seconds is a textbook brute-force pattern. Root is a high-value target and the speed rules out human error. No benign explanation exists for this pattern from an external IP.",
      "reason": "Rapid sequential SSH failures from an external IP against root is a clear automated brute-force attack.",
      "recommended_action": "Block the source IP at the firewall and review authentication logs for any successful logins.",
      "confidence_score": 95,
      "mitre_technique": "T1110.001 - Brute Force: Password Guessing",
      "provider": "anthropic",
      "error": null
    }
  ]
}
```

---

## Screenshots

**Alert correlation** (`--correlate`): related alerts grouped into incidents, each with one assessment.

![Alert correlation](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/correlation-screenshot.png)

**Executive briefing** (`--executive`): the same results in plain English.

![Executive briefing](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/executive-briefing-screenshot.png)

**Watchlist** (`solsoc watchlist`): hosts and users ranked by confirmed threats.

![Threat scores and watchlist](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/watchlist-screenshot.png)

**Attack patterns** (`solsoc patterns`): technique chains across separate triage sessions.

![Attack pattern detection](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/patterns-screenshot.png)

**REST API** (`solsoc serve`): interactive docs at `/docs`.

![REST API docs](https://raw.githubusercontent.com/luis-troccoli/solsoc/main/assets/api-docs-screenshot.png)

<sub>These five come from SolSOC 1.9.2 running on sample alerts from [`examples/`](https://github.com/luis-troccoli/solsoc/blob/main/examples). The verdicts, assessments and session dates in them are sample data, not output from a live model. The captures under [Output](#output) are from runs with Anthropic.</sub>

---

## Example files

```bash
solsoc triage examples/wazuh_alerts.json
solsoc triage examples/splunk_alerts.csv
solsoc triage examples/sentinel_alerts.json
solsoc triage examples/incident_alerts.json --correlate
```

---

## Command reference

### `solsoc triage`

| Option | Description | Default |
|---|---|---|
| `source` | Alert file (JSON/CSV) or `-` for stdin | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |
| `--format`, `-f` | `table` \| `json` \| `html` | `table` |
| `--output`, `-o` | Save to file (`.json` or `.html`) | stdout |
| `--input-format` | Force `json` or `csv` (skips auto-detect) | auto |
| `--batch`, `-b` | Alerts per batch | `10` |
| `--filter` | Filter results: `verdict=TP`, `severity=HIGH` (repeatable) | none |
| `--since` | Alerts from the last X time: `15h`, `8h`, `30m`, `2d` | none |
| `--from` | Start of time range: `"8:00am"`, `"08:00"`, `"2026-09-10 8:00am"` | none |
| `--to` | End of time range (same formats as `--from`) | none |
| `--webhook`, `-w` | Slack/Teams webhook URL | env var |
| `--no-ignore` | Skip `.solsocignore` filtering | off |
| `--context` | Override org context for this run | config file |
| `--executive` | Plain-English output for CISOs and managers | off |
| `--ticket` | Create tickets for TPs: `jira` \| `pagerduty` \| `servicenow` | none |
| `--correlate` | Group related alerts into incidents with combined LLM assessment | off |
| `--correlate-window` | Time window in minutes for correlation | `15` |

---

### `solsoc pull`

| Option | Description | Default |
|---|---|---|
| `siem(s)` | `wazuh` `sentinel` `splunk` — space-separated, one or more | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |
| `--limit`, `-l` | Max alerts to pull from the SIEM | `100` |
| `--batch`, `-b` | Alerts per triage batch | `10` |
| `--format`, `-f` | `table` \| `json` \| `html` | `table` |
| `--output`, `-o` | Save to file | stdout |
| `--filter` | Filter results: `verdict=TP`, `severity=HIGH` (repeatable) | none |
| `--since` | Alerts from the last X time: `15h`, `8h`, `30m`, `2d` | none |
| `--from` | Start of time range | none |
| `--to` | End of time range | none |
| `--webhook`, `-w` | Slack/Teams webhook URL | env var |

> **On `--limit`:** controls how many alerts are fetched per run. For continuous monitoring, `solsoc watch` is more appropriate.

**Wazuh / Splunk flags:** `--url`, `--username`, `--password`, `--no-verify-ssl`
**Sentinel flags:** `--subscription-id`, `--resource-group`, `--workspace-name`, `--tenant-id`, `--client-id`, `--client-secret`
**Splunk only:** `--query`, `-q`

---

### `solsoc watch`

| Option | Description | Default |
|---|---|---|
| `siem(s)` | `wazuh` `sentinel` `splunk` — space-separated, one or more | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |
| `--interval`, `-i` | Polling interval in seconds | `60` |
| `--batch`, `-b` | Alerts per triage batch | `10` |
| `--webhook`, `-w` | Webhook URL — auto-notifies on CRITICAL/HIGH TPs | none |

```bash
solsoc watch wazuh --interval 60
solsoc watch wazuh sentinel --interval 60
solsoc watch wazuh sentinel splunk --interval 30
```

---

### `solsoc explain`

| Option | Description | Default |
|---|---|---|
| `alert-id` | Alert ID from a previous triage run | required |
| `--from-file`, `-f` | JSON results file to look up the alert in | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |

---

### `solsoc interactive`

| Option | Description | Default |
|---|---|---|
| `source` | Alert file (JSON/CSV) or `-` for stdin | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |
| `--output`, `-o` | Save analyst decisions to JSON file | `interactive_session.json` |
| `--no-ignore` | Skip `.solsocignore` filtering | off |

---

### `solsoc schedule`

| Action | Description |
|---|---|
| `add <siem>` | Add a schedule for a SIEM |
| `list` | Show all active schedules |
| `stop <siem>` | Remove a schedule |
| `stop --all` | Remove all schedules |

| Option | Description |
|---|---|
| `--interval` | Relative interval: `6h`, `2h`, `30m` |
| `--at` | Fixed times: `"8:00am,8:00pm"` or `"08:00,20:00"` |
| `--provider`, `-p` | LLM provider |
| `--limit`, `-l` | Max alerts per run |
| `--webhook`, `-w` | Webhook URL for notifications |
| `--email`, `-e` | Email address for notifications |

---

### `solsoc report`

| Option | Description | Default |
|---|---|---|
| `results-file` | JSON file from a previous triage run | required |
| `--period` | `daily` \| `weekly` | `daily` |
| `--output`, `-o` | Save HTML report to file | stdout |

---

### `solsoc stats`

| Option | Description |
|---|---|
| `--last`, `-l` | Show stats for the last N days |
| `--siem`, `-s` | Filter by SIEM, in uppercase as it is stored: `WAZUH` \| `SENTINEL` \| `SPLUNK` |

---

### `solsoc watchlist`

| Option | Description | Default |
|---|---|---|
| `--top`, `-n` | Show only top N entities by score | all |
| `--host` | Show history for a specific host | — |
| `--user` | Show history for a specific user | — |
| `--last`, `-l` | Look back N days | `30` |
| `--type`, `-t` | Filter by type: `host` \| `user` | both |

---

### `solsoc patterns`

Detect multi-stage attack patterns across past triage sessions.

| Option | Description | Default |
|---|---|---|
| `--last`, `-l` | Look back N days | `7` |
| `--provider`, `-p` | LLM provider for assessment | `anthropic` |
| `--min-techniques` | Minimum distinct MITRE stages to flag a pattern | `2` |
| `--min-sessions` | Minimum separate triage sessions to flag a pattern | `2` |

---

### `solsoc tune`

```bash
solsoc tune
```

Analyzes `solsoc interactive` history and suggests `.solsocignore` rules for patterns where you consistently override the LLM. Asks Y/N before applying each suggestion.

---

### `solsoc serve`

| Option | Description | Default |
|---|---|---|
| `--host` | Host to bind to | `127.0.0.1` |
| `--port`, `-p` | Port to listen on | `8080` |
| `--reload` | Auto-reload on code changes (dev mode) | off |

Requires the `api` extra (see [Installation](#installation)). Set `SOLSOC_API_KEY` in `.env` for authentication.

---

### `solsoc config`

```bash
solsoc config           # re-run the setup wizard
solsoc config --show    # show current configuration
solsoc config --reset   # start the wizard from scratch
```

---

### `solsoc version`

```bash
solsoc version
```

---

## Cost

SolSOC doesn't charge anything — you pay only for the LLM API calls you make, billed directly by your provider.

As a reference: triaging 5 alerts with Claude Sonnet costs roughly **$0.04 per run** (~$0.008 per alert). A full shift of 50 alerts would cost around **$0.40**.

Costs vary by provider — Gemini Flash and GPT-4o Mini are significantly cheaper if budget is a concern.

---

## Contributing

Contributions are welcome — bug reports, feature suggestions, and code fixes. Read [`CONTRIBUTING.md`](https://github.com/luis-troccoli/solsoc/blob/main/CONTRIBUTING.md) before submitting a PR.

By contributing, you agree to the Contributor License Agreement in [`LICENSE`](https://github.com/luis-troccoli/solsoc/blob/main/LICENSE).

```bash
git clone https://github.com/luis-troccoli/solsoc.git
cd solsoc
pip install -e ".[dev]"
pytest tests/
```

---

## License

MIT with Commons Clause — free to use and distribute. You may not sell this software or offer it as a hosted service without explicit written permission from the author.

For commercial licensing: ltrocc@gmail.com

---

*Built by [Luis Troccoli](https://github.com/luis-troccoli) — Cloud Security Engineer / DevSecOps.*
*If SolSOC saves you time, give it a ⭐ — it helps others find it.*
