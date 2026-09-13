<p align="center">
  <img src="assets/solsoc-logo.jpg" alt="SolSOC logo" />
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
| 🔌 Direct SIEM pull | `solsoc pull wazuh/sentinel/splunk` — fetch, triage, and report in one command |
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
| 👁️ Live monitoring | `solsoc watch` — continuously monitor a SIEM and triage new alerts as they arrive |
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

```bash
cp .env.example .env
# Edit .env and add your API key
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

### Microsoft Sentinel extras

```bash
pip install "solsoc[sentinel]"
```

### From source

```bash
git clone https://github.com/luis-troccoli/solsoc.git
cd solsoc
pip install -e .
```

---

## Configuration

Copy `.env.example` to `.env` and add at least one API key:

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

# Show only critical and high severity (combine filters)
solsoc triage alerts.json --filter verdict=TP --filter severity=HIGH

# Short aliases work too
solsoc triage alerts.json --filter verdict=FP
solsoc triage alerts.json --filter severity=info

# Works with pull too
solsoc pull wazuh --filter verdict=TP --filter severity=CRITICAL
```

### Filter by time range

```bash
# Triage only alerts from this morning
solsoc triage alerts.json --from "8:00am" --to "12:00pm"

# Night shift
solsoc pull wazuh --from "10:00pm" --to "6:00am"

# Specific date + time
solsoc triage alerts.json --from "2026-09-10 8:00am" --to "2026-09-10 4:00pm"

# 24h format also works
solsoc triage alerts.json --from "08:00" --to "16:00"
```

### Shift handoff — review what happened while you were away

```bash
# Just arrived? Triage everything from the last 15 hours
solsoc pull wazuh --since 15h

# Last 8 hours, only true positives
solsoc pull sentinel --since 8h --filter verdict=TP

# Last 30 minutes
solsoc pull splunk --since 30m

# Last 2 days
solsoc pull wazuh --since 2d

# Works with triage too (for file-based alerts with timestamps)
solsoc triage alerts.json --since 8h
```

> **Tip:** For continuous monitoring during your shift, use `solsoc watch` instead — it polls the SIEM at a configurable interval and only processes new alerts since the last run.

### Interactive triage

```bash
# Review each alert one by one — accept, reject, or override the LLM verdict
solsoc interactive alerts.json

# Save analyst decisions to a file
solsoc interactive alerts.json --output session.json
```

Commands during interactive mode: `A` Accept · `R` Reject (FP) · `N` Needs review · `S` Skip · `Q` Quit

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
# .solsocignore is applied automatically
solsoc triage alerts.json

# Skip ignore file for this run
solsoc triage alerts.json --no-ignore
```

### Scheduled runs

```bash
# Run every 6 hours
solsoc schedule add wazuh --interval 6h

# Run at specific times daily (12h or 24h both work)
solsoc schedule add sentinel --at "8:00am,8:00pm"
solsoc schedule add splunk --at "08:00,14:00,20:00"

# With webhook notification
solsoc schedule add wazuh --interval 6h --webhook https://hooks.slack.com/...

# With email notification
solsoc schedule add sentinel --at "8:00am" --email security@company.com

# List active schedules
solsoc schedule list

# Stop a schedule
solsoc schedule stop wazuh
solsoc schedule stop --all
```

### Stats

```bash
# All-time stats
solsoc stats

# Last 7 days
solsoc stats --last 7

# Filter by SIEM
solsoc stats --siem wazuh
solsoc stats --last 30 --siem sentinel
```


### Explain an alert

```bash
# First run triage and save results to JSON
solsoc triage alerts.json --format json --output results.json

# Then get a deep-dive explanation for any alert by ID
solsoc explain wazuh-001 --from-file results.json
solsoc explain sentinel-a1b2c3 --from-file results.json --provider openai
```

### Slack / Teams notifications

```bash
# Send a summary to your team channel after triage
solsoc triage alerts.json --webhook https://hooks.slack.com/services/xxx

# Or set it in .env and it runs automatically
# SLACK_WEBHOOK_URL="https://hooks.slack.com/services/xxx"
solsoc pull wazuh --limit 100

# Works with pull too — auto-notifies on CRITICAL/HIGH TPs
solsoc pull sentinel --webhook https://hooks.slack.com/services/xxx
```

### Live monitoring

```bash
# Monitor Wazuh and triage new alerts every 60 seconds
solsoc watch wazuh --interval 60

# With Slack notifications for critical findings
solsoc watch sentinel --interval 120 --webhook https://hooks.slack.com/services/xxx

# Custom interval and provider
solsoc watch splunk --interval 30 --provider openai
```

### Executive reports

```bash
# Generate a daily report from triage results
solsoc triage alerts.json --format json --output results.json
solsoc report results.json --period daily --output daily-report.html

# Weekly report
solsoc report results.json --period weekly --output weekly-report.html
```

### Export results

```bash
# JSON to stdout
solsoc triage alerts.json --format json

# Save JSON to file
solsoc triage alerts.json --format json --output results.json

# HTML report
solsoc triage alerts.json --format html --output report.html
```

### Control batch size

```bash
# 5 alerts per batch (default: 10)
solsoc triage alerts.json --batch 5

# One at a time — safest on rate limits
solsoc triage alerts.json --batch 1
```

---

## SIEM integrations

Pull alerts directly from your SIEM without exporting files first. SolSOC fetches, normalizes, triages, and reports in one step.

### Wazuh

```bash
# Via env vars (set WAZUH_URL, WAZUH_USER, WAZUH_PASSWORD in .env)
solsoc pull wazuh --limit 100

# Via CLI flags
solsoc pull wazuh --url https://wazuh.example.com:55000 --username wazuh-wui --password secret

# With HTML report
solsoc pull wazuh --url https://wazuh.example.com:55000 --format html --output report.html

# Skip SSL verification (self-signed certs)
solsoc pull wazuh --url https://wazuh.example.com:55000 --no-verify-ssl
```

**Required:** `WAZUH_URL`, `WAZUH_USER`, `WAZUH_PASSWORD`
**Optional:** `WAZUH_VERIFY_SSL` (default: `true`)

---

### Microsoft Sentinel

```bash
# Via env vars (set SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE_NAME in .env)
solsoc pull sentinel --limit 50

# Via CLI flags
solsoc pull sentinel \
  --subscription-id your-sub-id \
  --resource-group your-rg \
  --workspace-name your-workspace

# With service principal (CI/CD — no az CLI session needed)
solsoc pull sentinel \
  --subscription-id your-sub-id \
  --resource-group your-rg \
  --workspace-name your-workspace \
  --tenant-id your-tenant \
  --client-id your-client-id \
  --client-secret your-secret
```

**Required:** `SENTINEL_SUBSCRIPTION_ID`, `SENTINEL_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_NAME`
**Optional:** `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` (falls back to `az login` if not set)

---

### Splunk

```bash
# Via env vars (set SPLUNK_URL, SPLUNK_USER, SPLUNK_PASSWORD in .env)
solsoc pull splunk --limit 100

# Via CLI flags
solsoc pull splunk \
  --url https://splunk.example.com:8089 \
  --username admin \
  --password secret

# Custom SPL query
solsoc pull splunk \
  --url https://splunk.example.com:8089 \
  --query 'search index=security sourcetype=alert severity=high earliest=-1h'
```

**Required:** `SPLUNK_URL`, `SPLUNK_USER`, `SPLUNK_PASSWORD`
**Optional:** `SPLUNK_QUERY` (default: `index=main` last 24h), `SPLUNK_VERIFY_SSL`

---

## Output

### Terminal

Wazuh alerts:

![SolSOC terminal output — Wazuh](assets/wazuh-report-screenshot.png)

Sentinel alerts:

![SolSOC terminal output — Sentinel](assets/sentinel-report-screenshot.png)

### HTML report

```bash
solsoc triage alerts.json --format html --output report.html
```

![SolSOC HTML report](assets/html-report-screenshot.png)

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

## Example files

The `examples/` folder has ready-to-use alert files so you can test SolSOC without a real SIEM:

```bash
solsoc triage examples/wazuh_alerts.json
solsoc triage examples/splunk_alerts.csv
solsoc triage examples/sentinel_alerts.json
```

---

## Command reference

### `solsoc triage`

```
solsoc triage <source> [options]
```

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

---

### `solsoc pull`

```
solsoc pull <siem> [options]
```

| Option | Description | Default |
|---|---|---|
| `siem` | `wazuh` \| `sentinel` \| `splunk` | required |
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

> **On `--limit`:** this controls how many alerts are fetched from the SIEM per run. For continuous monitoring, `solsoc watch` is more appropriate — it polls at a configurable interval and only processes new alerts, so there's never a large spike.

**Wazuh / Splunk flags:** `--url`, `--username`, `--password`, `--no-verify-ssl`
**Sentinel flags:** `--subscription-id`, `--resource-group`, `--workspace-name`, `--tenant-id`, `--client-id`, `--client-secret`
**Splunk only:** `--query`, `-q`

---

### `solsoc explain`

```
solsoc explain <alert-id> [options]
```

Deep-dive investigation guide for a specific alert from a previous triage run.

| Option | Description | Default |
|---|---|---|
| `alert-id` | Alert ID from a previous triage run | required |
| `--from-file`, `-f` | JSON results file to look up the alert in | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |

```bash
solsoc triage alerts.json --format json --output results.json
solsoc explain wazuh-001 --from-file results.json
```

---

### `solsoc watch`

```
solsoc watch <siem> [options]
```

Continuously monitor a SIEM and triage new alerts as they arrive. Press `Ctrl+C` to stop.

| Option | Description | Default |
|---|---|---|
| `siem` | `wazuh` \| `sentinel` \| `splunk` | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |
| `--interval`, `-i` | Polling interval in seconds | `60` |
| `--batch`, `-b` | Alerts per triage batch | `10` |
| `--webhook`, `-w` | Webhook URL — auto-notifies on CRITICAL/HIGH TPs | none |

Same SIEM-specific flags as `solsoc pull`.

---

### `solsoc report`

```
solsoc report <results-file> [options]
```

Generate a daily or weekly executive summary HTML report from a triage results file.

| Option | Description | Default |
|---|---|---|
| `results-file` | JSON file from a previous triage run | required |
| `--period` | `daily` \| `weekly` | `daily` |
| `--output`, `-o` | Save HTML report to file | stdout |

```bash
solsoc triage alerts.json --format json --output results.json
solsoc report results.json --period daily --output report.html
```


### `solsoc interactive`

```
solsoc interactive <source> [options]
```

| Option | Description | Default |
|---|---|---|
| `source` | Alert file (JSON/CSV) or `-` for stdin | required |
| `--provider`, `-p` | `anthropic` \| `openai` \| `gemini` | `anthropic` |
| `--input-format` | Force `json` or `csv` | auto |
| `--output`, `-o` | Save analyst decisions to JSON file | `interactive_session.json` |
| `--no-ignore` | Skip `.solsocignore` filtering | off |

---

### `solsoc schedule`

```
solsoc schedule <action> [siem] [options]
```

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
| `--provider`, `-p` | LLM provider | `anthropic` |
| `--limit`, `-l` | Max alerts per run | `50` |
| `--webhook`, `-w` | Webhook URL for notifications | |
| `--email`, `-e` | Email address for notifications | |

---

### `solsoc stats`

```
solsoc stats [options]
```

| Option | Description |
|---|---|
| `--last`, `-l` | Show stats for the last N days |
| `--siem`, `-s` | Filter by SIEM: `wazuh` \| `sentinel` \| `splunk` |

---

### `solsoc config`

Manage your organization context configuration.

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

---

## Cost

SolSOC doesn't charge anything — you pay only for the LLM API calls you make, billed directly by your provider.

As a reference: triaging 5 alerts with Claude Sonnet costs roughly **$0.04 per run** (~$0.008 per alert). A full shift of 50 alerts would cost around **$0.40**.

Costs vary by provider — Gemini Flash and GPT-4o Mini are significantly cheaper if budget is a concern.

---

## Contributing

Contributions are welcome — bug reports, feature suggestions, and code fixes. Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) before submitting a PR.

By contributing, you agree to the Contributor License Agreement in [`LICENSE`](./LICENSE).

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
