# SOC Monitor

A simulated, educational security-monitoring dashboard. It parses
authentication logs, runs rule-based detections, and shows the results in a
Streamlit UI. **Not a production SIEM. All data is fictional.**

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m data.generate_samples      # regenerate the fictional sample logs
streamlit run app.py
python -m pytest                     # run the tests
```

## Documentation

- [HOW_IT_WORKS.md](HOW_IT_WORKS.md): purpose, data flow, detection rules and security ideas
- [DEMO.md](DEMO.md): presenter walkthrough
- [DEPLOY.md](DEPLOY.md): GitHub and deployment steps

## Demo

See [DEMO.md](DEMO.md) for a step-by-step walkthrough using `data/sample_logs/demo_incident.csv`,
a fictional day with one attack story per detection rule.

## Supported log formats

The format is detected per file from its first line.

| Format | Example |
|---|---|
| sshd-style text | `2026-03-14 09:12:03 sshd[1234]: Failed password for admin from 203.0.113.45 port 52114 ssh2` |
| CSV with a header row | `timestamp,ip_address,username,event_type` then `2026-03-14 09:12:03,203.0.113.45,admin,LOGIN_FAILED` |

CSV rules: comma-separated, header required, column order free and names case-insensitive
(aliases: `source_ip`/`ip`, `user`, `event`). `event_type` must be `LOGIN_SUCCESS` or `LOGIN_FAILED`.
Timestamps are `YYYY-MM-DD HH:MM:SS` (or ISO `T` form) without a time zone. IPs must be valid IPv4/IPv6.
Rows that fail validation are skipped and reported with their line number and reason; a header with a
missing or duplicate column rejects the whole file with one explanation.

## Pages

| Page | What it shows |
|---|---|
| Overview | KPIs, top alerts, severity / rule / top-IP charts |
| Alerts | Filterable alert table, evidence, recommendations, CSV export |
| Timeline & events | Events and alerts over time, raw event explorer |
| History | Saved analyses, alerts per log, repeat-offender IPs, open / delete |
| PDF report | Build and download a multi-page incident report for the loaded analysis |

Pick a sample log, upload your own (`.log`, `.txt`, `.csv`, max 5 MB), or reopen a saved analysis in the sidebar.
Click **Save to database** to keep an analysis in `data/security_events.db` (SQLite, git-ignored).
Identical files are stored once, and storage is capped at 50 analyses (`MAX_SAVED_ANALYSES`).

## Layout

```
app.py              router + sidebar (data source)
pages/              one file per page
parsing/            log parser (sshd + CSV) and upload validators
detection/          detection rules (R1, R2, R3, R4a, R4b)
reports/pdf_report.py  PDF report builder (reportlab)
database/db.py      SQLite storage (uploads, events, alerts)
config/             settings and tunable detection thresholds
utils/analytics.py  pure data logic (tested)   utils/charts.py  Plotly figures
data/               sample log generator and fictional logs
tests/              parser, rules, analytics, database, PDF report
```

## Security notes

- Public deployments should set `SOC_PUBLIC_DEMO=1`, which disables saving so uploads are never shared between visitors.

- Uploads: extension allow-list, size and line caps, binary and UTF-8 checks; the filename is only ever a display label.
- Log content is attacker-controlled, so it is never rendered as HTML, and CSV exports neutralize spreadsheet formulas.
- PDF report: log-derived text is XML-escaped, stripped of control characters and truncated before it reaches reportlab (which parses markup); row counts are capped; the output file name is generated, never taken from the upload.
- Database: every query is parameterized, foreign keys and CHECK constraints are enforced, saves are single transactions, and storage is capped.

## Status

- [x] Stage 1 structure  - [x] Stage 2 parsing  - [x] Stage 3 detection  - [x] Stage 4 dashboard
- [x] Stage 5 SQLite storage  - [x] Stage 6 PDF reports
