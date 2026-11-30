# SOC Monitor: Demo Walkthrough

A script you can follow to show someone how the dashboard works, using one fictional
dataset (`data/sample_logs/demo_incident.csv`). Everything in it is invented. The
IP addresses come from reserved documentation ranges and no real system is involved.

Estimated time: 5 to 7 minutes.

---

## 1. The 30-second pitch

> "This is a small, simulated SIEM, which is a Security Information and Event
> Management tool. It reads authentication logs, which are records of who tried to log
> in, from where, and whether it worked. It applies detection rules to spot attacks
> such as password guessing, saves the results in a database, and produces a PDF
> incident report. It is an educational project. It is not a production SIEM and it
> uses only fictional data."

---

## 2. Start the app

```powershell
py -m streamlit run app.py
```

In the **left sidebar**:
1. Under **Source**, choose **Sample logs**.
2. In the dropdown, choose **`demo_incident.csv`**.

---

## 3. The story behind the data

Kijani Logistics (fictional) has one Tuesday, 24 November 2026. The log has 39 events.
Say this out loud before you click anything:

| Time | What happens | Is it an attack? | Rule that should catch it |
|---|---|---|---|
| 02:10 to 03:05 | `svc_backup` logs in 3 times in the night from `192.168.1.200` | Probably not (a scheduled job), but worth checking | **R4b** Off-hours login |
| 08:02 to 08:11 | Staff log in normally from their own workstations | No | none |
| 08:14 | `peter` mistypes his password twice, then logs in | No | none (below the threshold) |
| 08:20 to 08:22 | `203.0.113.45` tries 11 passwords in about 2 minutes against 6 accounts: admin, root, vincent, musyoki, test, john | **Yes** | **R1** brute force, **R4a** password spraying |
| 08:22 | The same IP **succeeds** as `john` after 4 failures | **Yes, the worst moment** | **R3** success after failures (Critical) |
| 08:20 to 08:41 | `admin` is attacked from 3 different IPs | **Yes** | **R2** account under attack (High) |
| 09:00 to 09:16 | `198.51.100.77` tries `wangari` once every 4 minutes | **Yes**, a slow attack | **R2** (Medium). R1 misses it |
| 09:30 to 16:55 | Normal activity continues | No | none |

The point to make: **the dashboard should alert on the attacks and stay quiet about the
innocent activity.** Peter's two typos and the normal logins produce no alert.

---

## 4. Walk through the pages

### Overview page
What you see: five number cards, the top 3 alerts, and charts.

Expected numbers (check them against your screen):

| Card | Value |
|---|---|
| Events parsed | **39** |
| Failed logins | **21** (54% of events) |
| Unique source IPs | **11** |
| Alerts | **6** |
| Critical / High | **4** |

Say: "Out of 39 events, 21 failed. The tool found 6 suspicious patterns and 4 of them
are urgent." Point at the severity chart and the top-IPs chart. The chart shows
`203.0.113.45` with 11 failures, far above everyone else.

### Alerts page
What you see: a table of the 6 alerts, with filters.

1. Open the first alert, the **Critical** one (R3, `john`). Read the **Description**: "`john` logged
   in from 203.0.113.45 after 4 failed attempts... may be compromised."
2. Show **Recommended action** (reset credentials, end sessions, review activity). Say:
   "A good alert tells the analyst what to do next, not only that something happened."
3. Show **Evidence**, which is the actual log lines behind the alert. Say: "Every alert
   can be traced back to the raw events, so an analyst can verify it."
4. Use the filters: untick everything except **High**, then type `admin` in the search box.
   Say: "An analyst can narrow thousands of alerts down to the ones that matter."
5. Click **Download as CSV** and say it can be opened in Excel.

### Timeline and events page
What you see: events over time, and the alerts plotted on a time axis.

Say: "The burst of red failures at about 08:20 is the attack. We can see exactly when it
started and stopped." Scroll to the event explorer to show the raw rows.

### Saving and the History page
1. In the sidebar click **Save to database**. It changes to "This log is saved in the database".
2. Open **History**. Say: "Results are stored in SQLite, so an analyst can come back to
   them. The same file is stored only once, so clicking Save twice does not duplicate it."
3. Switch Source to **Saved analyses** to show it reloads from the database.

### PDF report page
1. Click **Build PDF report**, then **Download PDF**.
2. Open the PDF and walk through it: executive summary, severity chart, alert table, the
   recommended actions with evidence, top IPs and accounts, and the timeline.

Say: "This is what you would hand to a manager after an incident."

---

## 5. Show that bad input is handled safely

1. In the sidebar, choose Source: **Sample logs** and file **`malformed_sample.csv`**.
2. A warning appears: **"5 of 7 lines could not be parsed"**, with a reason and line
   number for each, such as `Invalid IP address '999.999.1.1'` and
   `Unknown event_type 'LOGIN_LOCKED'`.

Say: "The tool validates every field. Bad rows are skipped and explained, never
silently accepted, and one bad row does not crash the whole file."

---

## 6. Two quick experiments (they make a good demo)

**Why did R1 miss the slow attack on `wangari`?**
R1 needs 5 failures within 10 minutes. The slow attack spread them over 16 minutes, so R1 stays
silent, but R2 (5 failures against one account within 30 minutes) catches it. Say: "Different
rules catch different attack styles. That is why a SIEM uses several."

**What happens if we change the sensitivity?**
Open `config/detection_rules.py`, change `BRUTE_FORCE_IP_THRESHOLD = 5` to `3`, and rerun the
app. More IPs become suspicious. Say: "This is the core trade-off in detection: lower
thresholds catch more attacks but raise more false alarms." Change it back afterwards.

---

## 7. Questions you may be asked

**Is this a real SIEM?**
No. It is a simulated educational project that shows the core ideas: collecting logs,
detecting with rules, alerting, and reporting.

**Does it use real data or monitor real systems?**
No. All data is fictional, and it only reads files you upload.

**How does it detect attacks?**
With rule-based thresholds in a time window, such as "5 failures from one IP in 10 minutes".
There is no machine learning. The rules are readable and the thresholds are configurable.

**Can it produce false alarms?**
Yes. For example, `svc_backup` at 2 am is flagged although it is a normal scheduled job. The
analyst's job is to confirm or dismiss. The tool recommends an action but never blocks anything.

**How is it kept secure?**
Uploads are limited by file type, size and line count. Every field is validated. Log text is
never run as HTML or SQL (all database queries are parameterized). Text going into the PDF
and CSV is escaped.

**What are the limitations?**
It handles two authentication log formats (sshd-style text and CSV), works on one file at a
time, has no live log streaming, and has no user login of its own.

---

## 8. Checklist before you present

- [ ] `py -m pytest` shows all tests passing
- [ ] The Overview shows 39 events, 21 failures, 11 IPs, 6 alerts
- [ ] The Critical alert is `john` (R3)
- [ ] The PDF downloads and opens
- [ ] You can explain in one sentence why the `peter` typos did not alert
