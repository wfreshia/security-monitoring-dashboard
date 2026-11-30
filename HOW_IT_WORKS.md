# How SOC Monitor Works (and why it exists)

## The purpose, in plain words

Every system that asks for a username and password keeps a **log**: a record of who tried
to log in, from which address, at what time, and whether it worked. Attackers leave traces in
these logs. For example, a program guessing passwords produces dozens of failed logins in a
few seconds. Nobody can read thousands of lines by hand.

**SOC Monitor reads the logs for you, spots patterns that look like attacks, and explains
each one with a recommended action.** This is what security teams do all day in a
**SOC** (Security Operations Center) using a **SIEM** (Security Information and Event
Management) tool. This project is a small, educational version of that idea. It is not a
production SIEM, and all its data is fictional.

What it shows about you as a student: log analysis, detection logic, secure input handling,
databases, testing and reporting, which are all practical security skills.

---

## The journey of one log file

```
  upload / sample file
          |
          v
  1. VALIDATE   parsing/validators.py     Is it an allowed type, small enough, real text?
          |
          v
  2. PARSE      parsing/log_parser.py     Turn each line into a structured Event
          |                               (timestamp, ip, username, success/failure)
          v
  3. DETECT     detection/rules.py        Run 5 rules over the events -> list of Alerts
          |
          v
  4. SHOW       pages/*.py + utils/       Overview, Alerts, Timeline charts and tables
          |
          +--> 5. SAVE    database/db.py           Keep results in SQLite (optional)
          |
          +--> 6. REPORT  reports/pdf_report.py    Build the downloadable PDF
```

### Step 1: Validate (never trust an upload)
A user could upload anything: a huge file, an `.exe` renamed to `.log`, or text with
hostile content. `validate_upload()` checks the extension against an allow-list, a 5 MB size
limit, a line limit, that the file is not binary, and that it is valid UTF-8. The filename
is only ever a label. It is never used to build a file path.

### Step 2: Parse (messy text into clean data)
Computers can't reason about a sentence like
`2026-11-24 08:22:40,203.0.113.45,john,LOGIN_SUCCESS`. They need fields. The parser detects
the format (sshd-style text or CSV) and checks every field:
- the timestamp must be a real date and time,
- the IP address must be a valid IPv4/IPv6 address (using Python's `ipaddress` module),
- the event type must be `LOGIN_SUCCESS` or `LOGIN_FAILED`,
- the username must be made of safe characters.

Rows that fail are **skipped and reported with a reason**. One bad row never crashes the
whole file. The result is a **Pandas DataFrame**, which is a table that is easy to filter
and group.

### Step 3: Detect (the rules)
Each rule is a function that takes the table and returns alerts.

| Rule | In plain words | Default threshold | Severity |
|---|---|---|---|
| **R1** Brute force | Many failures from **one IP** quickly | 5 failures in 10 min | High (Critical at 25) |
| **R2** Account under attack | Many failures against **one account** | 5 failures in 30 min | Medium (High if 3+ IPs) |
| **R3** Success after failures | A login **succeeds** after repeated failures (the password may have been guessed) | 3 failures in 15 min, same IP and account | **Critical** |
| **R4a** Password spraying | One IP failing against **many different accounts** | 4 accounts in 30 min | High |
| **R4b** Off-hours login | A successful login **between 00:00 and 05:00** | any | Medium |

**The sliding window idea.** To decide "5 failures within 10 minutes", the code keeps two
pointers over the sorted timestamps, a `start` and an `end`. It moves `start` forward while
the gap between the two is larger than 10 minutes, then counts what is left. If the count
reaches the threshold, that is an alert. See `_find_episodes()` in `detection/rules.py`.
Overlapping windows are merged, so one long attack gives **one** alert, not hundreds.

**Why thresholds are in a config file.** `config/detection_rules.py` holds the numbers. This
is the central trade-off in detection:
- **lower** thresholds catch more attacks but cause more **false positives** (false alarms),
- **higher** thresholds cause fewer false alarms but may **miss** real attacks.

**Why several rules.** In the demo, `wangari` is attacked slowly, one try every 4 minutes.
R1 needs 5 failures in 10 minutes, so it misses this. R2 needs 5 failures in 30 minutes, so it
catches it. Different rules catch different attack styles.

### Step 4: Show
Streamlit builds the web pages from Python. `utils/analytics.py` contains the calculations
(counts, filters) and **no** Streamlit code, so the logic can be tested without a browser.
The pages only display the results. Keeping logic and display separate is a core software
engineering habit.

### Step 5: Save
SQLite stores uploads, events and alerts in three tables. Every query uses `?`
placeholders (**parameterized queries**), so log content can never be run as SQL. This
defends against **SQL injection**. Identical files are stored once, using a SHA-256 hash of
the content.

### Step 6: Report
`reports/pdf_report.py` builds the PDF with reportlab. Text that comes from the log is
escaped before it enters the PDF, because reportlab reads markup and hostile log content
could otherwise break or alter the report.

---

## Security ideas used in this project (good to explain)

| Idea | Where |
|---|---|
| **Input validation**: check everything that comes from outside | validators, parser |
| **Allow-lists** instead of block-lists | file extensions, event types |
| **Resource limits**: size, line count and row caps stop denial-of-service by huge files | settings.py, report caps |
| **Parameterized SQL**: prevents SQL injection | database/db.py |
| **Output escaping**: prevents markup and CSV-formula injection | Streamlit `st.text`, PDF `_safe()`, CSV export |
| **Least data**: the public demo does not store uploads | `SOC_PUBLIC_DEMO` |
| **Fail safely**: bad input is reported, never fatal | parser error handling |

---

## What it does NOT do (be honest about this)

- It reads files. It does not collect logs live.
- Detection is rule-based with fixed thresholds. There is no machine learning.
- It understands two authentication log formats.
- It has no user accounts or login of its own.
- It recommends actions but never blocks anything.
- It is not tested at production scale.

---

## Where to look in the code

| I want to understand... | Open this file |
|---|---|
| How a line becomes an event | `parsing/log_parser.py` (`parse_csv_row`, `parse_line`) |
| How an attack is detected | `detection/rules.py` (`_find_episodes`, `detect_brute_force_ip`) |
| Where the numbers come from | `utils/analytics.py` (`summarize`) |
| How results are stored | `database/db.py` (`save_analysis`) |
| How the PDF is built | `reports/pdf_report.py` (`build_report`) |
| The tests that prove it works | `tests/` (run `py -m pytest`) |
