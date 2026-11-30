# Publish to GitHub and deploy

## Part A: Put the code on GitHub

1. **Rename the folder** to `security-monitoring-dashboard` (not `...-stage2`).
2. Install Git for Windows from https://git-scm.com if `git --version` does not work.
3. On https://github.com click **New repository**. Name it `security-monitoring-dashboard`.
   Leave "Add a README" **unticked** (you already have one). Click **Create repository**.
4. Open PowerShell **inside the project folder** and run:

```powershell
git config --global user.name "Your Name"
git config --global user.email "you@example.com"   # or your GitHub no-reply address

git init
git branch -M main
git add .
git status
```

5. Read the `git status` list. It should show your code and `data/sample_logs/...`. It must
   **not** show `.venv`, `venv`, `*.db` or `__pycache__`. (They are in `.gitignore`.)

```powershell
git commit -m "SOC Monitor: log parsing, detection, dashboard, SQLite, PDF reports"
git remote add origin https://github.com/YOUR-USERNAME/security-monitoring-dashboard.git
git push -u origin main
```

A browser window may ask you to sign in to GitHub the first time. Refresh your repo page
to see the files.

## Part B: Deploy free on Streamlit Community Cloud

1. Go to https://share.streamlit.io and sign in with GitHub.
2. Click **Create app** and choose **From existing repo**.
3. Set: Repository = your repo, Branch = `main`, Main file path = `app.py`.
4. Click **Advanced settings**:
   - Python version: **3.12**
   - Secrets: paste exactly `SOC_PUBLIC_DEMO = "1"`
5. Click **Deploy**. The first build takes a few minutes. You get a public URL.

### Why `SOC_PUBLIC_DEMO = "1"` matters
Without it, anyone on the internet could save their uploaded logs to the shared database
and other visitors would see them on the History page. With it, uploads are analysed
in memory only and nothing is stored. Visitors can still use all the sample logs, upload their
own files and build PDF reports.

### Good to know
- The free tier **sleeps** after inactivity, so the first visit may take about 30 seconds.
- Files on the server are temporary, so the database would reset on restart anyway.
- Anyone can open the URL. Do not put real data in it.

## Part C: Polish for your portfolio

- Add the live URL near the top of `README.md`.
- Take 3 or 4 screenshots (Overview, Alerts, PDF), put them in `assets/`, and link them in
  the README's screenshots section.
- Pin the repo on your GitHub profile and describe it in one line:
  "Simulated SIEM: log parsing, rule-based threat detection, dashboard and PDF reporting
  (Python, Streamlit, SQLite)."
- Rehearse with `DEMO.md`.
