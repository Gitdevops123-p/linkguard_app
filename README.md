# LinkGuard: stage 1

## Run on Windows (PowerShell, inside this folder)

    python -m venv venv
    venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000 and press Ctrl+C in PowerShell to stop.

If activation is blocked, run this once in the same window, then activate again:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned

## Files
- app.py: web server and API
- checks.py: RDAP, certificate, rules and scoring
- safety.py: input cleaning and SSRF protection
- templates/index.html: the web page

The points and limits in checks.py are starting values. Tune them after testing.

## CHALLENGES
See [CHALLENGES.md](CHALLENGES.md) for problems faced and how they were solved.