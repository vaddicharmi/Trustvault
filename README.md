# TrustVault

Secure document sharing with server-side authorization, immediate share revocation, and an HMAC-chained audit trail.

## Project structure

```text
backend/             Flask application and public page routes
frontend/
  static/            Styles and browser interactions
  templates/         Jinja HTML pages
tests/               Application tests
instance/            Local database and private uploaded files
```

## Local setup (Windows PowerShell)
```powershell
cd path\to\TrustVault
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```
Edit `.env`: replace both secrets with long random values. Keep `.env` private. To enable email confirmation, successful-login notifications, and password recovery, configure `MAIL_SERVER`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_DEFAULT_SENDER`, and `PUBLIC_BASE_URL` with your email provider and public site URL. Use TLS or SSL and keep email credentials private. Without SMTP settings, these messages cannot be delivered.
```powershell
flask --app backend.app init-db
flask --app backend.app run --debug
```
Open http://127.0.0.1:5000
New accounts must confirm their email using a single-use link, valid for 24 hours, before logging in. Unverified accounts can request a fresh link from the login page. Existing accounts created before email confirmation was added remain usable. Each successful password login triggers a security notification email; mail delivery failure does not block sign-in and is reported in the app log and user interface. The login page's "Remember me" option keeps the session for 30 days using a protected cookie; passwords are stored as salted hashes, never as plain text. Password-reset links are single-use and expire after 30 minutes. Run `flask --app backend.app init-db` after updating an existing database to create the token tables.

## Test
```powershell
pytest -q
```

## Admin
Register an ordinary account first, then run:
```powershell
flask --app backend.app promote-admin
```
This is a terminal-only operator action; users cannot self-assign admin.

## Verify audit integrity
```powershell
flask --app backend.app verify-audit
```

## Deployment
Render blueprint is in `render.yaml` and uses the free web-service tier without a managed database or persistent disk. This is a public demo only: the local SQLite database and uploaded files are erased when the free service spins down, restarts, or redeploys, and the service may take about a minute to wake after inactivity. Set strong independent `SECRET_KEY` and `AUDIT_HMAC_KEY` secrets, and configure SMTP plus `PUBLIC_BASE_URL` in Render for email confirmation, sign-in notifications, and password recovery. Use paid persistent storage and a managed database before storing important documents.

## Security notes
Read [THREATS.md](THREATS.md). This is a project starter, not a certified production document vault. View-only cannot stop screenshots or copies of already displayed content.
