# TrustVault

Secure document sharing with server-side authorization, immediate share revocation, and an HMAC-chained audit trail.

## Local setup (Windows PowerShell)
```powershell
cd path\to\TrustVault
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```
Edit `.env`: replace both secrets with long random values. Keep `.env` private.
```powershell
flask --app app init-db
flask --app app run --debug
```
Open http://127.0.0.1:5000

## Test
```powershell
pytest -q
```

## Admin
Register an ordinary account first, then run:
```powershell
flask --app app promote-admin
```
This is a terminal-only operator action; users cannot self-assign admin.

## Verify audit integrity
```powershell
flask --app app verify-audit
```

## Deployment
Render blueprint is in `render.yaml`. Create a Render account, connect your private GitHub repo, and deploy the blueprint. Confirm persistent disk is mounted and `COOKIE_SECURE=1`. Set strong independent `SECRET_KEY` and `AUDIT_HMAC_KEY` secrets. Configure database migrations/backups before real confidential use.

## Security notes
Read [THREATS.md](THREATS.md). This is a project starter, not a certified production document vault. View-only cannot stop screenshots or copies of already displayed content.
