# AI Assistance Log

Keep this file honest and update it while building. Do not claim you performed a test, deployment, or review unless you actually did it.

## 2026-12-08 — Initial scaffold
- Asked AI to scaffold TrustVault with Flask, SQLAlchemy, private file storage, server-side access checks, view/download permissions, revocation, audit logging, tests, and deployment configuration.
- AI design choice: opaque UUID document IDs plus server-side database authorization; no public bearer file links.
- Review/correction: a hidden frontend button is not authorization. Each view/download route independently checks the current active share.
- Review/correction: a view permission cannot be treated as download permission. The download route explicitly requires `download`.
- Review/correction: revocation must be checked on every request, so a previously working document URL does not preserve access.
- Limitation recorded: browser display cannot prevent screenshots or saving displayed content; “view-only” is a server permission boundary, not DRM.

## Add your real work below
For every AI-assisted change, record:
1. The prompt or suggestion.
2. What was wrong, incomplete, insecure, or unverified.
3. The change you made.
4. The test or manual check you personally ran and its result.
