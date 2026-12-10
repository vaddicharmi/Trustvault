# TrustVault Threat Model

## Assets
Confidential uploaded files; account credentials and sessions; sharing permissions; audit history; integrity keys.

## Trust boundaries
The browser is untrusted. Every file operation is authorized in Flask before the server opens a private storage path. Files are stored outside `frontend/static/`; opaque UUIDs are identifiers, not authorization.

## Threats and mitigations
| Threat | Mitigation | Proof / test |
|---|---|---|
| Guessing/changing document IDs (IDOR) | `accessible_document()` checks owner/admin or an active share on every view/download request; unknown and unauthorized IDs return no file | `test_private_by_default_and_idor_blocked` |
| Direct API calls bypassing UI | Authorization lives in route handlers, not templates or JavaScript | Security tests call routes directly |
| Reuse of old URL after revoke | No bearer download URL; authenticated request re-queries active share each time | `test_revoke_blocks_previously_working_access` |
| View-only user downloads | Download route requires permission `download`; view route does not grant download route access | `test_view_permission_cannot_download` |
| Non-owner shares/revokes/deletes | Mutations call `owned_document()` before changing state | Add/execute negative tests for each mutation |
| Password disclosure | Werkzeug salted password hashing; password hash only stored | Inspect database; no plaintext password field |
| Unverified account access | New accounts must use a single-use, expiring email link before login; only token hash stored | `test_registration_requires_confirming_email_before_login` |
| Unnoticed account sign-in | Send a notification after valid password authentication; SMTP failure does not interrupt login | `test_successful_login_sends_notification_but_failed_login_does_not` |
| Session theft / CSRF | HttpOnly, SameSite cookies; optional 30-day remember cookie; secure cookies in production; Flask-WTF CSRF on forms | Verify response cookie flags and CSRF rejection in production |
| Password reset abuse | Generic reset response, random single-use token, only token hash stored, 30-minute expiry, SMTP delivery | `test_password_reset_is_single_use_and_updates_password`; `test_forgot_password_response_does_not_disclose_unknown_accounts` |
| Malicious upload / path traversal | Extension allowlist, `secure_filename`, random server-side storage name, size cap, storage outside public directory | Upload tests for invalid extension and traversal names |
| Audit alteration | HMAC-SHA256 chained entries; ORM rejects update/delete; `flask verify-audit` checks chain | `test_audit_rows_are_immutable`; run CLI verification |
| Unauthorized audit viewing | Owner-only document audit route; admin-only global audit route | Add/execute audit authorization tests |

## Important limitations and production hardening
- HMAC chaining makes tampering detectable only while the HMAC key remains secret. A database administrator who can rewrite the database and obtain the key can forge history. Keep the key in a secret manager and periodically anchor the latest hash in an independently controlled system.
- ORM immutability is an application-layer control, not protection against direct SQL/database superusers. For stronger guarantees, use database permissions/triggers and an external write-once log.
- Concurrent audit writers require a database transaction lock/serialization strategy. Use PostgreSQL transactions and lock the audit head row (or a dedicated sequence/lock) before production-scale concurrent writes.
- Revocation prevents future server requests. It cannot erase a copy already downloaded, a screenshot, browser cache, or content already displayed. “View only” is not DRM.
- The free Render blueprint is a public demo only: local SQLite and uploaded files are lost on spin-down, restart, or redeploy. Production needs persistent private storage, backups, TLS, rate limiting, malware scanning, monitoring, and tested restore procedures.
- Email confirmation and password recovery require trusted SMTP configuration and a correct `PUBLIC_BASE_URL`; rate limiting and MFA are not implemented.
- This starter does not implement antivirus scanning or content-disarm/reconstruction.
