import io
from pathlib import Path
from backend.app import db, User, Document, Share, AuditLog, EmailVerification
from datetime import datetime, timezone
from urllib.parse import urlsplit
def register(client, email):
    client.post("/register", data={"email": email, "password": "correct-horse-battery"})
    with client.application.app_context():
        user = User.query.filter_by(email=email).one()
        verification = db.session.get(EmailVerification, user.id)
        if verification:
            verification.verified_at = datetime.now(timezone.utc)
            verification.token_hash = None
            verification.expires_at = None
            db.session.commit()
    return client.post(
        "/login",
        data={"email": email, "password": "correct-horse-battery"},
        follow_redirects=True,
    )
def upload(client):
    return client.post("/upload", data={"file": (io.BytesIO(b"secret data"), "secret.txt")},
                       content_type="multipart/form-data", follow_redirects=True)

def test_public_information_pages_render(client):
    home = client.get("/")
    features = client.get("/features")
    security = client.get("/security")
    assert home.status_code == features.status_code == security.status_code == 200
    assert b"<title>Trustvault \xe2\x80\x94 SECURE SHARING, ON YOUR TERMS</title>" in home.data
    assert b"<title>FEATURES \xe2\x80\x94 Trustvault</title>" in features.data
    assert b"Share with intent." in home.data
    assert b"data-flow-demo" in home.data
    assert b"Private file storage" in features.data
    assert b"Important limits" in security.data

def test_frontend_assets_and_instance_path(app, client):
    project_root = Path(app.root_path).parent
    assert Path(app.instance_path) == project_root / "instance"
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/interactions.js").status_code == 200

def test_dashboard_shows_upload_guidance(app):
    c = app.test_client()
    register(c, "workspace@example.com")
    response = c.get("/dashboard")
    assert response.status_code == 200
    assert b"data-upload-input" in response.data
    assert b"data-dropzone" in response.data
    assert b'data-max-bytes="15728640"' in response.data
    assert b"MAX 15 MB" in response.data

def test_profile_requires_authentication(client):
    response = client.get("/profile")
    assert response.status_code == 302
    assert response.location.startswith("/login")

def test_profile_shows_personal_account_activity(app):
    c = app.test_client()
    register(c, "profile-owner@example.com")
    upload(c)
    with app.app_context():
        doc_id = Document.query.first().id
        recipient = User(email="profile-recipient@example.com")
        recipient.set_password("correct-horse-battery")
        db.session.add(recipient)
        db.session.commit()
    c.post(
        f"/documents/{doc_id}/share",
        data={"email": "profile-recipient@example.com", "permission": "view"},
    )

    response = c.get("/profile")
    assert response.status_code == 200
    assert b"profile-owner@example.com" in response.data
    assert b"profile-recipient@example.com" not in response.data
    assert b'data-profile-value="owned">1</b>' in response.data
    assert b'data-profile-value="outgoing">1</b>' in response.data
    assert b"Recent activity" in response.data
    assert b"Share" in response.data

def test_auth_and_audit_templates_render(app):
    c = app.test_client()
    assert c.get("/register").status_code == 200
    assert c.get("/login").status_code == 200
    register(c, "audit-owner@example.com")
    upload(c)
    with app.app_context():
        doc_id = Document.query.first().id
    response = c.get(f"/documents/{doc_id}/audit")
    assert response.status_code == 200
    assert b"Audit trail" in response.data

def test_registration_requires_confirming_email_before_login(app, monkeypatch):
    sent = []
    monkeypatch.setattr(
        "backend.app.send_email_verification_email",
        lambda recipient, verification_url: sent.append((recipient, verification_url)),
    )
    c = app.test_client()
    response = c.post(
        "/register",
        data={"email": "new-member@example.com", "password": "correct-horse-battery"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Check your email and confirm your address" in response.data
    assert sent[0][0] == "new-member@example.com"

    verification_path = urlsplit(sent[0][1]).path
    raw_token = verification_path.rsplit("/", 1)[-1]
    with app.app_context():
        user = User.query.filter_by(email="new-member@example.com").one()
        verification = db.session.get(EmailVerification, user.id)
        assert verification.token_hash != raw_token
        assert len(verification.token_hash) == 64

    blocked = c.post(
        "/login",
        data={"email": "new-member@example.com", "password": "correct-horse-battery"},
    )
    assert blocked.status_code == 200
    assert b"Confirm your email address before logging in" in blocked.data
    assert c.get("/dashboard").status_code == 302

    confirmation_page = c.get(verification_path)
    assert confirmation_page.status_code == 200
    assert b"Confirm email and continue" in confirmation_page.data
    confirmed = c.post(verification_path)
    assert confirmed.status_code == 302
    logged_in = c.post(
        "/login",
        data={"email": "new-member@example.com", "password": "correct-horse-battery"},
    )
    assert logged_in.status_code == 302
    assert logged_in.location.endswith("/dashboard")

def test_successful_login_sends_notification_but_failed_login_does_not(app, monkeypatch):
    c = app.test_client()
    register(c, "login-alert@example.com")
    c.post("/logout")
    sent = []
    monkeypatch.setattr(
        "backend.app.send_login_notification_email",
        lambda recipient, login_time: sent.append((recipient, login_time)),
    )

    successful = c.post(
        "/login",
        data={"email": "login-alert@example.com", "password": "correct-horse-battery"},
    )
    assert successful.status_code == 302
    assert len(sent) == 1
    assert sent[0][0] == "login-alert@example.com"
    assert sent[0][1].tzinfo == timezone.utc

    failed = c.post(
        "/login",
        data={"email": "login-alert@example.com", "password": "wrong-password"},
    )
    assert failed.status_code == 200
    assert len(sent) == 1

def test_login_remember_option_persists_session_without_plaintext_password(app):
    c = app.test_client()
    register(c, "remember@example.com")
    c.post("/logout")

    response = c.post(
        "/login",
        data={"email": "remember@example.com", "password": "correct-horse-battery", "remember": "on"},
    )
    assert response.status_code == 302
    assert any("remember_token=" in value for value in response.headers.getlist("Set-Cookie"))
    with app.app_context():
        user = User.query.filter_by(email="remember@example.com").one()
        assert user.password_hash != "correct-horse-battery"
        assert user.check_password("correct-horse-battery")

def test_password_reset_is_single_use_and_updates_password(app, monkeypatch):
    c = app.test_client()
    register(c, "reset@example.com")
    sent = []
    monkeypatch.setattr(
        "backend.app.send_password_reset_email",
        lambda recipient, reset_url: sent.append((recipient, reset_url)),
    )

    response = c.post("/forgot-password", data={"email": "reset@example.com"})
    assert response.status_code == 302
    assert sent[0][0] == "reset@example.com"
    reset_path = urlsplit(sent[0][1]).path
    reset_page = c.get(reset_path)
    assert reset_page.status_code == 200
    assert b"Choose a new password" in reset_page.data

    response = c.post(
        reset_path,
        data={"password": "new-correct-password", "confirm_password": "new-correct-password"},
    )
    assert response.status_code == 302
    assert response.location.endswith("/login")
    assert c.get(reset_path).status_code == 302

    c.post("/logout")
    old_password = c.post("/login", data={"email": "reset@example.com", "password": "correct-horse-battery"})
    assert b"Invalid email or password" in old_password.data
    new_password = c.post("/login", data={"email": "reset@example.com", "password": "new-correct-password"})
    assert new_password.status_code == 302

def test_forgot_password_response_does_not_disclose_unknown_accounts(client):
    response = client.post("/forgot-password", data={"email": "not-registered@example.com"}, follow_redirects=True)
    assert b"If an account exists for that email" in response.data

def test_private_by_default_and_idor_blocked(app, client):
    register(client, "owner@example.com"); upload(client)
    with app.app_context(): doc = Document.query.first(); doc_id = doc.id
    client.post("/logout")
    register(client, "stranger@example.com")
    assert client.get(f"/documents/{doc_id}/view").status_code in (403, 404)
    assert client.get(f"/documents/{doc_id}/download").status_code in (403, 404)
def test_view_permission_cannot_download(app):
    c = app.test_client(); register(c, "owner@example.com"); upload(c)
    with app.app_context():
        doc = Document.query.first(); doc_id=doc.id
        recipient=User(email="viewer@example.com"); recipient.set_password("correct-horse-battery")
        db.session.add(recipient); db.session.commit(); uid=recipient.id
    c.post("/documents/"+doc_id+"/share", data={"email":"viewer@example.com","permission":"view"})
    c.post("/logout")
    c.post("/login", data={"email": "viewer@example.com", "password": "correct-horse-battery"})
    assert c.get(f"/documents/{doc_id}/view").status_code == 200
    assert c.get(f"/documents/{doc_id}/download").status_code == 403
def test_revoke_blocks_previously_working_access(app):
    c=app.test_client(); register(c,"owner@example.com"); upload(c)
    with app.app_context():
        doc=Document.query.first(); doc_id=doc.id
        u=User(email="recipient@example.com"); u.set_password("correct-horse-battery")
        db.session.add(u); db.session.commit(); uid=u.id
    c.post(f"/documents/{doc_id}/share",data={"email":"recipient@example.com","permission":"download"})
    c.post("/logout")
    c.post("/login",data={"email":"recipient@example.com","password":"correct-horse-battery"})
    assert c.get(f"/documents/{doc_id}/download").status_code == 200
    c.post("/logout"); c.post("/login",data={"email":"owner@example.com","password":"correct-horse-battery"})
    c.post(f"/documents/{doc_id}/revoke/{uid}")
    c.post("/logout"); c.post("/login",data={"email":"recipient@example.com","password":"correct-horse-battery"})
    assert c.get(f"/documents/{doc_id}/download").status_code in (403,404)
def test_audit_rows_are_immutable(app):
    from sqlalchemy.orm import Session
    with app.app_context():
        u=User(email="audit@example.com"); u.set_password("correct-horse-battery"); db.session.add(u); db.session.commit()
        row=AuditLog(actor_id=u.id,action="test",details="{}",previous_hash="0"*64,entry_hash="a"*64); db.session.add(row); db.session.commit()
        row.action="changed"
        try: db.session.commit(); assert False, "mutation should fail"
        except ValueError: db.session.rollback()
