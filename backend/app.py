import os, uuid, hmac, hashlib, json, secrets, smtplib, ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash, abort, send_file, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event
from sqlalchemy.orm import Session
from .public_pages import public_pages

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
ALLOWED_EXTENSIONS = {"pdf", "txt", "png", "jpg", "jpeg", "docx", "xlsx", "pptx"}
MAX_BYTES = 15 * 1024 * 1024

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class PasswordResetToken(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True))

class EmailVerification(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    token_hash = db.Column(db.String(64), unique=True)
    expires_at = db.Column(db.DateTime(timezone=True))
    verified_at = db.Column(db.DateTime(timezone=True))

class Document(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(80), nullable=False, unique=True)
    mime_type = db.Column(db.String(120), nullable=False, default="application/octet-stream")
    size = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    owner = db.relationship("User", backref="documents")

class Share(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.String(36), db.ForeignKey("document.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    permission = db.Column(db.String(10), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    revoked_at = db.Column(db.DateTime(timezone=True))
    __table_args__ = (db.UniqueConstraint("document_id", "user_id", name="uq_share_document_user"),)
    document = db.relationship("Document", backref="shares")
    recipient = db.relationship("User", backref="received_shares")

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    action = db.Column(db.String(30), nullable=False)
    document_id = db.Column(db.String(36), nullable=True, index=True)
    details = db.Column(db.Text, nullable=False, default="{}")
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    previous_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)

# ORM-level guard: the application cannot update or delete existing audit rows.
@event.listens_for(Session, "before_flush")
def prevent_audit_mutation(session, flush_context, instances):
    for obj in session.dirty:
        if isinstance(obj, AuditLog):
            raise ValueError("Audit entries are append-only")
    for obj in session.deleted:
        if isinstance(obj, AuditLog):
            raise ValueError("Audit entries are append-only")

def send_transactional_email(recipient, subject, body):
    from flask import current_app

    mail_server = current_app.config["MAIL_SERVER"]
    if not mail_server:
        raise RuntimeError("MAIL_SERVER is not configured")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = current_app.config["MAIL_DEFAULT_SENDER"]
    message["To"] = recipient
    message.set_content(body)

    timeout = current_app.config["MAIL_TIMEOUT"]
    if current_app.config["MAIL_USE_SSL"]:
        with smtplib.SMTP_SSL(
            mail_server,
            current_app.config["MAIL_PORT"],
            timeout=timeout,
            context=ssl.create_default_context(),
        ) as server:
            if current_app.config["MAIL_USERNAME"]:
                server.login(current_app.config["MAIL_USERNAME"], current_app.config["MAIL_PASSWORD"])
            server.send_message(message)
        return

    with smtplib.SMTP(mail_server, current_app.config["MAIL_PORT"], timeout=timeout) as server:
        if current_app.config["MAIL_USE_TLS"]:
            server.starttls(context=ssl.create_default_context())
        if current_app.config["MAIL_USERNAME"]:
            server.login(current_app.config["MAIL_USERNAME"], current_app.config["MAIL_PASSWORD"])
        server.send_message(message)

def send_password_reset_email(recipient, reset_url):
    send_transactional_email(
        recipient,
        "Reset your Trustvault password",
        "A password reset was requested for your Trustvault account.\n\n"
        f"Use this one-time link within 30 minutes:\n{reset_url}\n\n"
        "If you did not request this, you can ignore this email.",
    )

def send_email_verification_email(recipient, verification_url):
    send_transactional_email(
        recipient,
        "Confirm your Trustvault email",
        "Confirm your email address to activate your Trustvault account.\n\n"
        f"Review and confirm this link within 24 hours:\n{verification_url}\n\n"
        "If you did not create this account, you can ignore this email.",
    )

def send_login_notification_email(recipient, login_time):
    from flask import current_app, url_for

    password_reset_url = (
        f'{current_app.config["PUBLIC_BASE_URL"].rstrip("/")}{url_for("forgot_password")}'
    )
    send_transactional_email(
        recipient,
        "New sign-in to your Trustvault account",
        f"A successful sign-in to your Trustvault account ({recipient}) occurred at "
        f"{login_time.strftime('%Y-%m-%d %H:%M:%S UTC')}.\n\n"
        "If this was not you, reset your password immediately:\n"
        f"{password_reset_url}",
    )

def create_app(test_config=None):
    project_root = Path(__file__).resolve().parent.parent
    app = Flask(
        __name__,
        instance_path=str(project_root / "instance"),
        template_folder=str(project_root / "frontend" / "templates"),
        static_folder=str(project_root / "frontend" / "static"),
    )
    app.register_blueprint(public_pages)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", "dev-only-change-this-secret"),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///trustvault.db").replace("postgres://", "postgresql://"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        UPLOAD_FOLDER=os.getenv("UPLOAD_FOLDER", str(Path(app.instance_path) / "private_uploads")),
        MAX_CONTENT_LENGTH=MAX_BYTES,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
        REMEMBER_COOKIE_DURATION=timedelta(days=30),
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax",
        REMEMBER_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
        WTF_CSRF_TIME_LIMIT=None,
        AUDIT_HMAC_KEY=os.getenv("AUDIT_HMAC_KEY", "dev-only-audit-key-change-me"),
        PUBLIC_BASE_URL=os.getenv("PUBLIC_BASE_URL") or os.getenv(
            "RENDER_EXTERNAL_URL", "http://127.0.0.1:5000"
        ),
        MAIL_SERVER=os.getenv("MAIL_SERVER"),
        MAIL_PORT=int(os.getenv("MAIL_PORT", "587")),
        MAIL_USE_TLS=os.getenv("MAIL_USE_TLS", "1") == "1",
        MAIL_USE_SSL=os.getenv("MAIL_USE_SSL", "0") == "1",
        MAIL_USERNAME=os.getenv("MAIL_USERNAME"),
        MAIL_PASSWORD=os.getenv("MAIL_PASSWORD"),
        MAIL_DEFAULT_SENDER=os.getenv("MAIL_DEFAULT_SENDER", "Trustvault <no-reply@localhost>"),
        MAIL_TIMEOUT=10,
        PASSWORD_RESET_TOKEN_TTL=timedelta(minutes=30),
        EMAIL_VERIFICATION_TOKEN_TTL=timedelta(hours=24),
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app); login_manager.init_app(app); csrf.init_app(app)
    login_manager.login_view = "login"

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    def append_audit(actor_id, action, document_id=None, details=None):
        # Chain is serialized by the database transaction; production PostgreSQL deployments
        # should additionally use a transaction/advisory lock for concurrent writers.
        last = db.session.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev = last.entry_hash if last else ("0" * 64)
        timestamp = datetime.now(timezone.utc)
        payload = {"actor_id": actor_id, "action": action, "document_id": document_id,
                   "details": details or {}, "timestamp": timestamp.isoformat(), "previous_hash": prev}
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        digest = hmac.new(app.config["AUDIT_HMAC_KEY"].encode(), raw, hashlib.sha256).hexdigest()
        db.session.add(AuditLog(actor_id=actor_id, action=action, document_id=document_id,
                                details=json.dumps(details or {}, sort_keys=True),
                                timestamp=timestamp, previous_hash=prev, entry_hash=digest))

    def issue_email_verification(user):
        token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        verification = db.session.get(EmailVerification, user.id)
        if verification is None:
            verification = EmailVerification(user_id=user.id)
            db.session.add(verification)
        verification.token_hash = hashlib.sha256(token.encode()).hexdigest()
        verification.expires_at = now + app.config["EMAIL_VERIFICATION_TOKEN_TTL"]
        verification.verified_at = None
        db.session.commit()
        verification_path = url_for("verify_email", token=token)
        verification_url = f'{app.config["PUBLIC_BASE_URL"].rstrip("/")}{verification_path}'
        send_email_verification_email(user.email, verification_url)

    def is_admin():
        return current_user.is_authenticated and current_user.role == "admin"

    def owned_document(doc_id):
        doc = db.session.get(Document, doc_id)
        if not doc: abort(404)
        if doc.owner_id != current_user.id and not is_admin(): abort(403)
        return doc

    def accessible_document(doc_id, need_download=False):
        doc = db.session.get(Document, doc_id)
        if not doc: abort(404)
        if doc.owner_id == current_user.id or is_admin():
            return doc
        share = Share.query.filter_by(document_id=doc.id, user_id=current_user.id, active=True).first()
        if not share: abort(404)
        if need_download and share.permission != "download": abort(403)
        return doc

    @app.errorhandler(413)
    def too_large(_): return "File exceeds 15 MB limit", 413

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not email or len(password) < 10:
                flash("Enter a valid email and a password with at least 10 characters.", "error")
            elif User.query.filter_by(email=email).first():
                flash("An account with that email already exists.", "error")
            else:
                user = User(email=email); user.set_password(password)
                db.session.add(user); db.session.flush()
                db.session.add(EmailVerification(user_id=user.id))
                append_audit(user.id, "register")
                db.session.commit()
                try:
                    issue_email_verification(user)
                except (OSError, RuntimeError, smtplib.SMTPException):
                    app.logger.exception("Could not send an email verification message")
                    flash(
                        "Your account was created, but the verification email could not be sent. "
                        "Check the mail settings or request another email.",
                        "error",
                    )
                else:
                    flash("Check your email and confirm your address before logging in.", "success")
                return redirect(url_for("login"))
        return render_template("auth.html", mode="register")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = User.query.filter_by(email=email).first()
            if user and user.check_password(request.form.get("password", "")):
                verification = db.session.get(EmailVerification, user.id)
                if verification and verification.verified_at is None:
                    flash("Confirm your email address before logging in.", "error")
                    return render_template("auth.html", mode="login")
                login_user(user, remember=request.form.get("remember") == "on")
                append_audit(user.id, "login")
                db.session.commit()
                try:
                    send_login_notification_email(user.email, datetime.now(timezone.utc))
                except (OSError, RuntimeError, smtplib.SMTPException):
                    app.logger.exception("Could not send a successful-login notification")
                    flash(
                        "You are signed in, but the sign-in notification email could not be sent.",
                        "error",
                    )
                return redirect(url_for("dashboard"))
            flash("Invalid email or password.", "error")
        return render_template("auth.html", mode="login")

    @app.route("/verify-email/<token>", methods=["GET", "POST"])
    def verify_email(token):
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        verification = EmailVerification.query.filter_by(token_hash=token_hash).first()
        if verification and verification.expires_at and verification.expires_at.tzinfo is None:
            expires_at = verification.expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_at = verification.expires_at if verification else None
        if (
            not verification
            or verification.verified_at is not None
            or expires_at is None
            or expires_at <= datetime.now(timezone.utc)
        ):
            flash("That confirmation link is invalid or has expired. Request a new one.", "error")
            return redirect(url_for("resend_verification"))

        if request.method == "POST":
            now = datetime.now(timezone.utc)
            verified = (
                EmailVerification.query.filter_by(
                    user_id=verification.user_id,
                    token_hash=token_hash,
                    verified_at=None,
                )
                .filter(EmailVerification.expires_at > now)
                .update(
                    {"verified_at": now, "token_hash": None, "expires_at": None},
                    synchronize_session=False,
                )
            )
            if verified != 1:
                flash("That confirmation link is invalid or has expired. Request a new one.", "error")
                return redirect(url_for("resend_verification"))
            append_audit(verification.user_id, "email_verified")
            db.session.commit()
            flash("Your email is confirmed. You can now log in.", "success")
            return redirect(url_for("login"))
        return render_template("verify_email.html")

    @app.route("/resend-verification", methods=["GET", "POST"])
    def resend_verification():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = User.query.filter_by(email=email).first() if email else None
            verification = db.session.get(EmailVerification, user.id) if user else None
            if verification and verification.verified_at is None:
                try:
                    issue_email_verification(user)
                except (OSError, RuntimeError, smtplib.SMTPException):
                    app.logger.exception("Could not resend an email verification message")
            flash(
                "If the account needs verification, a confirmation email will be sent.",
                "success",
            )
            return redirect(url_for("resend_verification"))
        return render_template("resend_verification.html")

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = User.query.filter_by(email=email).first() if email else None
            if user:
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode()).hexdigest()
                now = datetime.now(timezone.utc)
                PasswordResetToken.query.filter_by(user_id=user.id, used_at=None).update(
                    {"used_at": now},
                    synchronize_session=False,
                )
                db.session.add(
                    PasswordResetToken(
                        user_id=user.id,
                        token_hash=token_hash,
                        expires_at=now + app.config["PASSWORD_RESET_TOKEN_TTL"],
                    )
                )
                db.session.commit()
                reset_path = url_for("reset_password", token=token)
                reset_url = f'{app.config["PUBLIC_BASE_URL"].rstrip("/")}{reset_path}'
                try:
                    send_password_reset_email(user.email, reset_url)
                except (OSError, RuntimeError, smtplib.SMTPException):
                    app.logger.exception("Could not send a password reset email")
                    reset_record = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
                    if reset_record:
                        reset_record.used_at = datetime.now(timezone.utc)
                        db.session.commit()
            flash(
                "If an account exists for that email, password reset instructions will be sent.",
                "success",
            )
            return redirect(url_for("forgot_password"))
        return render_template("forgot_password.html")

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    def reset_password(token):
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        reset_record = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
        if reset_record and reset_record.expires_at.tzinfo is None:
            expires_at = reset_record.expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_at = reset_record.expires_at if reset_record else None
        if (
            not reset_record
            or reset_record.used_at is not None
            or expires_at <= datetime.now(timezone.utc)
        ):
            flash("That password reset link is invalid or has expired. Request a new one.", "error")
            return redirect(url_for("forgot_password"))

        if request.method == "POST":
            password = request.form.get("password", "")
            confirmation = request.form.get("confirm_password", "")
            if len(password) < 10:
                flash("Choose a password with at least 10 characters.", "error")
            elif password != confirmation:
                flash("The passwords do not match.", "error")
            else:
                claimed = (
                    PasswordResetToken.query.filter_by(id=reset_record.id, used_at=None)
                    .filter(PasswordResetToken.expires_at > datetime.now(timezone.utc))
                    .update(
                        {"used_at": datetime.now(timezone.utc)},
                        synchronize_session=False,
                    )
                )
                if claimed != 1:
                    flash("That password reset link is invalid or has expired. Request a new one.", "error")
                    return redirect(url_for("forgot_password"))
                user = db.session.get(User, reset_record.user_id)
                if user is None:
                    abort(404)
                user.set_password(password)
                PasswordResetToken.query.filter_by(user_id=user.id, used_at=None).update(
                    {"used_at": datetime.now(timezone.utc)},
                    synchronize_session=False,
                )
                append_audit(user.id, "password_reset")
                db.session.commit()
                flash("Your password has been updated. Please log in.", "success")
                return redirect(url_for("login"))
        return render_template("reset_password.html")

    @app.post("/logout")
    @login_required
    def logout():
        logout_user()
        return redirect(url_for("index"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        owned = Document.query.filter_by(owner_id=current_user.id).order_by(Document.created_at.desc()).all()
        received = (db.session.query(Document, Share).join(Share, Share.document_id == Document.id)
                    .filter(Share.user_id == current_user.id, Share.active.is_(True)).all())
        return render_template(
            "dashboard.html",
            owned=owned,
            received=received,
            max_upload_bytes=MAX_BYTES,
        )

    @app.get("/profile")
    @login_required
    def profile():
        owned_count = Document.query.filter_by(owner_id=current_user.id).count()
        storage_bytes = db.session.query(
            db.func.coalesce(db.func.sum(Document.size), 0)
        ).filter_by(owner_id=current_user.id).scalar()
        active_outgoing_shares = (
            Share.query.join(Document, Share.document_id == Document.id)
            .filter(Document.owner_id == current_user.id, Share.active.is_(True))
            .count()
        )
        active_incoming_shares = Share.query.filter_by(
            user_id=current_user.id,
            active=True,
        ).count()
        recent_activity = (
            AuditLog.query.filter_by(actor_id=current_user.id)
            .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .limit(6)
            .all()
        )
        return render_template(
            "profile.html",
            avatar_initial=current_user.email[0].upper(),
            owned_count=owned_count,
            storage_bytes=storage_bytes or 0,
            active_outgoing_shares=active_outgoing_shares,
            active_incoming_shares=active_incoming_shares,
            recent_activity=recent_activity,
        )

    @app.route("/upload", methods=["POST"])
    @login_required
    def upload():
        f = request.files.get("file")
        if not f or not f.filename:
            flash("Choose a file first.", "error"); return redirect(url_for("dashboard"))
        original = secure_filename(f.filename)
        ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
        if ext not in ALLOWED_EXTENSIONS:
            flash("File type not allowed.", "error"); return redirect(url_for("dashboard"))
        stored = uuid.uuid4().hex
        path = Path(app.config["UPLOAD_FOLDER"]) / stored
        f.save(path)
        doc = Document(owner_id=current_user.id, original_name=original, stored_name=stored,
                       mime_type=f.mimetype or "application/octet-stream", size=path.stat().st_size)
        db.session.add(doc); db.session.flush()
        append_audit(current_user.id, "upload", doc.id, {"filename": original, "size": doc.size})
        db.session.commit()
        flash("Document uploaded privately.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/documents/<doc_id>/share")
    @login_required
    def share_document(doc_id):
        doc = owned_document(doc_id)
        email = request.form.get("email", "").strip().lower()
        permission = request.form.get("permission")
        recipient = User.query.filter_by(email=email).first()
        if not recipient or recipient.id == current_user.id or permission not in ("view", "download"):
            abort(400, "Choose an existing different user and a valid permission.")
        share = Share.query.filter_by(document_id=doc.id, user_id=recipient.id).first()
        if share:
            share.permission = permission; share.active = True; share.revoked_at = None
            share.created_at = datetime.now(timezone.utc)
        else:
            db.session.add(Share(document_id=doc.id, user_id=recipient.id, permission=permission))
        append_audit(current_user.id, "share", doc.id, {"recipient": email, "permission": permission})
        db.session.commit()
        flash("Access granted.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/documents/<doc_id>/revoke/<int:user_id>")
    @login_required
    def revoke(doc_id, user_id):
        doc = owned_document(doc_id)
        share = Share.query.filter_by(document_id=doc.id, user_id=user_id, active=True).first()
        if not share: abort(404)
        share.active = False; share.revoked_at = datetime.now(timezone.utc)
        append_audit(current_user.id, "revoke", doc.id, {"recipient_id": user_id})
        db.session.commit()
        flash("Access revoked immediately.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/documents/<doc_id>/view")
    @login_required
    def view_document(doc_id):
        doc = accessible_document(doc_id, need_download=False)
        append_audit(current_user.id, "view", doc.id)
        db.session.commit()
        path = Path(app.config["UPLOAD_FOLDER"]) / doc.stored_name
        if not path.is_file(): abort(404)
        # View permission is not a DRM guarantee: users may still capture displayed content.
        return send_file(path, mimetype=doc.mime_type, as_attachment=False, download_name=doc.original_name)

    @app.get("/documents/<doc_id>/download")
    @login_required
    def download_document(doc_id):
        doc = accessible_document(doc_id, need_download=True)
        append_audit(current_user.id, "download", doc.id)
        db.session.commit()
        path = Path(app.config["UPLOAD_FOLDER"]) / doc.stored_name
        if not path.is_file(): abort(404)
        return send_file(path, as_attachment=True, download_name=doc.original_name)

    @app.post("/documents/<doc_id>/delete")
    @login_required
    def delete_document(doc_id):
        doc = owned_document(doc_id)
        append_audit(current_user.id, "delete", doc.id, {"filename": doc.original_name})
        path = Path(app.config["UPLOAD_FOLDER"]) / doc.stored_name
        db.session.delete(doc)
        Share.query.filter_by(document_id=doc.id).delete(synchronize_session=False)
        db.session.commit()
        if path.exists(): path.unlink()
        return redirect(url_for("dashboard"))

    @app.get("/documents/<doc_id>/audit")
    @login_required
    def audit_document(doc_id):
        doc = owned_document(doc_id)
        rows = AuditLog.query.filter_by(document_id=doc.id).order_by(AuditLog.id.asc()).all()
        return render_template("audit.html", doc=doc, rows=rows)

    @app.get("/admin/audit")
    @login_required
    def admin_audit():
        if not is_admin(): abort(403)
        rows = AuditLog.query.order_by(AuditLog.id.asc()).all()
        return render_template("audit.html", doc=None, rows=rows)

    @app.get("/health")
    def health(): return jsonify(status="ok")

    @app.cli.command("init-db")
    def init_db():
        db.create_all()
        print("Database tables created.")

    @app.cli.command("promote-admin")
    def promote_admin():
        import click
        email = click.prompt("Existing user's email")
        user = User.query.filter_by(email=email.lower()).first()
        if not user: raise click.ClickException("User not found")
        user.role = "admin"; db.session.commit()
        print(f"{email} is now an admin.")

    @app.cli.command("verify-audit")
    def verify_audit():
        previous = "0" * 64
        key = app.config["AUDIT_HMAC_KEY"].encode()
        for row in AuditLog.query.order_by(AuditLog.id.asc()).all():
            # SQLite may return timezone-naive datetimes; normalize them to UTC before hashing.
            stamp = row.timestamp
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            payload = {"actor_id": row.actor_id, "action": row.action, "document_id": row.document_id,
                       "details": json.loads(row.details), "timestamp": stamp.isoformat(),
                       "previous_hash": previous}
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            expected = hmac.new(key, raw, hashlib.sha256).hexdigest()
            if row.previous_hash != previous or not hmac.compare_digest(expected, row.entry_hash):
                raise SystemExit(f"Audit integrity FAILED at entry {row.id}")
            previous = row.entry_hash
        print("Audit chain valid.")
    return app

app = create_app()
if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")
