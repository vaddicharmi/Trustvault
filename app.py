import os, uuid, hmac, hashlib, json
from datetime import datetime, timezone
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

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", "dev-only-change-this-secret"),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///trustvault.db").replace("postgres://", "postgresql://"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        UPLOAD_FOLDER=os.getenv("UPLOAD_FOLDER", str(Path(app.instance_path) / "private_uploads")),
        MAX_CONTENT_LENGTH=MAX_BYTES,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
        WTF_CSRF_TIME_LIMIT=None,
        AUDIT_HMAC_KEY=os.getenv("AUDIT_HMAC_KEY", "dev-only-audit-key-change-me"),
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
                append_audit(user.id, "register")
                db.session.commit()
                login_user(user)
                return redirect(url_for("dashboard"))
        return render_template("auth.html", mode="register")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = User.query.filter_by(email=email).first()
            if user and user.check_password(request.form.get("password", "")):
                login_user(user)
                append_audit(user.id, "login")
                db.session.commit()
                return redirect(url_for("dashboard"))
            flash("Invalid email or password.", "error")
        return render_template("auth.html", mode="login")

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
        return render_template("dashboard.html", owned=owned, received=received)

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
