import pytest
from backend.app import create_app, db
@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "test.db"),
        "UPLOAD_FOLDER": str(tmp_path / "uploads"), "SECRET_KEY": "test-secret",
        "AUDIT_HMAC_KEY": "test-audit-key"})
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove(); db.drop_all()
@pytest.fixture
def client(app): return app.test_client()
