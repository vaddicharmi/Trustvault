import io
from app import db, User, Document, Share, AuditLog
def register(client, email):
    return client.post("/register", data={"email": email, "password": "correct-horse-battery"}, follow_redirects=True)
def upload(client):
    return client.post("/upload", data={"file": (io.BytesIO(b"secret data"), "secret.txt")},
                       content_type="multipart/form-data", follow_redirects=True)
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
    c.post("/logout"); register(c, "viewer@example.com")
    assert c.get(f"/documents/{doc_id}/view").status_code == 200
    assert c.get(f"/documents/{doc_id}/download").status_code == 403
def test_revoke_blocks_previously_working_access(app):
    c=app.test_client(); register(c,"owner@example.com"); upload(c)
    with app.app_context():
        doc=Document.query.first(); doc_id=doc.id
        u=User(email="recipient@example.com"); u.set_password("correct-horse-battery")
        db.session.add(u); db.session.commit(); uid=u.id
    c.post(f"/documents/{doc_id}/share",data={"email":"recipient@example.com","permission":"download"})
    c.post("/logout"); register(c,"recipient@example.com")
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
