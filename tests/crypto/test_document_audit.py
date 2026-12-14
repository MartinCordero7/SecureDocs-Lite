from app import create_app
from app.audit import AuditRecord
from app.extensions import db
from tests.auth.helpers import sign_in
from tests.crypto.test_document_policy import submit
from tests.crypto.test_workflow import CONTENT, upload


def test_document_workflow_is_audited_and_persists_across_restart(app, make_user):
    owner, owner_secret = make_user("propietario")
    reader, reader_secret = make_user("lector")
    integrated = create_app(app.config)
    integrated.extensions["crypto_master_key"] = app.extensions["crypto_master_key"]
    try:
        a = integrated.test_client()
        b = integrated.test_client()
        sign_in(a, app, "propietario", owner_secret)
        sign_in(b, app, "lector", reader_secret)
        response = upload(a)
        assert response.status_code == 302
        path = response.location
        key = path.rsplit("/", 1)[-1]
        assert b.get(path + "/download").status_code == 403
        assert submit(a, path + "/grants", {"username": "ausente"}).status_code == 422
        assert submit(a, path + "/grants", {"username": "lector"}).status_code == 302
        assert b.get("/crypto").status_code == 200
        assert b.get(path).status_code == 200
        assert b.get(path + "/download").data == CONTENT
        assert submit(b, path + "/verify").status_code == 200
        assert submit(a, path + f"/grants/{reader}/revoke").status_code == 302
        assert b.get(path).status_code == 403
    finally:
        with integrated.app_context():
            db.engine.dispose()

    restarted = create_app(app.config)
    try:
        with restarted.app_context():
            rows = db.session.scalars(db.select(AuditRecord).order_by(AuditRecord.id)).all()
            actual = {(r.action, r.actor_id, r.resource, r.result) for r in rows}
            assert {
                ("DOCUMENT_UPLOADED", owner, f"documents/{key}", "SUCCESS"),
                ("ACCESS_DENIED", reader, path + "/download", "FAILURE"),
                ("DOCUMENT_READ_GRANTED", owner, f"documents/{key}", "FAILURE"),
                ("DOCUMENT_READ_GRANTED", owner, f"documents/{key}/grants/{reader}", "SUCCESS"),
                ("DOCUMENT_LISTED", reader, "documents", "SUCCESS"),
                ("DOCUMENT_VIEWED", reader, f"documents/{key}", "SUCCESS"),
                ("DOCUMENT_DOWNLOADED", reader, f"documents/{key}", "SUCCESS"),
                ("DOCUMENT_VERIFIED", reader, f"documents/{key}", "SUCCESS"),
                ("DOCUMENT_READ_REVOKED", owner, f"documents/{key}/grants/{reader}", "SUCCESS"),
                ("ACCESS_DENIED", reader, path, "FAILURE"),
            } <= actual
            assert all(r.timestamp_utc is not None for r in rows)
            assert all("prueba.txt" not in r.resource for r in rows)
    finally:
        with restarted.app_context():
            db.engine.dispose()


def test_document_routes_use_the_existing_blueprint(app):
    # Inventory the application, without probing any real services.
    actual = {rule.endpoint: rule.rule for rule in app.url_map.iter_rules()
              if rule.rule.startswith("/crypto")}
    assert actual == {
        "crypto.index": "/crypto",
        "crypto.upload": "/crypto/upload",
        "crypto.detail": "/crypto/documents/<uuid:document_id>",
        "crypto.download": "/crypto/documents/<uuid:document_id>/download",
        "crypto.assign": "/crypto/documents/<uuid:document_id>/assign",
        "crypto.grant": "/crypto/documents/<uuid:document_id>/grants",
        "crypto.revoke": "/crypto/documents/<uuid:document_id>/grants/<int:user_id>/revoke",
        "crypto.sign": "/crypto/documents/<uuid:document_id>/sign",
        "crypto.verify": "/crypto/documents/<uuid:document_id>/verify",
        "crypto.keys": "/crypto/keys",
        "crypto.public_key": "/crypto/keys/<uuid:key_id>/public.pem",
    }
