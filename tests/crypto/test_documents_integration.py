"""Database upgrade and audit-failure checks for the integrated document module."""
from sqlalchemy import event, inspect, text

from app.audit import AuditRecord, persist_event
from app.crypto.models import DocumentReadGrant, ProtectedDocument
from app.extensions import db
from tests.auth.helpers import sign_in
from tests.crypto.test_workflow import CONTENT, upload


def test_init_db_adds_grants_without_changing_existing_encrypted_document(app, client, make_user):
    _, secret = make_user("propietario")
    sign_in(client, app, "propietario", secret)
    # The integrated baseline has all these tables except explicit read grants.
    with app.app_context():
        DocumentReadGrant.__table__.drop(db.engine)
        before_tables = set(inspect(db.engine).get_table_names())
    response = upload(client)
    assert response.status_code == 302
    document_id = response.location.rsplit("/", 1)[-1]
    with app.app_context():
        document = db.session.get(ProtectedDocument, document_id)
        encrypted_before = (document.ciphertext, document.nonce, document.wrapped_key,
                            document.wrap_nonce, document.digest)
    for _ in range(2):
        result = app.test_cli_runner().invoke(args=["init-db"])
        assert result.exit_code == 0, result.output
    with app.app_context():
        assert set(inspect(db.engine).get_table_names()) - before_tables == {"document_read_grants"}
        document = db.session.get(ProtectedDocument, document_id)
        assert (document.ciphertext, document.nonce, document.wrapped_key,
                document.wrap_nonce, document.digest) == encrypted_before
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        assert db.session.scalar(text("PRAGMA integrity_check")) == "ok"
    assert client.get(response.location + "/download").data == CONTENT


def test_audit_storage_failure_is_logged_without_claiming_event_was_persisted(app, client, make_user, caplog):
    _, secret = make_user("propietario")
    sign_in(client, app, "propietario", secret)
    app.extensions["auth_audit_sink"] = persist_event

    def fail_audit_insert(_connection, _cursor, statement, _parameters, _context, _executemany):
        if statement.lstrip().upper().startswith("INSERT INTO AUDIT_EVENTS"):
            raise OSError("Fallo ficticio de almacenamiento de auditoría")

    with app.app_context():
        engine = db.engine
    event.listen(engine, "before_cursor_execute", fail_audit_insert)
    try:
        response = upload(client)
    finally:
        event.remove(engine, "before_cursor_execute", fail_audit_insert)
    assert response.status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(ProtectedDocument)) is not None
        assert db.session.scalar(db.select(AuditRecord)) is None
    assert "El receptor de auditoría falló para DOCUMENT_UPLOADED" in caplog.text
