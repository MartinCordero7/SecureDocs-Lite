from io import BytesIO

import pytest
from sqlalchemy.exc import IntegrityError
from werkzeug.datastructures import MultiDict

from app import create_app
from app.audit import AuditRecord
from app.auth.audit import Action, Result
from app.auth.models import Role
from app.crypto.models import DocumentReadGrant, ProtectedDocument
from app.crypto.primitives import sha256
from app.extensions import db
from tests.auth.helpers import csrf_token, post_form, sign_in


def fictional_pdf():
    pdf = b"%PDF-1.4\n"
    offsets = []
    for number, body in enumerate((
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ), 1):
        offsets.append(len(pdf))
        pdf += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(pdf)
    pdf += b"xref\n0 4\n0000000000 65535 f \n"
    pdf += b"".join(f"{offset:010} 00000 n \n".encode() for offset in offsets)
    return pdf + f"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()


@pytest.fixture
def employee(app, client, make_user):
    owner_id, secret = make_user("propietario")
    sign_in(client, app, "propietario", secret)
    return owner_id


def upload(client, data, name, **fields):
    return post_form(client, "/crypto/upload", {
        "file": (BytesIO(data), name, "application/octet-stream"),
        "classification": "CONFIDENCIAL",
        **fields,
    })


@pytest.mark.parametrize(("data", "name"), [
    (fictional_pdf(), "prueba.PDF"),
    ("Información ficticia.\n".encode(), "informe técnico.txt"),
])
def test_p04_ciphertext_roundtrip_and_server_metadata(app, client, employee, data, name):
    response = upload(client, data, name, owner_id="999", department="Departamento ajeno",
                      assigned_signer_id="999")
    assert response.status_code == 302
    with app.app_context():
        doc = db.session.scalar(db.select(ProtectedDocument))
        assert doc.owner_id == employee
        assert doc.department == "Operaciones"
        assert doc.assigned_signer_id is None
        assert doc.classification == "CONFIDENCIAL"
        assert len(doc.ciphertext) > len(data)
        assert data not in doc.ciphertext
        assert doc.digest == sha256(data)
        assert doc.size == len(data)
    download = client.get(response.location + "/download")
    assert download.status_code == 200
    assert download.data == data
    assert download.headers["Content-Disposition"].startswith("attachment;")
    assert download.mimetype == "application/octet-stream"


@pytest.mark.parametrize(("data", "name"), [
    (b"", "vacio.txt"),
    (b" \t\n", "sin-contenido.txt"),
    (b"texto", "../informe.txt"),
    (b"texto", r"..\informe.txt"),
    (b"texto", "ruta:informe.txt"),
    (b"texto", "NUL.txt"),
    (b"texto", ".informe.txt"),
    (b"texto", "informe.txt "),
    (b"texto", "informe.exe"),
    (b"texto", "informe.pdf"),
    (fictional_pdf(), "informe.txt"),
    (b"%PDF-1.4\ncontenido falso\nstartxref\n12\n%%EOF\n", "informe.pdf"),
    (b"texto\x00", "informe.txt"),
])
def test_rejected_upload_is_audited_without_creating_document(app, client, employee, data, name):
    assert upload(client, data, name).status_code == 422
    with app.app_context():
        assert db.session.scalar(db.select(ProtectedDocument)) is None
    event = app.audit_events[-1]
    assert (event.action, event.actor_id, event.resource, event.result) == (
        Action.DOCUMENT_UPLOAD, employee, "crypto.upload", Result.FAILURE
    )


def test_configured_limits_apply_to_file_and_request(app, client, employee):
    app.config["DOCUMENT_MAX_BYTES"] = 12
    app.config["DOCUMENT_ALLOWED_EXTENSIONS"] = "txt"
    assert upload(client, b"x" * 12, "limite.txt").status_code == 302
    assert upload(client, b"x" * 13, "limite.txt").status_code == 422
    assert upload(client, b"x" * 100_000, "exceso.txt").status_code == 413
    assert upload(client, b"%PDF-1.4\n", "informe.pdf").status_code == 422
    with app.app_context():
        assert db.session.scalars(db.select(ProtectedDocument.size)).all() == [12]
    assert sum(e.action == Action.DOCUMENT_UPLOAD and e.result == Result.FAILURE
               for e in app.audit_events) == 3


@pytest.mark.parametrize(("key", "value"), [
    ("DOCUMENT_ALLOWED_EXTENSIONS", "pdf,exe"),
    ("DOCUMENT_ALLOWED_EXTENSIONS", ""),
    ("DOCUMENT_MAX_BYTES", 0),
    ("DOCUMENT_MAX_BYTES", 10485761),
])
def test_invalid_upload_configuration_fails_closed(app, key, value):
    with pytest.raises(RuntimeError, match=key):
        create_app({**app.config, key: value})


def test_more_than_one_file_rejected(app, client, employee):
    path = "/crypto/upload"
    response = client.post(path, data=MultiDict([
        ("csrf_token", csrf_token(client.get(path))),
        ("classification", "INTERNO"),
        ("file", (BytesIO(b"uno"), "uno.txt")),
        ("file", (BytesIO(b"dos"), "dos.txt")),
    ]))
    assert response.status_code == 422
    assert app.audit_events[-1].result == Result.FAILURE
    with app.app_context():
        assert db.session.scalar(db.select(ProtectedDocument)) is None


def test_role_denial_is_audited(app, client, make_user):
    manager, secret = make_user("gerente", Role.MANAGER)
    sign_in(client, app, "gerente", secret)
    response = post_form(client, "/crypto/upload", {
        "classification": "INTERNO", "file": (BytesIO(b"ficticio"), "prueba.txt"),
    }, form_path="/crypto/keys")
    assert response.status_code == 403
    event = app.audit_events[-1]
    assert (event.action, event.actor_id, event.resource, event.result) == (
        Action.ACCESS_DENIED, manager, "crypto.upload", Result.FAILURE
    )


def test_persistent_audit_records_both_outcomes(app, make_user):
    user_id, secret = make_user("empleado")
    integrated = create_app(app.config)
    integrated.extensions["crypto_master_key"] = app.extensions["crypto_master_key"]
    client = integrated.test_client()
    try:
        sign_in(client, app, "empleado", secret)
        allowed = upload(client, fictional_pdf(), "ficticio.pdf")
        assert allowed.status_code == 302
        assert upload(client, b"no es PDF", "ficticio.pdf").status_code == 422
        with integrated.app_context():
            actions = [Action.DOCUMENT_UPLOADED.value, Action.DOCUMENT_UPLOAD.value]
            rows = db.session.scalars(db.select(AuditRecord).where(
                AuditRecord.action.in_(actions)).order_by(AuditRecord.id)).all()
            resource = "documents/" + allowed.location.rsplit("/", 1)[-1]
            assert [(r.action, r.actor_id, r.resource, r.result) for r in rows] == [
                (actions[0], user_id, resource, "SUCCESS"),
                (actions[1], user_id, "crypto.upload", "FAILURE"),
            ]
            assert all(row.timestamp_utc is not None for row in rows)
    finally:
        with integrated.app_context():
            db.engine.dispose()


def test_grant_persists_and_enables_only_read_access(app, client, employee, make_user):
    other, secret = make_user("otro")
    result = upload(client, b"Documento ficticio", "exclusivo.txt")
    assert result.status_code == 302
    document_id = result.location.rsplit("/", 1)[-1]
    with app.app_context():
        db.session.add(DocumentReadGrant(document_id=document_id, user_id=other, granted_by_id=employee))
        db.session.commit()
        grant = db.session.get(DocumentReadGrant, (document_id, other))
        assert grant.granted_by_id == employee and grant.created_at > 0
        db.session.remove()
        db.session.add(DocumentReadGrant(document_id=document_id, user_id=other, granted_by_id=employee))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    other_client = app.test_client()
    sign_in(other_client, app, "otro", secret)
    assert b"exclusivo.txt" in other_client.get("/crypto").data
    assert other_client.get(result.location).status_code == 200
    assert other_client.get(result.location + "/download").status_code == 200
    assert post_form(other_client, result.location + "/grants", {"username": "propietario"},
                     form_path=result.location).status_code == 403
