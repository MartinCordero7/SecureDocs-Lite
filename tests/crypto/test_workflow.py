import base64
from io import BytesIO
import secrets

import pytest
from sqlalchemy import select

from app import create_app
from app.auth.audit import Action, Result
from app.auth.models import Role, User
from app.crypto.models import DocumentSignature, ProtectedDocument, SigningKey
from app.crypto.primitives import sha256
from app.extensions import db
from tests.auth.helpers import csrf_token, post_form, sign_in

CONTENT = b"Documento ficticio para P04, P05, P06 y P07.\n"


def upload(client, content=CONTENT, filename="prueba.txt"):
    return post_form(client, "/crypto/upload", {"file": (BytesIO(content), filename),
                                               "classification": "CONFIDENCIAL"})


@pytest.fixture
def document(app, client, make_user):
    owner, secret = make_user("empleado")
    sign_in(client, app, "empleado", secret)
    response = upload(client)
    assert response.status_code == 302
    return response.location, owner


@pytest.fixture
def assigned(app, client, make_user, document):
    manager, secret = make_user("gerente", Role.MANAGER)
    path, owner = document
    response = post_form(client, path + "/assign", {"signer_id": str(manager)}, form_path=path)
    assert response.status_code == 302
    manager_client = app.test_client()
    sign_in(manager_client, app, "gerente", secret)
    return path, manager, manager_client


@pytest.fixture
def signed(app, assigned):
    path, manager, manager_client = assigned
    assert post_form(manager_client, "/crypto/keys", {}).status_code == 302
    assert post_form(manager_client, path + "/sign", {}, form_path=path).status_code == 302
    return path, manager, manager_client


def test_upload_ciphertext_and_authorized_recovery_P04(app, client, document):
    path, owner = document
    response = client.get(path + "/download")
    assert response.status_code == 200
    assert response.data == CONTENT
    assert response.headers["Cache-Control"] == "no-store"
    assert "attachment" in response.headers["Content-Disposition"]
    with app.app_context():
        stored = db.session.scalar(select(ProtectedDocument))
        assert stored.owner_id == owner
        assert stored.digest == sha256(CONTENT)
        assert CONTENT not in stored.ciphertext
        assert stored.ciphertext != CONTENT
        assert CONTENT not in stored.wrapped_key
    assert any(event.action == Action.DOCUMENT_UPLOADED for event in app.audit_events)
    assert any(event.action == Action.DOCUMENT_DOWNLOADED for event in app.audit_events)


def test_document_operations_are_visible_in_admin_audit(app, make_user):
    running = create_app(app.config)
    running.extensions["crypto_master_key"] = app.extensions["crypto_master_key"]

    def login(username, role):
        user_id, secret = make_user(username, role)
        client = running.test_client()
        sign_in(client, app, username, secret)
        return user_id, client

    _, owner = login("propietario", Role.EMPLOYEE)
    manager_id, manager = login("firmante", Role.MANAGER)
    _, employee = login("lector", Role.EMPLOYEE)
    _, admin = login("auditor", Role.ADMIN)
    response = upload(owner)
    assert response.status_code == 302
    path = response.location
    resource = "documents/" + path.rsplit("/", 1)[1]
    assert owner.get(path + "/download").data == CONTENT
    assert post_form(owner, path + "/assign", {"signer_id": str(manager_id)}, form_path=path).status_code == 302
    assert post_form(manager, "/crypto/keys", {}).status_code == 302
    assert post_form(manager, path + "/sign", {}, form_path=path).status_code == 302
    assert employee.get(path + "/download").status_code == 403
    history = admin.get("/admin/audit")
    assert history.status_code == 200
    rows = history.text.split("<tr>")
    for actor, action, target, result in (
        ("propietario", "DOCUMENT_UPLOADED", resource, "Éxito"),
        ("propietario", "DOCUMENT_DOWNLOADED", resource, "Éxito"),
        ("firmante", "DOCUMENT_SIGNED", resource, "Éxito"),
        ("lector", "ACCESS_DENIED", path + "/download", "Fallo"),
    ):
        expected = (actor, action, target, result)
        assert sum(all(f"<td>{value}</td>" in row for value in expected) for row in rows) == 1


def test_hash_alteration_local_copy_P05(client, document):
    path, _ = document
    response = post_form(client, path + "/verify", {"file": (BytesIO(CONTENT + b"CAMBIO"), "copia.txt")}, form_path=path)
    assert response.status_code == 200
    assert b"NO COINCIDE" in response.data
    assert b"Documento sin firmas" in response.data


def test_sign_and_verify_P06(app, signed):
    path, manager, manager_client = signed
    response = post_form(manager_client, path + "/verify", {}, form_path=path)
    assert response.status_code == 200
    assert "VÁLIDA".encode() in response.data
    assert "INVÁLIDA".encode() not in response.data
    with app.app_context():
        signature = db.session.scalar(select(DocumentSignature))
        key = db.session.get(SigningKey, signature.key_id)
        assert signature.signer_id == key.user_id == manager
        assert b"PRIVATE KEY" not in key.private_ciphertext
        assert len(signature.signature) == 384


def test_altered_signed_copy_invalid_P07(app, signed):
    path, _, manager_client = signed
    response = post_form(manager_client, path + "/verify", {"file": (BytesIO(CONTENT + b"CAMBIO"), "alterado.txt")}, form_path=path)
    assert b"NO COINCIDE" in response.data
    assert "INVÁLIDA".encode() in response.data
    assert app.audit_events[-1].result == Result.FAILURE


@pytest.mark.parametrize("field,value", [("filename", "otro.txt"), ("department", "Finanzas"),
                                         ("digest", "0" * 64), ("size", 999),
                                         ("classification", "INTERNO"), ("ciphertext", b"alterado")])
def test_stored_tampering_blocks_download_and_signature_P05_P07(app, signed, field, value):
    path, _, manager_client = signed
    with app.app_context():
        stored = db.session.scalar(select(ProtectedDocument))
        setattr(stored, field, value)
        db.session.commit()
    response = manager_client.get(path + "/download")
    assert response.status_code == 409
    assert CONTENT not in response.data
    verification = post_form(manager_client, path + "/verify", {}, form_path=path)
    assert b"FALLIDA" in verification.data
    assert "INVÁLIDA".encode() in verification.data


@pytest.mark.parametrize("role", [Role.ADMIN, Role.EMPLOYEE, Role.MANAGER])
def test_other_accounts_cannot_read_or_verify(app, make_user, document, role):
    path, _ = document
    _, secret = make_user("intruso", role)
    intruder = app.test_client()
    sign_in(intruder, app, "intruso", secret)
    assert intruder.get(path).status_code == 403
    assert intruder.get(path + "/download").status_code == 403
    assert intruder.post(path + "/verify", data={"csrf_token": csrf_token(intruder.get('/crypto'))}).status_code == 403
    assert b"prueba.txt" not in intruder.get("/crypto").data


def test_employee_cannot_sign_even_if_client_claims_manager(client, document):
    path, owner = document
    response = post_form(client, path + "/sign", {"signer_id": owner, "role": "MANAGER"}, form_path=path)
    assert response.status_code == 403


def test_signer_is_server_identity_and_duplicate_is_rejected(app, assigned):
    path, manager, manager_client = assigned
    post_form(manager_client, "/crypto/keys", {})
    assert post_form(manager_client, path + "/sign", {"signer_id": 999}, form_path=path).status_code == 302
    assert post_form(manager_client, path + "/sign", {}, form_path=path).status_code == 409
    with app.app_context():
        assert db.session.scalar(select(DocumentSignature)).signer_id == manager


def test_rotation_preserves_historical_signatures(app, signed):
    path, _, manager_client = signed
    post_form(manager_client, "/crypto/keys", {})
    response = post_form(manager_client, path + "/verify", {}, form_path=path)
    assert "INVÁLIDA".encode() not in response.data
    with app.app_context():
        keys = db.session.scalars(select(SigningKey)).all()
        assert len(keys) == 2
        assert sum(key.active for key in keys) == 1
    assert post_form(manager_client, path + "/sign", {}, form_path=path).status_code == 302


def test_department_change_revokes_owner_access(app, client, document):
    path, owner = document
    with app.app_context():
        db.session.get(User, owner).department = "Otro"
        db.session.commit()
    assert client.get(path + "/download").status_code == 403


def test_revoked_session_blocks_service_inside_transaction(app, client, document):
    from app.auth.models import AuthSession
    from app.crypto.services import AccessDenied, read_document
    from sqlalchemy import delete

    path, _ = document
    with client.session_transaction() as stored:
        cookie_state = dict(stored)
    with app.app_context():
        db.session.execute(delete(AuthSession))
        db.session.commit()
    with app.test_request_context():
        from flask import session
        session.update(cookie_state)
        with pytest.raises(AccessDenied):
            read_document(path.rsplit("/", 1)[1])


def test_csrf_required_and_anonymous_redirects(app, client, document):
    path, _ = document
    assert client.post(path + "/assign", data={"signer_id": 1}).status_code == 400
    anonymous = app.test_client()
    for endpoint in ["/crypto", path, path + "/download", "/crypto/keys"]:
        assert anonymous.get(endpoint).location.endswith("/auth/login")


@pytest.mark.parametrize("content,filename", [(b"", "empty.txt"), (b"binary", "a.exe"),
                                              (b"\xff", "bad.txt"), (b"a\x00b", "bad.txt"),
                                              (b"a", "../../")])
def test_invalid_uploads_rejected(app, client, make_user, content, filename):
    _, secret = make_user()
    sign_in(client, app, "prueba", secret)
    assert upload(client, content, filename).status_code == 422


def test_missing_master_key_fails_closed(app, client, document):
    path, _ = document
    del app.extensions["crypto_master_key"]
    assert client.get(path + "/download").status_code == 503


def test_wrong_master_key_never_releases_plaintext(app, client, document):
    path, _ = document
    app.extensions["crypto_master_key"] = secrets.token_bytes(32)
    response = client.get(path + "/download")
    assert response.status_code == 409
    assert CONTENT not in response.data


def test_invalid_configuration_fails_on_startup(app):
    config = {"TESTING": True, "SECRET_KEY": app.config["SECRET_KEY"],
              "TOTP_ENCRYPTION_KEY": app.config["TOTP_ENCRYPTION_KEY"],
              "PASSWORD_HASH_METHOD": "scrypt:1024:8:1", "CRYPTO_MASTER_KEY": "bad!"}
    with pytest.raises(RuntimeError, match="CRYPTO_MASTER_KEY"):
        create_app(config)
    raw = base64.urlsafe_b64decode(config["TOTP_ENCRYPTION_KEY"])
    config["CRYPTO_MASTER_KEY"] = base64.b64encode(raw).decode()
    with pytest.raises(RuntimeError, match="independiente"):
        create_app(config)


def test_oversized_upload_and_verification_rejected(client, document):
    from app.crypto.services import MAX_DOCUMENT_BYTES

    path, _ = document
    # Body below the multipart request cap but above the per-document cap.
    oversized = b"a" * (MAX_DOCUMENT_BYTES + 1)
    assert upload(client, oversized).status_code == 422
    response = post_form(client, path + "/verify", {"file": (BytesIO(oversized), "large.txt")}, form_path=path)
    assert response.status_code == 422


@pytest.mark.parametrize("target", ["signature", "public_key", "private_ciphertext", "signer_id"])
def test_tampered_signing_material_fails_closed(app, signed, target):
    path, _, manager_client = signed
    with app.app_context():
        signature = db.session.scalar(select(DocumentSignature))
        key = db.session.get(SigningKey, signature.key_id)
        if target == "signature":
            signature.signature = b"alterada"
        elif target == "public_key":
            key.public_key = b"no es una clave PEM"
        elif target == "signer_id":
            signature.signer_id = db.session.scalar(select(ProtectedDocument.owner_id))
        else:
            key.private_ciphertext = b"alterada"
            # Allow another signing attempt so it actually opens the damaged key.
            db.session.delete(signature)
        db.session.commit()
    if target == "private_ciphertext":
        assert post_form(manager_client, path + "/sign", {}, form_path=path).status_code == 409
    else:
        response = post_form(manager_client, path + "/verify", {}, form_path=path)
        assert "INVÁLIDA".encode() in response.data


def test_explicit_assignment_allows_manager_from_other_department(app, assigned):
    path, manager, manager_client = assigned
    with app.app_context():
        db.session.get(User, manager).department = "Finanzas"
        db.session.commit()
    assert manager_client.get(path + "/download").data == CONTENT


def test_original_copy_passes_hash_and_signature(signed):
    path, _, manager_client = signed
    response = post_form(manager_client, path + "/verify", {"file": (BytesIO(CONTENT), "original.txt")}, form_path=path)
    assert b"NO COINCIDE" not in response.data
    assert "INVÁLIDA".encode() not in response.data
    assert b"COINCIDE" in response.data


def test_persistence_survives_new_app_instance(app, client, document):
    from app.crypto.services import recover

    path, _ = document
    key = base64.b64encode(app.extensions["crypto_master_key"]).decode()
    reopened = create_app({"TESTING": True, "SECRET_KEY": app.config["SECRET_KEY"],
                           "TOTP_ENCRYPTION_KEY": app.config["TOTP_ENCRYPTION_KEY"],
                           "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"],
                           "PASSWORD_HASH_METHOD": "scrypt:1024:8:1", "CRYPTO_MASTER_KEY": key})
    with reopened.app_context():
        record = db.session.get(ProtectedDocument, path.rsplit("/", 1)[1])
        assert recover(record) == CONTENT
        db.engine.dispose()


def test_large_upload_does_not_spool_plaintext_to_temporary_file(client, document, monkeypatch):
    def unexpected_spool(*args, **kwargs):
        raise AssertionError("Crypto upload reached Werkzeug's disk-spooling factory")

    monkeypatch.setattr("werkzeug.wrappers.request.default_stream_factory", unexpected_spool)
    assert upload(client, b"ficticio\n" * 100_000).status_code == 302


def test_request_limit_runs_before_csrf_parses_large_body(client, document):
    from app.crypto.services import MAX_DOCUMENT_BYTES

    assert upload(client, b"a" * (MAX_DOCUMENT_BYTES + 128 * 1024)).status_code == 413
