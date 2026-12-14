"""Role and attribute checks through the document HTTP handlers."""
import pytest

from app.auth.models import Role, User
from app.crypto.models import DocumentReadGrant, DocumentSignature, ProtectedDocument
from app.extensions import db
from tests.auth.helpers import csrf_token, post_form, sign_in
from tests.crypto.test_workflow import CONTENT, upload


@pytest.fixture
def actors(app, make_user):
    users = {}
    for name, role, department in (
        ("propietario", Role.EMPLOYEE, "Operaciones"),
        ("companero", Role.EMPLOYEE, "Operaciones"),
        ("externo", Role.EMPLOYEE, "Finanzas"),
        ("gerente", Role.MANAGER, "Finanzas"),
        ("gestor", Role.ADMIN, "Operaciones"),
    ):
        key, secret = make_user(name, role)
        with app.app_context():
            db.session.get(User, key).department = department
            db.session.commit()
        client = app.test_client()
        sign_in(client, app, name, secret)
        users[name] = (client, key)
    return users


@pytest.fixture
def protected(actors):
    response = upload(actors["propietario"][0], filename="confidencial.txt")
    assert response.status_code == 302
    return response.location


def submit(client, endpoint, fields=None):
    return client.post(endpoint, data={
        "csrf_token": csrf_token(client.get("/crypto")),
        **(fields or {}),
    })


@pytest.mark.parametrize("name", ["companero", "externo", "gerente", "gestor"])
def test_nonowners_are_denied_on_document_paths(actors, protected, name):
    reader, _ = actors[name]
    assert b"confidencial.txt" not in reader.get("/crypto").data
    assert reader.get(protected).status_code == 403
    assert reader.get(protected + "/download").status_code == 403
    assert submit(reader, protected + "/verify").status_code == 403
    assert submit(reader, protected + "/sign").status_code == 403
    assert submit(reader, protected + "/grants", {"username": "companero"}).status_code == 403
    assert submit(reader, protected + "/assign", {"signer_id": actors["gerente"][1]}).status_code == 403


@pytest.mark.parametrize("name", ["companero", "externo", "gerente", "gestor"])
def test_explicit_grant_only_allows_reads_and_revocation_is_immediate(app, actors, protected, name):
    owner, _ = actors["propietario"]
    reader, reader_id = actors[name]
    assert submit(owner, protected + "/grants", {"username": name}).status_code == 302
    assert b"confidencial.txt" in reader.get("/crypto").data
    assert reader.get(protected).status_code == 200
    assert reader.get(protected + "/download").data == CONTENT
    assert submit(reader, protected + "/verify").status_code == 200
    assert submit(reader, protected + "/sign").status_code == 403
    assert submit(reader, protected + "/grants", {"username": "propietario"}).status_code == 403
    assert submit(reader, protected + f"/grants/{reader_id}/revoke").status_code == 403
    assert submit(reader, protected + "/assign", {"signer_id": actors["gerente"][1]}).status_code == 403
    assert submit(owner, protected + f"/grants/{reader_id}/revoke").status_code == 302
    assert reader.get(protected + "/download").status_code == 403
    assert b"confidencial.txt" not in reader.get("/crypto").data
    with app.app_context():
        assert db.session.scalar(db.select(DocumentReadGrant)) is None
        assert db.session.scalar(db.select(DocumentSignature)) is None


def test_only_assigned_manager_can_sign(app, actors, protected):
    owner, _ = actors["propietario"]
    manager, manager_id = actors["gerente"]
    assert submit(manager, "/crypto/keys").status_code == 302
    assert submit(manager, protected + "/sign").status_code == 403
    assert submit(owner, protected + "/assign", {"signer_id": manager_id}).status_code == 302
    assert manager.get(protected + "/download").data == CONTENT
    assert submit(manager, protected + "/sign").status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(DocumentSignature.signer_id)) == manager_id


def test_department_change_removes_owner_access_without_grant(app, actors, protected):
    owner, owner_id = actors["propietario"]
    with app.app_context():
        account = db.session.get(User, owner_id)
        account.department = "Finanzas"
        db.session.commit()
    assert owner.get(protected + "/download").status_code == 403
    assert submit(owner, protected + "/grants", {"username": "externo"}).status_code == 403
    assert b"confidencial.txt" not in owner.get("/crypto").data


def test_grants_require_csrf_and_active_distinct_recipient(app, actors, protected):
    owner, owner_id = actors["propietario"]
    other_id = actors["externo"][1]
    with app.app_context():
        db.session.get(User, other_id).is_active = False
        db.session.commit()
    assert owner.post(protected + "/grants", data={"username": "companero"}).status_code == 400
    for username in ["externo", "propietario", "desconocido"]:
        assert submit(owner, protected + "/grants", {"username": username}).status_code == 422
    with app.app_context():
        assert db.session.scalar(db.select(DocumentReadGrant)) is None
        assert db.session.scalar(db.select(ProtectedDocument.owner_id)) == owner_id
