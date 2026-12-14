"""Official Persona 2 acceptance checks with synthetic users and files."""
from uuid import uuid4

from app.auth.models import User
from app.crypto.models import ProtectedDocument
from app.extensions import db
from tests.crypto.test_document_policy import actors, protected, submit  # noqa: F401
from tests.crypto.test_phase3_upload import fictional_pdf
from tests.crypto.test_workflow import CONTENT, upload


def test_P04_authenticated_upload_persists_ciphertext_and_authorized_user_recovers_file(app, actors):
    owner, owner_id = actors["propietario"]
    pdf = fictional_pdf()
    response = upload(owner, content=pdf, filename="evidencia-ficticia.pdf")
    assert response.status_code == 302
    with app.app_context():
        row = db.session.scalar(db.select(ProtectedDocument))
        assert row.owner_id == owner_id
        assert row.department == "Operaciones"
        assert pdf not in row.ciphertext
        assert len(row.ciphertext) == len(pdf) + 16
    recovered = owner.get(response.location + "/download")
    assert recovered.status_code == 200
    assert recovered.data == pdf
    assert recovered.headers["Cache-Control"] == "no-store"


def test_P08_direct_operations_denied_by_default_including_administrator(actors, protected):
    admin, _ = actors["gestor"]
    assert admin.get("/admin/audit").status_code == 200
    assert b"confidencial.txt" not in admin.get("/crypto").data
    forbidden = admin.get(protected)
    missing = admin.get("/crypto/documents/" + str(uuid4()))
    assert forbidden.status_code == missing.status_code == 403
    message = b"no tiene permiso para realizar esta operaci"
    assert message in forbidden.data and message in missing.data
    assert b"confidencial.txt" not in forbidden.data
    assert admin.get(protected + "/download").status_code == 403
    assert submit(admin, protected + "/verify").status_code == 403
    assert submit(admin, protected + "/sign").status_code == 403

    owner, _ = actors["propietario"]
    assert submit(owner, protected + "/sign").status_code == 403
    manager, manager_id = actors["gerente"]
    assert submit(manager, protected + "/sign").status_code == 403
    assert submit(owner, protected + "/assign", {"signer_id": manager_id}).status_code == 302
    assert submit(manager, "/crypto/keys").status_code == 302
    assert submit(manager, protected + "/sign").status_code == 302


def test_P09_department_rule_and_explicit_exception(app, actors, protected):
    owner, _ = actors["propietario"]
    reviewer, reviewer_id = actors["externo"]
    same_department, _ = actors["companero"]
    with app.app_context():
        assert db.session.get(User, reviewer_id).department == "Finanzas"
        assert db.session.scalar(db.select(ProtectedDocument.department)) == "Operaciones"
    assert owner.get(protected + "/download").status_code == 200
    assert same_department.get(protected).status_code == 403
    assert reviewer.get(protected).status_code == 403
    assert reviewer.get(protected + "/download").status_code == 403
    assert submit(owner, protected + "/grants", {"username": "externo"}).status_code == 302
    assert b"confidencial.txt" in reviewer.get("/crypto").data
    assert reviewer.get(protected).status_code == 200
    allowed = reviewer.get(protected + "/download")
    assert allowed.status_code == 200
    assert allowed.data == CONTENT
    assert submit(reviewer, protected + "/verify").status_code == 200
    assert submit(reviewer, protected + "/sign").status_code == 403
    assert submit(owner, protected + f"/grants/{reviewer_id}/revoke").status_code == 302
    assert reviewer.get(protected + "/download").status_code == 403
    assert submit(reviewer, protected + "/verify").status_code == 403
