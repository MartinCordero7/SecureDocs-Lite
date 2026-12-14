from datetime import UTC, datetime
import re

import pytest

from app.audit import persist_event
from app.auth.audit import Action, AuditEvent, Result
from app.auth.models import Role, User
from app.extensions import db
from tests.auth.helpers import audit_rows, password_login, post_form, sign_in
from tests.crypto.test_document_policy import actors, protected, submit  # noqa: F401
from tests.crypto.test_workflow import upload


def dashboard_metrics(page):
    assert page.status_code == 200
    return dict(re.findall(r'<strong class="metric-value" id="metric-([^"]+)">([^<]+)</strong>', page.text))


def test_admin_dashboard_uses_accounts_and_audit_without_document_metadata(app, actors, make_user, protected):
    owner, _ = actors["propietario"]
    admin, _ = actors["gestor"]
    make_user("cuenta-inactiva", enabled=False, active=False)
    assert submit(owner, protected + "/grants", {"username": "gestor"}).status_code == 302
    document_id = protected.rsplit("/", 1)[1]
    with app.app_context():
        timestamp = datetime(2026, 12, 13, tzinfo=UTC)
        persist_event(AuditEvent(Action.DOCUMENT_UPLOADED, None, None, timestamp,
                                 f"documents/{document_id}", Result.SUCCESS))
        persist_event(AuditEvent(Action.ACCESS_DENIED, None, None, timestamp,
                                 "users.index", Result.FAILURE))

    dashboard = admin.get("/")
    assert dashboard_metrics(dashboard) == {
        "users-total": "6", "users-active": "5", "users-inactive": "1", "users-mfa": "5",
    }
    assert 'id="metric-audit-success">1<' in dashboard.text
    assert 'id="metric-audit-denied">1<' in dashboard.text
    assert "Documento cargado" in dashboard.text
    assert "/admin/users/new" in dashboard.text and "/admin/audit" in dashboard.text
    for metadata in ("confidencial.txt", "CONFIDENCIAL", document_id):
        assert metadata not in dashboard.text
    assert "confidencial.txt" in admin.get("/crypto").text


def test_employee_dashboard_counts_only_readable_documents(actors, protected):
    owner, _ = actors["propietario"]
    colleague, _ = actors["companero"]
    manager, manager_id = actors["gerente"]
    shared = upload(colleague, filename="compartido.txt").location
    assert upload(colleague, filename="privado.txt").status_code == 302
    assert submit(colleague, shared + "/grants", {"username": "propietario"}).status_code == 302
    assert submit(owner, protected + "/assign", {"signer_id": manager_id}).status_code == 302

    page = owner.get("/")
    assert dashboard_metrics(page) == {"owned": "1", "shared": "1", "pending": "1", "signed": "0"}
    assert all(value in page.text for value in ("confidencial.txt", "compartido.txt", "/crypto/upload"))
    assert all(value not in page.text for value in ("privado.txt", "/admin/users", "/admin/audit", "/crypto/keys"))

    assert post_form(manager, "/crypto/keys", {}).status_code == 302
    assert submit(manager, protected + "/sign").status_code == 302
    owner_id = actors["propietario"][1]
    assert submit(colleague, shared + f"/grants/{owner_id}/revoke").status_code == 302
    updated = owner.get("/")
    assert dashboard_metrics(updated) == {"owned": "1", "shared": "0", "pending": "0", "signed": "1"}
    assert "compartido.txt" not in updated.text


def test_manager_dashboard_separates_assignments_and_read_grants(actors, protected):
    owner, _ = actors["propietario"]
    manager, manager_id = actors["gerente"]
    shared = upload(owner, filename="solo-lectura.txt").location
    assert upload(owner, filename="no-autorizado.txt").status_code == 302
    assert submit(owner, shared + "/grants", {"username": "gerente"}).status_code == 302
    assert submit(owner, protected + "/assign", {"signer_id": manager_id}).status_code == 302

    page = manager.get("/")
    assert dashboard_metrics(page) == {"assigned": "1", "pending": "1", "signed": "0", "signing-key": "Sin clave"}
    assert "solo-lectura.txt" in page.text and "no-autorizado.txt" not in page.text
    assert "/crypto/keys" in page.text and "/crypto/upload" not in page.text and "/admin/audit" not in page.text
    assigned = manager.get("/crypto?view=assigned")
    assert "confidencial.txt" in assigned.text and "solo-lectura.txt" not in assigned.text
    assert protected + "/sign" not in manager.get(shared).text

    assert post_form(manager, "/crypto/keys", {}).status_code == 302
    assert submit(manager, protected + "/sign").status_code == 302
    assert dashboard_metrics(manager.get("/")) == {
        "assigned": "1", "pending": "0", "signed": "1", "signing-key": "Activa",
    }
    detail = manager.get(protected)
    assert "Verificación no realizada" in detail.text
    assert "Ya existe una firma con tu clave activa." in detail.text
    assert "PRIVATE KEY" not in manager.get("/crypto/keys").text


def test_audit_filters_counts_and_pagination_follow_the_same_query(app, actors):
    admin, _ = actors["gestor"]
    manager, _ = actors["gerente"]
    with app.app_context():
        day = datetime(2026, 12, 13, tzinfo=UTC)
        for number in range(51):
            persist_event(AuditEvent(Action.ACCESS_DENIED, None, "alex", day,
                                     f"documentos/{number}", Result.FAILURE))
        persist_event(AuditEvent(Action.DOCUMENT_VERIFIED, None, "alex", day, "documentos/externo", Result.FAILURE))
        persist_event(AuditEvent(Action.ACCESS_DENIED, None, "alex", day.replace(day=12), "fecha/otra", Result.FAILURE))
        persist_event(AuditEvent(Action.ACCESS_DENIED, None, "otro", day, "actor/otro", Result.FAILURE))

    query = "/admin/audit?actor=ALEX&action=ACCESS_DENIED&outcome=denied&day=2026-12-13"
    page_one = admin.get(query)
    assert page_one.status_code == 200
    assert "default-src 'self'" in page_one.headers["Content-Security-Policy"]
    assert 'id="metric-audit-denied">51<' in page_one.text
    assert 'id="metric-audit-failure">0<' in page_one.text
    assert 'page=2&amp;actor=ALEX&amp;action=ACCESS_DENIED&amp;outcome=denied&amp;day=2026-12-13' in page_one.text
    rows = list(audit_rows(page_one))
    assert len(rows) == 50
    assert all(row[:3] == ("2026-12-13 00:00:00", "alex", "ACCESS_DENIED") for row in rows)
    assert list(audit_rows(admin.get(query + "&page=2"))) == [
        ("2026-12-13 00:00:00", "alex", "ACCESS_DENIED", "documentos/0", "Denegada"),
    ]
    assert "puede dejar eventos fuera del historial" in page_one.text
    assert list(audit_rows(admin.get("/admin/audit?day=invalida"))) == []
    assert manager.get(query).status_code == 403


def test_dashboard_escapes_profile_values_and_preserves_logout_csrf(app, make_user):
    user_id, secret = make_user()
    department = '<em data-profile="unsafe">Control</em>'
    with app.app_context():
        db.session.get(User, user_id).department = department
        db.session.commit()
    client = app.test_client()
    sign_in(client, app, "prueba", secret)
    page = client.get("/")
    assert department not in page.text
    assert "&lt;em data-profile=" in page.text
    assert client.post("/auth/logout").status_code == 400
    assert post_form(client, "/auth/logout", {}, form_path="/").location == "/auth/login"
    assert client.get("/").location == "/auth/login"


@pytest.mark.parametrize("mfa_enabled, path", [(True, "/auth/mfa/verify"), (False, "/auth/mfa/setup")])
def test_partial_auth_uses_guest_layout_and_never_echoes_codes(app, client, make_user, mfa_enabled, path):
    make_user(enabled=mfa_enabled)
    assert password_login(client).location == path
    page = client.get(path)
    assert 'class="guest"' in page.text and 'class="sidebar"' not in page.text
    assert ('src="/auth/mfa/qr"' in page.text) is (not mfa_enabled)
    assert client.get("/").location == "/auth/login"
    response = post_form(client, path, {"code": "000000000"})
    assert response.status_code == 401
    assert "000000000" not in response.text
