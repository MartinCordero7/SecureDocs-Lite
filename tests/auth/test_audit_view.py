from datetime import UTC, datetime

import pytest

from app import create_app
from app.auth.models import Role
from tests.auth.helpers import password_login, sign_in


def test_audit_requires_completed_login(app, client, make_user):
    make_user(role=Role.ADMIN)
    assert client.get("/admin/audit").location == "/auth/login"
    assert password_login(client).location == "/auth/mfa/verify"
    assert client.get("/admin/audit").location == "/auth/login"


@pytest.mark.parametrize("role", [Role.EMPLOYEE, Role.MANAGER])
def test_non_admin_cannot_read_audit(app, client, make_user, role):
    _, secret = make_user(role=role)
    sign_in(client, app, "prueba", secret)
    assert "/admin/audit" not in client.get("/").text
    assert client.get("/admin/audit").status_code == 403


def test_admin_can_read_recorded_events(app, make_user):
    _, secret = make_user(role=Role.ADMIN)
    client = create_app(app.config).test_client()
    sign_in(client, app, "prueba", secret)
    assert "/admin/audit" in client.get("/").text
    response = client.get("/admin/audit")
    assert response.status_code == 200
    assert "no-store" in response.headers["Cache-Control"]
    for value in ("LOGIN_SUCCESS", "prueba", "auth/session", "Éxito", "UTC"):
        assert value in response.text


def test_p11_admin_sees_permitted_and_denied_operations(app, make_user):
    _, employee_secret = make_user(username="empleado")
    _, admin_secret = make_user(username="auditor", role=Role.ADMIN)
    running = create_app(app.config)
    employee = running.test_client()
    sign_in(employee, app, "empleado", employee_secret)
    assert employee.get("/admin/users").status_code == 403

    admin = running.test_client()
    sign_in(admin, app, "auditor", admin_secret)
    response = admin.get("/admin/audit")
    assert response.status_code == 200
    timestamp = datetime.fromtimestamp(app.test_time[0], UTC).strftime("%Y-%m-%d %H:%M:%S")
    rows = response.text.split("<tr>")
    for action, resource, result in [
        ("LOGIN_SUCCESS", "auth/session", "Éxito"),
        ("ACCESS_DENIED", "users.index", "Fallo"),
    ]:
        expected = [timestamp, "empleado", action, resource, result]
        assert any(all(f"<td>{value}</td>" in row for value in expected) for row in rows)
