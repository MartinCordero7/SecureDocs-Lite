from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select
from werkzeug.security import check_password_hash

from app.auth.audit import Action
from app.auth.models import LoginChallenge, Role, User
from app.auth.totp import decrypt_secret
from app.extensions import db
from tests.auth.helpers import (
    FINAL_PASSWORD, NEW_PASSWORD, PASSWORD, csrf_token, hidden_fields, password_login,
    post_form, sign_in, totp_code,
)


def profile(username="nuevo", role=Role.EMPLOYEE, active=True):
    data = {"username": username, "email": f"{username}@example.com",
            "department": "Archivo", "role": role}
    if active:
        data["is_active"] = "y"
    return data


def reset_data(app, administrator, *, password=PASSWORD):
    with app.app_context():
        actor = db.session.get(User, administrator)
        secret = decrypt_secret(actor.totp_secret_encrypted)
    return {"administrator_password": password, "password": NEW_PASSWORD, "code": totp_code(app, secret)}


def test_administrator_creates_lists_and_updates_users(app, client, administrator):
    created = post_form(client, "/admin/users/new", {
        **profile("nuevo"), "password": PASSWORD, "mfa_enabled": "true",
        "totp_secret_encrypted": "user input", "password_hash": "user input", "auth_version": "999",
    })
    assert created.status_code == 302
    user_path = created.location
    assert "nuevo" in client.get("/admin/users").text
    assert "nuevo@example.com" in client.get(user_path).text
    changed = post_form(client, f"{user_path}/edit", {
        **profile("renombrado", Role.MANAGER), "department": "Jurídico",
        "id": administrator, "password_change_required": "false",
    })
    assert changed.location == user_path
    assert "Jurídico" in client.get(user_path).text
    with app.app_context():
        user = db.session.get(User, int(user_path.rsplit("/", 1)[1]))
        assert user.username == "renombrado" and user.role == Role.MANAGER
        assert user.department == "Jurídico" and user.is_active
        assert user.password_change_required and user.auth_version == 2
        assert not user.mfa_enabled and user.totp_secret_encrypted is None
        assert user.password_hash != PASSWORD and check_password_hash(user.password_hash, PASSWORD)
        assert user.password_hash not in client.get(user_path).text
    assert [event.action for event in app.audit_events[-3:]] == [
        Action.USER_CREATED, Action.USER_UPDATED, Action.ROLE_CHANGED,
    ]


def test_duplicate_identity_and_unsupported_role_are_rejected(client, administrator):
    base = "/admin/users/new"
    assert post_form(client, base, {**profile("nuevo"), "password": PASSWORD}).status_code == 302
    assert post_form(client, base, {**profile("NUEVO"), "password": PASSWORD}).status_code == 409
    assert post_form(client, base, {**profile("otro"), "email": "NUEVO@example.com",
                                    "password": PASSWORD}).status_code == 409
    assert post_form(client, base, {**profile("otro", "ROOT"), "password": PASSWORD}).status_code == 422
    assert post_form(client, base, {**profile("otro"), "email": "no-correo",
                                    "password": PASSWORD}).status_code == 422


@pytest.mark.parametrize("role", [Role.EMPLOYEE, Role.MANAGER])
def test_non_admin_cannot_assign_self_privileges(app, client, make_user, role):
    user_id, secret = make_user(role=role)
    sign_in(client, app, "prueba", secret)
    assert client.get("/admin/users").status_code == 403
    response = post_form(client, f"/admin/users/{user_id}/edit",
                         profile("prueba", Role.ADMIN), form_path="/")
    assert response.status_code == 403
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.role == role and user.department == "Operaciones"
    assert app.audit_events[-1].action == Action.ACCESS_DENIED


@pytest.mark.parametrize("role,active", [(Role.EMPLOYEE, True), (Role.ADMIN, False)])
def test_last_admin_cannot_be_demoted_or_deactivated(client, administrator, role, active):
    path = f"/admin/users/{administrator}/edit"
    assert post_form(client, path, profile("admin", role, active)).status_code == 409
    assert client.get("/admin/users").status_code == 200


def test_concurrent_admin_demotions_leave_one_active(app, client, administrator, make_user):
    second_id, secret = make_user("otro-admin", Role.ADMIN)
    other = app.test_client()
    sign_in(other, app, "otro-admin", secret)
    barrier = Barrier(2)
    operations = []
    for browser, user_id, name in ((client, administrator, "admin"), (other, second_id, "otro-admin")):
        path = f"/admin/users/{user_id}/edit"
        page = browser.get(path)
        operations.append((browser, path, {**profile(name, Role.EMPLOYEE), **hidden_fields(page),
                                           "csrf_token": csrf_token(page)}))

    def submit(operation):
        browser, path, data = operation
        barrier.wait(timeout=5)
        return browser.post(path, data=data).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(submit, operations)) == [302, 409]
    with app.app_context():
        assert len(db.session.scalars(select(User).where(User.role == Role.ADMIN, User.is_active)).all()) == 1


def test_deactivation_revokes_active_and_pending_sessions(app, client, administrator, make_user):
    user_id, secret = make_user()
    active = app.test_client()
    pending = app.test_client()
    sign_in(active, app, "prueba", secret)
    password_login(pending)
    assert pending.get("/auth/mfa/verify").status_code == 200
    path = f"/admin/users/{user_id}/edit"
    assert post_form(client, path, profile("prueba", active=False)).status_code == 302
    assert active.get("/").location == "/auth/login"
    assert pending.get("/auth/mfa/verify").location == "/auth/login"
    assert password_login(app.test_client()).status_code == 401
    assert post_form(client, path, profile("prueba")).status_code == 302
    assert active.get("/").location == "/auth/login"
    assert pending.get("/auth/mfa/verify").location == "/auth/login"
    actions = [event.action for event in app.audit_events]
    assert Action.USER_ACTIVATED in actions and Action.USER_DEACTIVATED in actions


def test_stale_profile_edit_cannot_reactivate_a_disabled_account(app, client, administrator, make_user):
    user_id, _ = make_user()
    path = f"/admin/users/{user_id}/edit"
    stale = client.get(path)
    assert post_form(client, path, profile("prueba", active=False)).status_code == 302
    response = client.post(path, data={
        **profile("prueba"), **hidden_fields(stale), "csrf_token": csrf_token(stale),
    })
    assert response.status_code == 409
    with app.app_context():
        assert not db.session.get(User, user_id).is_active


def test_password_reset_requires_admin_password_revokes_and_forces_change(app, client, administrator, make_user):
    user_id, secret = make_user()
    active = app.test_client()
    sign_in(active, app, "prueba", secret)
    path = f"/admin/users/{user_id}/reset-password"
    initial = reset_data(app, administrator)
    assert post_form(client, path, {**initial, "code": ""}).status_code == 422
    assert post_form(client, path, initial).status_code == 401
    app.test_time[0] += 30
    assert post_form(client, path, reset_data(app, administrator, password="Incorrect fixture")).status_code == 401
    assert active.get("/").status_code == 200
    assert post_form(client, path, reset_data(app, administrator)).status_code == 302
    assert active.get("/").location == "/auth/login"
    assert password_login(active).status_code == 401
    assert password_login(active, password=NEW_PASSWORD).location == "/auth/mfa/verify"
    app.test_time[0] += 30
    assert post_form(active, "/auth/mfa/verify", {"code": totp_code(app, secret)}).location == "/auth/password/renew"
    assert active.get("/").location == "/auth/login"
    assert post_form(active, "/auth/password/renew", {"password": NEW_PASSWORD,
                                                     "confirmation": NEW_PASSWORD}).status_code == 422
    assert post_form(active, "/auth/password/renew", {"password": FINAL_PASSWORD,
                                                     "confirmation": FINAL_PASSWORD}).location == "/"
    assert active.get("/").status_code == 200


def test_mfa_reset_requires_new_enrollment_and_temporary_password(app, client, administrator, make_user):
    user_id, old_secret = make_user()
    active = app.test_client()
    sign_in(active, app, "prueba", old_secret)
    path = f"/admin/users/{user_id}/reset-mfa"
    app.test_time[0] += 30
    assert post_form(client, path, reset_data(app, administrator)).status_code == 302
    assert active.get("/").location == "/auth/login"
    assert password_login(active).status_code == 401
    assert password_login(active, password=NEW_PASSWORD).location == "/auth/mfa/setup"
    with app.app_context():
        user = db.session.get(User, user_id)
        assert not user.mfa_enabled and user.totp_secret_encrypted is None and user.last_totp_step is None
        challenge = db.session.scalar(select(LoginChallenge).where(LoginChallenge.user_id == user_id))
        secret = decrypt_secret(challenge.enrollment_secret)
    assert secret != old_secret
    assert post_form(active, "/auth/mfa/setup", {"code": totp_code(app, secret)}).location == "/auth/password/renew"
    assert active.get("/").location == "/auth/login"
    assert active.get("/auth/mfa/qr").status_code == 404
    assert post_form(active, "/auth/password/renew", {"password": FINAL_PASSWORD,
                                                     "confirmation": FINAL_PASSWORD}).location == "/"
    assert active.get("/").status_code == 200
    actions = [event.action for event in app.audit_events]
    assert Action.PASSWORD_RESET in actions and Action.MFA_RESET in actions and Action.MFA_ENABLED in actions


def test_stale_reset_preserves_credentials_and_does_not_consume_admin_totp(app, client, administrator, make_user):
    user_id, _ = make_user()
    path = f"/admin/users/{user_id}/reset-password"
    stale = client.get(path)
    assert post_form(client, f"/admin/users/{user_id}/edit", profile("prueba", Role.MANAGER)).status_code == 302
    app.test_time[0] += 30
    data = reset_data(app, administrator)
    response = client.post(path, data={**data, **hidden_fields(stale), "csrf_token": csrf_token(stale)})
    assert response.status_code == 409
    with app.app_context():
        assert check_password_hash(db.session.get(User, user_id).password_hash, PASSWORD)
    assert post_form(client, path, data).status_code == 302


def test_cli_bootstraps_only_once_and_hashes_secret(app):
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    profile_input = "admin\nadmin@example.com\nSistemas\n"
    password_input = f"{PASSWORD}\n{PASSWORD}\n"
    created = runner.invoke(args=["create-admin"], input=f"{profile_input}{PASSWORD[:14]}\n{password_input}")
    assert created.exit_code == 0, created.exception
    assert "La contraseña debe tener entre 15 y 128 caracteres." in created.output
    assert "Repite la contraseña" in created.output
    assert PASSWORD[:14] not in created.output
    assert PASSWORD not in created.output
    assert runner.invoke(args=["create-admin"], input=profile_input + password_input).exit_code == 1
    with app.app_context():
        user = db.session.scalar(select(User))
        assert user.role == Role.ADMIN and user.is_active and not user.mfa_enabled
        assert not user.password_change_required
        assert check_password_hash(user.password_hash, PASSWORD)
