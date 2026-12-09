import time
from dataclasses import asdict
from datetime import UTC

import pyotp
import pytest
from cryptography.fernet import Fernet
from flask import jsonify
from sqlalchemy import select
from werkzeug.security import check_password_hash

from app import create_app
from app.auth.audit import Action, Result
from app.auth.decorators import fully_authenticated, get_identity
from app.auth.models import AuthSession, LoginChallenge, Role, User
from app.auth.totp import decrypt_secret
from app.extensions import db
from tests.auth.helpers import PASSWORD, csrf_token, password_login, post_form, sign_in, totp_code, wrong_code


def test_integration_identity_is_available_only_after_mfa(app, client, make_user):
    @app.get("/identity")
    @fully_authenticated
    def identity_probe():
        return jsonify(asdict(get_identity()))

    user_id, secret = make_user(role=Role.MANAGER)
    assert client.get("/identity").location == "/auth/login"
    password_login(client)
    assert client.get("/identity").location == "/auth/login"
    post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)})
    assert client.get("/identity?role=ADMIN&department=Otro&id=0").json == {
        "id": user_id, "username": "prueba", "role": "MANAGER", "department": "Operaciones",
        "is_active": True, "mfa_complete": True,
    }


def test_pending_challenge_cannot_access_admin_routes_or_renew_password(app, client, make_user):
    user_id, _ = make_user(role=Role.ADMIN)
    with app.app_context():
        db.session.get(User, user_id).password_change_required = True
        db.session.commit()
    verify = "/auth/mfa/verify"
    assert password_login(client).location == verify
    assert client.get("/auth/password/renew").location == verify
    response = post_form(client, "/auth/password/renew",
                         {"password": "Synthetic replacement", "confirmation": "Synthetic replacement"},
                         form_path=verify)
    assert response.location == verify
    for route in ("/admin/users", "/admin/users/new", f"/admin/users/{user_id}",
                  f"/admin/users/{user_id}/edit", f"/admin/users/{user_id}/reset-password",
                  f"/admin/users/{user_id}/reset-mfa"):
        assert client.get(route).location == "/auth/login"
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.password_change_required
        assert check_password_hash(user.password_hash, PASSWORD)


def test_unknown_and_inactive_users_get_generic_credentials_message(client, make_user):
    make_user("inactivo", active=False)
    make_user()
    responses = [password_login(client, "inactivo"), password_login(client, "inexistente"),
                 password_login(client, password="Incorrect synthetic value")]
    for response in responses:
        assert response.status_code == 401
        assert "No se pudo iniciar sesión con las credenciales proporcionadas." in response.text
    assert client.get("/").location == "/auth/login"


def test_password_limit_applies_across_browsers_and_case_variations(app, client, make_user):
    app.config["AUTH_PASSWORD_ACCOUNT_LIMIT"] = 2
    make_user()
    for username in ("Prueba", "PRUEBA"):
        assert password_login(client, username, "Incorrect synthetic value").status_code == 401
    assert password_login(app.test_client()).status_code == 429
    app.test_time[0] += app.config["AUTH_RATE_WINDOW"]
    assert password_login(app.test_client()).location == "/auth/mfa/verify"


def test_source_limit_covers_distinct_usernames_and_ignores_forged_forwarding(app, client):
    app.config["AUTH_PASSWORD_SOURCE_LIMIT"] = 2
    for number in range(3):
        response = client.post("/auth/login", headers={"X-Forwarded-For": f"192.0.2.{number}"},
                               data={"username": f"unknown{number}", "password": PASSWORD,
                                     "csrf_token": csrf_token(client.get("/auth/login"))})
        assert response.status_code == (429 if number == 2 else 401)


def test_csrf_is_enabled_on_login_mfa_admin_and_logout(app, client, make_user):
    _, secret = make_user(role=Role.ADMIN)
    assert client.post("/auth/login", data={"username": "prueba", "password": PASSWORD}).status_code == 400
    password_login(client)
    assert client.post("/auth/mfa/verify", data={"code": totp_code(app, secret)}).status_code == 400
    assert client.get("/").location == "/auth/login"
    post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)})
    assert client.post("/admin/users/new", data={"role": "ADMIN"}).status_code == 400
    assert client.post("/auth/logout").status_code == 400
    assert client.get("/").status_code == 200
    assert client.get("/auth/logout").status_code == 405


def test_https_csrf_allows_same_origin_forms(app, client, make_user):
    _, secret = make_user()
    origin = "https://securedocs.example.test"
    path = "/auth/login"
    login_page = client.get(path, base_url=origin)
    assert login_page.headers["Referrer-Policy"] == "same-origin"
    data = {"username": "prueba", "password": PASSWORD, "csrf_token": csrf_token(login_page)}
    assert client.post(path, base_url=origin, data=data,
                       headers={"Referer": "https://outside.example.test/"}).status_code == 400
    login = client.post(path, base_url=origin, data=data, headers={"Referer": origin + path})
    assert login.location == "/auth/mfa/verify"
    page = client.get(login.location, base_url=origin)
    response = client.post(login.location, base_url=origin, headers={"Referer": origin + login.location},
                           data={"csrf_token": csrf_token(page), "code": totp_code(app, secret)})
    assert response.location == "/"
    assert client.get("/", base_url=origin).status_code == 200


def test_logout_revokes_the_server_grant(app, client, make_user):
    _, secret = make_user()
    sign_in(client, app, "prueba", secret)
    name = app.config["SESSION_COOKIE_NAME"]
    stale_cookie = client.get_cookie(name).value
    assert post_form(client, "/auth/logout", {}, form_path="/").location == "/auth/login"
    assert client.get("/").location == "/auth/login"
    client.set_cookie(name, stale_cookie)
    assert client.get("/").location == "/auth/login"
    with app.app_context():
        assert db.session.scalar(select(AuthSession)) is None


def test_full_session_expires_and_cookies_have_secure_defaults(app, client, make_user):
    _, secret = make_user()
    response = password_login(client)
    assert {"Secure", "HttpOnly", "SameSite=Lax"} <= set(response.headers["Set-Cookie"].split("; "))
    post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)})
    app.test_time[0] += app.config["AUTH_SESSION_SECONDS"]
    assert client.get("/").location == "/auth/login"


def test_redirect_targets_are_static(app, client, make_user):
    _, secret = make_user()
    assert client.get("/?next=https://example.org").location == "/auth/login"
    response = post_form(client, "/auth/login?next=//example.org", {"username": "prueba", "password": PASSWORD})
    assert response.location == "/auth/mfa/verify"
    response = post_form(client, "/auth/mfa/verify?next=//example.org",
                         {"code": totp_code(app, secret), "next": "//example.org"})
    assert response.location == "/"


def test_tampered_mfa_ciphertext_fails_closed(app, client, make_user):
    user_id, secret = make_user()
    with app.app_context():
        db.session.get(User, user_id).totp_secret_encrypted = b"tampered"
        db.session.commit()
    password_login(client)
    assert post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)}).status_code == 401
    assert client.get("/").location == "/auth/login"


def test_audit_contract_records_outcomes_without_credentials(app, client, make_user):
    user_id, secret = make_user(role=Role.ADMIN)
    invalid = wrong_code(app, secret)
    assert password_login(client, "desconocido").status_code == 401
    password_login(client)
    assert client.get("/admin/users").location == "/auth/login"
    assert post_form(client, "/auth/mfa/verify", {"code": invalid}).status_code == 401
    post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)})
    post_form(client, "/auth/logout", {}, form_path="/")
    failed, denied, failed_mfa, success_mfa, login, logout = app.audit_events
    assert [event.action for event in app.audit_events] == [
        Action.LOGIN_FAILED, Action.ACCESS_DENIED, Action.MFA_FAILED,
        Action.MFA_SUCCESS, Action.LOGIN_SUCCESS, Action.LOGOUT,
    ]
    assert failed.actor_id is None and denied.actor_id is None
    assert failed_mfa.actor_id == success_mfa.actor_id == login.actor_id == logout.actor_id == user_id
    assert failed.result == failed_mfa.result == Result.FAILURE
    assert login.result == logout.result == Result.SUCCESS
    assert all(event.timestamp.tzinfo is UTC and event.resource for event in app.audit_events)
    assert all(item not in repr(app.audit_events) for item in (PASSWORD, secret, "desconocido"))


def test_production_hash_policy_through_cli_and_first_login(tmp_path, request):
    timestamp = int(time.time())
    app = create_app({"TESTING": True, "SECRET_KEY": Fernet.generate_key(),
                      "TOTP_ENCRYPTION_KEY": Fernet.generate_key(),
                      "AUTH_CLOCK": lambda: timestamp,
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{(tmp_path / 'policy.db').as_posix()}"})
    with app.app_context():
        request.addfinalizer(db.engine.dispose)
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    inputs = f"admin\nadmin@example.com\nSistemas\n{PASSWORD}\n{PASSWORD}\n"
    assert runner.invoke(args=["create-admin"], input=inputs).exit_code == 0
    with app.app_context():
        hashed = db.session.scalar(select(User)).password_hash
    assert hashed.startswith("scrypt:131072:8:1$")
    assert check_password_hash(hashed, PASSWORD)
    browser = app.test_client()
    assert password_login(browser, "admin").location == "/auth/mfa/setup"
    assert browser.get("/static/vendor/bootstrap/bootstrap.min.css", buffered=True).status_code == 200
    assert browser.get("/auth/mfa/qr").mimetype == "image/png"
    with app.app_context():
        challenge = db.session.scalar(select(LoginChallenge))
        code = pyotp.TOTP(decrypt_secret(challenge.enrollment_secret)).generate_otp(timestamp // 30)
    assert post_form(browser, "/auth/mfa/setup", {"code": code}).location == "/"
    assert browser.get("/admin/users").status_code == 200


def test_invalid_or_reused_keys_are_rejected():
    secret = Fernet.generate_key()
    for key in ("invalid", secret):
        with pytest.raises(RuntimeError):
            create_app({"TESTING": True, "SECRET_KEY": secret, "TOTP_ENCRYPTION_KEY": key})
