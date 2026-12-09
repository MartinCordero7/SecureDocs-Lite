from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

import pytest
from sqlalchemy import select

from app.auth.models import LoginChallenge, User
from app.auth.totp import decrypt_secret
from app.extensions import db
from tests.auth.helpers import csrf_token, password_login, post_form, sign_in, totp_code, wrong_code


def test_enrollment_requires_valid_password_and_code_and_stores_ciphertext(app, client, make_user):
    user_id, _ = make_user(enabled=False)
    assert client.get("/auth/mfa/qr").status_code == 404
    assert password_login(client).location == "/auth/mfa/setup"
    assert client.get("/auth/mfa/verify").location == "/auth/mfa/setup"
    setup = client.get("/auth/mfa/setup")
    qr = client.get("/auth/mfa/qr")
    assert qr.mimetype == "image/png"
    assert qr.data.startswith(b"\x89PNG\r\n\x1a\n")
    assert qr.headers["Cache-Control"] == "no-store"
    with app.app_context():
        challenge = db.session.scalar(select(LoginChallenge))
        encrypted = challenge.enrollment_secret
        secret = decrypt_secret(encrypted)
        assert db.session.get(User, user_id).totp_secret_encrypted is None
    assert secret.encode() not in setup.data
    assert secret.encode() not in qr.data
    assert b"otpauth" not in setup.data
    with client.session_transaction() as session:
        assert secret not in str(dict(session))
    assert post_form(client, "/auth/mfa/setup", {"code": wrong_code(app, secret)}).status_code == 401
    assert client.get("/").location == "/auth/login"
    confirmed = post_form(client, "/auth/mfa/setup", {"code": totp_code(app, secret)})
    assert confirmed.location == "/"
    assert client.get("/").status_code == 200
    assert client.get("/auth/mfa/qr").status_code == 404
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.mfa_enabled and user.last_totp_step == app.test_time[0] // 30
        assert user.totp_secret_encrypted == encrypted != secret.encode()
        assert db.session.scalar(select(LoginChallenge)) is None


@pytest.mark.parametrize("offset", [-2, 1])
def test_old_or_future_totp_rejected(app, client, make_user, offset):
    _, secret = make_user()
    candidate = totp_code(app, secret, offset)
    while candidate in {totp_code(app, secret), totp_code(app, secret, -1)}:
        app.test_time[0] += 30
        candidate = totp_code(app, secret, offset)
    password_login(client)
    assert post_form(client, "/auth/mfa/verify", {"code": candidate}).status_code == 401
    assert client.get("/").location == "/auth/login"


def test_previous_step_is_accepted_for_clock_skew(app, client, make_user):
    _, secret = make_user()
    password_login(client)
    code = totp_code(app, secret, -1)
    assert post_form(client, "/auth/mfa/verify", {"code": code}).location == "/"


def test_reused_totp_is_rejected_in_another_login(app, client, make_user):
    _, secret = make_user()
    sign_in(client, app, "prueba", secret)
    other = app.test_client()
    password_login(other)
    assert post_form(other, "/auth/mfa/verify", {"code": totp_code(app, secret)}).status_code == 401
    assert other.get("/").location == "/auth/login"


def test_concurrent_totp_attempts_accept_only_one(app, make_user):
    _, secret = make_user()
    clients = [app.test_client(), app.test_client()]
    endpoints = "/auth/mfa/verify"
    submissions = []
    for browser in clients:
        password_login(browser)
        submissions.append(csrf_token(browser.get(endpoints)))
    barrier = Barrier(2)
    code = totp_code(app, secret)

    def verify(pair):
        browser, csrf = pair
        barrier.wait(timeout=5)
        return browser.post(endpoints, data={"csrf_token": csrf, "code": code}).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(verify, zip(clients, submissions))) == [302, 401]


def test_expired_pending_login_blocks_verification_and_qr(app, client, make_user):
    make_user(enabled=False)
    assert password_login(client).location == "/auth/mfa/setup"
    csrf = csrf_token(client.get("/auth/mfa/setup"))
    app.test_time[0] += app.config["AUTH_PENDING_SECONDS"]
    assert client.get("/auth/mfa/qr").status_code == 404
    response = client.post("/auth/mfa/setup", data={"csrf_token": csrf, "code": "000000"})
    assert response.location == "/auth/login"
    assert client.get("/").location == "/auth/login"


def test_starting_over_revokes_previous_challenge(client, app, make_user):
    make_user(enabled=False)
    assert password_login(client).location == "/auth/mfa/setup"
    name = app.config["SESSION_COOKIE_NAME"]
    previous = client.get_cookie(name).value
    assert password_login(client).location == "/auth/mfa/setup"
    assert client.get("/auth/mfa/qr").status_code == 200
    client.set_cookie(name, previous)
    assert client.get("/auth/mfa/qr").status_code == 404


def test_pending_cancellation_revokes_concurrent_mfa_grant(app, client, make_user, monkeypatch):
    import app.auth.routes as routes

    _, secret = make_user()
    password_login(client)
    path = "/auth/mfa/verify"
    csrf = csrf_token(client.get(path))
    pending = client.get_cookie(app.config["SESSION_COOKIE_NAME"]).value
    other = app.test_client()
    other.set_cookie(app.config["SESSION_COOKIE_NAME"], pending)
    issued = Event()
    finish_response = Event()
    finish = routes._finish

    def delay_response(user, token):
        issued.set()
        assert finish_response.wait(timeout=5)
        return finish(user, token)

    monkeypatch.setattr(routes, "_finish", delay_response)
    with ThreadPoolExecutor(max_workers=1) as executor:
        verification = executor.submit(
            client.post, path, data={"csrf_token": csrf, "code": totp_code(app, secret)},
        )
        try:
            assert issued.wait(timeout=5)
            assert other.post("/auth/logout", data={"csrf_token": csrf}).status_code == 302
        finally:
            finish_response.set()
        assert verification.result(timeout=5).status_code == 302
    assert client.get("/").location == "/auth/login"


def test_mfa_limit_is_shared_across_challenges(app, client, make_user):
    _, secret = make_user()
    app.config["AUTH_MFA_ACCOUNT_LIMIT"] = 2
    password_login(client)
    for _ in range(2):
        assert post_form(client, "/auth/mfa/verify", {"code": wrong_code(app, secret)}).status_code == 401
    other = app.test_client()
    password_login(other)
    response = post_form(other, "/auth/mfa/verify", {"code": totp_code(app, secret)})
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    app.test_time[0] += app.config["AUTH_RATE_WINDOW"]
    sign_in(app.test_client(), app, "prueba", secret)
