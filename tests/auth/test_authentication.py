from tests.auth.helpers import password_login, post_form, wrong_code


def test_p01_valid_password_requires_second_factor(client, make_user):
    make_user()
    response = password_login(client)
    assert response.status_code == 302
    assert response.location == "/auth/mfa/verify"
    assert client.get(response.location).status_code == 200
    assert client.get("/").location == "/auth/login"
    with client.session_transaction() as session:
        assert "_user_id" not in session
        assert "pending_token" in session


def test_p02_wrong_password_is_rejected(client, make_user):
    make_user()
    response = password_login(client, password="Incorrect fixture password")
    assert response.status_code == 401
    assert "No se pudo iniciar sesión" in response.text
    assert client.get("/").location == "/auth/login"
    with client.session_transaction() as session:
        assert "_user_id" not in session
        assert "pending_token" not in session


def test_p03_wrong_totp_leaves_client_unauthenticated(app, client, make_user):
    _, secret = make_user()
    assert password_login(client).location == "/auth/mfa/verify"
    response = post_form(client, "/auth/mfa/verify", {"code": wrong_code(app, secret)})
    assert response.status_code == 401
    assert "No se pudo verificar el código" in response.text
    assert client.get("/").location == "/auth/login"
    with client.session_transaction() as session:
        assert "_user_id" not in session
