import time

import pytest
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

from app import create_app
from app.auth.models import Role, User
from app.auth.totp import encrypt_secret, new_secret
from app.extensions import db
from tests.auth.helpers import PASSWORD, sign_in


@pytest.fixture
def app(tmp_path):
    current_time = [int(time.time()) // 30 * 30 + 10]
    events = []
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": Fernet.generate_key().decode(),
        "TOTP_ENCRYPTION_KEY": Fernet.generate_key(),
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{(tmp_path / 'auth.db').as_posix()}",
        "PASSWORD_HASH_METHOD": "scrypt:1024:8:1",
        "AUTH_CLOCK": lambda: current_time[0],
    }, audit_sink=events.append)
    application.test_time = current_time
    application.audit_events = events
    with application.app_context():
        db.create_all()
    yield application
    with application.app_context():
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def make_user(app):
    def create(username="prueba", role=Role.EMPLOYEE, enabled=True, active=True):
        secret = new_secret() if enabled else None
        with app.app_context():
            user = User(username=username, email=f"{username}@example.com",
                        department="Operaciones", role=role.value, is_active=active,
                        password_hash=generate_password_hash(PASSWORD, app.config["PASSWORD_HASH_METHOD"]),
                        totp_secret_encrypted=encrypt_secret(secret) if secret else None,
                        mfa_enabled=enabled)
            db.session.add(user)
            db.session.commit()
            return user.id, secret
    return create


@pytest.fixture
def administrator(app, client, make_user):
    user_id, secret = make_user("admin", Role.ADMIN)
    sign_in(client, app, "admin", secret)
    return user_id
