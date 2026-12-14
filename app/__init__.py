import os
import secrets
import time
from pathlib import Path

from cryptography.fernet import Fernet
from flask import Flask, render_template, request
from sqlalchemy import event
from werkzeug.security import generate_password_hash

from .extensions import csrf, db, login_manager
from .audit import audit, persist_event


def create_app(test_config=None, *, audit_sink=persist_event):
    from .auth import init_auth
    from .auth.decorators import fully_authenticated

    app = Flask(__name__)
    from .crypto.request import ProtectedUploadRequest
    app.request_class = ProtectedUploadRequest
    database = os.getenv("SECUREDOCS_DATABASE", "securedocs.sqlite3")
    if Path(database).name != database or not database or any(c in database for c in ":?\\/"):
        raise RuntimeError("SECUREDOCS_DATABASE debe ser un nombre de archivo.")
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECUREDOCS_SECRET_KEY"),
        TOTP_ENCRYPTION_KEY=os.getenv("SECUREDOCS_TOTP_KEY"),
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{database}",
        SQLALCHEMY_ENGINE_OPTIONS={"hide_parameters": True},
        SESSION_COOKIE_NAME="securedocs_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SECUREDOCS_SECURE_COOKIE", "1") != "0",
        WTF_CSRF_TIME_LIMIT=900,
        PASSWORD_HASH_METHOD="scrypt:131072:8:1",
        AUTH_CLOCK=time.time,
        AUTH_PENDING_SECONDS=300,
        AUTH_SESSION_SECONDS=8 * 60 * 60,
        AUTH_RATE_WINDOW=300,
        AUTH_PASSWORD_ACCOUNT_LIMIT=5,
        AUTH_PASSWORD_SOURCE_LIMIT=30,
        AUTH_MFA_ACCOUNT_LIMIT=5,
        AUTH_MFA_SOURCE_LIMIT=30,
        AUTH_RENEWAL_ACCOUNT_LIMIT=5,
        AUTH_RENEWAL_SOURCE_LIMIT=30,
    )
    if test_config is not None:
        app.config.update(test_config)
    if len(app.config["SECRET_KEY"] or "") < 32:
        raise RuntimeError("Configura SECUREDOCS_SECRET_KEY con al menos 32 caracteres aleatorios.")
    try:
        app.extensions["totp_cipher"] = Fernet(app.config["TOTP_ENCRYPTION_KEY"])
    except (TypeError, ValueError):
        raise RuntimeError("Configura SECUREDOCS_TOTP_KEY con una clave Fernet válida.") from None
    totp_key = app.config["TOTP_ENCRYPTION_KEY"]
    if isinstance(totp_key, bytes):
        totp_key = totp_key.decode()
    if app.config["SECRET_KEY"] in (totp_key, totp_key.encode()):
        raise RuntimeError("Configura claves independientes para sesiones y TOTP.")
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    with app.app_context():
        if db.engine.dialect.name != "sqlite":
            raise RuntimeError("Este módulo requiere SQLite.")
        event.listen(db.engine, "connect", _enable_foreign_keys)
    login_manager.init_app(app)

    @app.before_request
    def limit_auth_form_size():
        if request.blueprint in {"auth", "users"}:
            request.max_content_length = 64 * 1024
        elif request.blueprint == "crypto":
            from .crypto.services import MAX_DOCUMENT_BYTES
            # Must run before CSRF parses multipart uploads.
            request.max_content_length = MAX_DOCUMENT_BYTES + 64 * 1024

    csrf.init_app(app)
    app.extensions["auth_dummy_hash"] = generate_password_hash(
        secrets.token_urlsafe(32), app.config["PASSWORD_HASH_METHOD"],
    )
    init_auth(app, audit_sink)
    app.register_blueprint(audit)
    from .crypto import init_crypto
    init_crypto(app)

    @app.get("/")
    @fully_authenticated
    def home():
        return render_template("auth/home.html")

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if request.blueprint in {"auth", "users"} or request.endpoint == "home":
            response.headers.setdefault("Content-Security-Policy",
                                        "default-src 'self'; frame-ancestors 'none'; "
                                        "base-uri 'none'; form-action 'self'; object-src 'none'")
        if response.mimetype == "text/html" or response.status_code in (302, 303):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    return app


def _enable_foreign_keys(connection, _record):
    connection.execute("PRAGMA foreign_keys=ON")
