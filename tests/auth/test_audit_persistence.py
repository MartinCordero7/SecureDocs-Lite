from datetime import UTC, datetime

from app import create_app
from app.audit import AuditRecord
from app.extensions import db
from tests.auth.helpers import password_login, post_form, totp_code


def test_auth_events_survive_restart(app, make_user):
    user_id, secret = make_user()
    # Use the same database and clock, with the default persistent receiver.
    running = create_app(app.config)
    client = running.test_client()
    assert password_login(client, password="incorrecta").status_code == 401
    assert password_login(client).location == "/auth/mfa/verify"
    assert post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)}).location == "/"
    assert client.get("/admin/users").status_code == 403
    with running.app_context():
        db.engine.dispose()

    restarted = create_app(app.config)
    with restarted.app_context():
        rows = db.session.scalars(db.select(AuditRecord).order_by(AuditRecord.id)).all()
        assert [(r.action, r.actor_id, r.actor_username, r.resource, r.result) for r in rows] == [
            ("LOGIN_FAILED", None, None, "auth/login", "FAILURE"),
            ("MFA_SUCCESS", user_id, "prueba", f"users/{user_id}", "SUCCESS"),
            ("LOGIN_SUCCESS", user_id, "prueba", "auth/session", "SUCCESS"),
            ("ACCESS_DENIED", user_id, "prueba", "users.index", "FAILURE"),
        ]
        expected = datetime.fromtimestamp(app.test_time[0], UTC).replace(tzinfo=None)
        assert all(r.timestamp_utc == expected for r in rows)
