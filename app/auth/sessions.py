from hmac import digest

from flask import current_app, session
from flask_login import login_user, logout_user
from sqlalchemy import delete, select

from app.extensions import db

from .models import AuthSession, LoginChallenge, User
from .storage import now, token_hash, write_transaction


def _resolve(store, model, key, timestamp):
    token = session.get(key)
    if not isinstance(token, str):
        return None, None
    record = store.execute(select(User, model).join(model, User.id == model.user_id).where(
        model.token_hash == token_hash(token),
        model.expires_at > timestamp,
        User.is_active.is_(True),
        User.auth_version == model.auth_version,
    )).one_or_none()
    return record if record is not None else (None, None)


def pending_login(store=db.session, timestamp=None):
    return _resolve(store, LoginChallenge, "pending_token", now() if timestamp is None else timestamp)


def session_user(store=db.session):
    user, _ = _resolve(store, AuthSession, "auth_token", now())
    if user and user.mfa_enabled and not user.password_change_required:
        return user
    return None


def issue_session(transaction, user, challenge, timestamp):
    transaction.delete(challenge)
    transaction.execute(delete(AuthSession).where(AuthSession.expires_at <= timestamp))
    token = _grant_token(session["pending_token"])
    transaction.add(AuthSession(
        token_hash=token_hash(token),
        user_id=user.id,
        auth_version=user.auth_version,
        expires_at=timestamp + current_app.config["AUTH_SESSION_SECONDS"],
    ))
    return token


def _grant_token(pending_token):
    # A cancellation can find an issued grant even after its challenge was consumed.
    key = current_app.config["SECRET_KEY"]
    if isinstance(key, str):
        key = key.encode()
    return digest(key, b"auth-grant\x00" + pending_token.encode(), "sha256").hex()


def cancel_pending_login(transaction, timestamp):
    token = session.get("pending_token")
    if not isinstance(token, str):
        return
    transaction.execute(delete(LoginChallenge).where(LoginChallenge.token_hash == token_hash(token)))
    expires = session.get("pending_expires_at")
    if isinstance(expires, int) and expires > timestamp:
        transaction.execute(delete(AuthSession).where(AuthSession.token_hash == token_hash(_grant_token(token))))


def complete_login(user, token):
    session.clear()
    login_user(user, fresh=True)
    session["auth_token"] = token


def end_login():
    with write_transaction() as transaction:
        cancel_pending_login(transaction, now())
        token = session.get("auth_token")
        if isinstance(token, str):
            transaction.execute(delete(AuthSession).where(AuthSession.token_hash == token_hash(token)))
    logout_user()
    session.clear()
