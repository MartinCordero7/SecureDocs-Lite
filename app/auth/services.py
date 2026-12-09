from flask import current_app
from sqlalchemy import delete, select
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db

from .models import LoginChallenge, User
from .sessions import cancel_pending_login, issue_session, pending_login
from .storage import new_token, now, token_hash, write_transaction
from .totp import encrypt_secret, matching_step, new_secret


def password_hash(password):
    return generate_password_hash(password, current_app.config["PASSWORD_HASH_METHOD"])


def verify_password(username, password):
    user = db.session.scalar(select(User).where(User.username == username))
    stored_hash = user.password_hash if user else current_app.extensions["auth_dummy_hash"]
    valid = check_password_hash(stored_hash, password)
    return user if valid and user and user.is_active else None


def start_challenge(verified_user):
    token = new_token()
    with write_transaction() as transaction:
        timestamp = now()
        user = transaction.get(User, verified_user.id)
        if not user or not user.is_active or user.auth_version != verified_user.auth_version:
            return None
        transaction.execute(delete(LoginChallenge).where(LoginChallenge.expires_at <= timestamp))
        cancel_pending_login(transaction, timestamp)
        expires_at = timestamp + current_app.config["AUTH_PENDING_SECONDS"]
        transaction.add(LoginChallenge(
            token_hash=token_hash(token),
            user_id=user.id,
            auth_version=user.auth_version,
            expires_at=expires_at,
            enrollment_secret=None if user.mfa_enabled else encrypt_secret(new_secret()),
        ))
    return token, expires_at


def verify_second_factor(code):
    with write_transaction() as transaction:
        timestamp = now()
        user, challenge = pending_login(transaction, timestamp)
        if challenge is None or challenge.mfa_verified:
            return None, None, False
        enrolling = challenge.enrollment_secret is not None
        ciphertext = challenge.enrollment_secret if enrolling else user.totp_secret_encrypted
        step = matching_step(ciphertext, code, timestamp, user.last_totp_step)
        if step is None:
            return None, None, False
        if enrolling:
            user.mfa_enabled = True
            user.totp_secret_encrypted = challenge.enrollment_secret
            user.auth_version += 1
            challenge.auth_version = user.auth_version
            challenge.enrollment_secret = None
        user.last_totp_step = step
        challenge.mfa_verified = True
        if user.password_change_required:
            return user, None, enrolling
        return user, issue_session(transaction, user, challenge, timestamp), enrolling


def change_temporary_password(password):
    verified_user, challenge = pending_login()
    if not challenge or not challenge.mfa_verified or not verified_user.password_change_required:
        return None, None
    if check_password_hash(verified_user.password_hash, password):
        raise ValueError("Elige una contraseña distinta de la temporal.")
    replacement = password_hash(password)
    with write_transaction() as transaction:
        timestamp = now()
        user, challenge = pending_login(transaction, timestamp)
        if challenge is None or not challenge.mfa_verified or not user.password_change_required:
            return None, None
        user.password_hash = replacement
        user.password_change_required = False
        user.auth_version += 1
        return user, issue_session(transaction, user, challenge, timestamp)
