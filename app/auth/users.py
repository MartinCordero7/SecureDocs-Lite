from dataclasses import dataclass

from flask import abort
from sqlalchemy import delete, select
from werkzeug.security import check_password_hash

from .audit import Action
from .models import AuthSession, LoginChallenge, Role, User
from .services import password_hash
from .sessions import session_user
from .storage import now, write_transaction
from .totp import matching_step


@dataclass(frozen=True, slots=True)
class Profile:
    username: str
    email: str
    department: str
    role: str
    is_active: bool

    @classmethod
    def from_form(cls, form):
        return cls(form.username.data, form.email.data, form.department.data,
                   form.role.data, form.is_active.data)


class LastAdministrator(ValueError):
    pass


class AdministratorAlreadyInitialized(ValueError):
    pass


class ProfileChanged(ValueError):
    pass


def initialize_administrator(profile, password):
    hashed = password_hash(password)
    with write_transaction() as transaction:
        if transaction.scalar(select(User.id).limit(1)) is not None:
            raise AdministratorAlreadyInitialized
        user = _insert_user(transaction, profile, hashed, temporary=False)
    return user


def create_user(profile, password):
    hashed = password_hash(password)
    with write_transaction() as transaction:
        _require_administrator(transaction)
        return _insert_user(transaction, profile, hashed, temporary=True)


def _insert_user(transaction, profile, hashed, *, temporary):
    user = User(username=profile.username, email=profile.email, department=profile.department,
                role=profile.role, is_active=profile.is_active, password_hash=hashed,
                password_change_required=temporary)
    transaction.add(user)
    transaction.flush()
    return user


def _require_administrator(transaction, expected=None):
    administrator = session_user(transaction)
    if administrator is None or administrator.role != Role.ADMIN:
        abort(403)
    if expected is not None and (administrator.id, administrator.auth_version) != (
        expected.id, expected.auth_version,
    ):
        abort(403)
    return administrator


def _target(transaction, user_id):
    user = transaction.get(User, user_id)
    if user is None:
        abort(404)
    return user


def _protect_last_administrator(transaction, user, profile):
    if user.role != Role.ADMIN or not user.is_active:
        return
    if profile.role == Role.ADMIN and profile.is_active:
        return
    other = transaction.scalar(select(User.id).where(
        User.id != user.id, User.role == Role.ADMIN, User.is_active.is_(True),
    ).limit(1))
    if other is None:
        raise LastAdministrator


def _revoke_access(transaction, user):
    user.auth_version += 1
    transaction.execute(delete(LoginChallenge).where(LoginChallenge.user_id == user.id))
    transaction.execute(delete(AuthSession).where(AuthSession.user_id == user.id))


def update_user(user_id, profile, *, expected_version):
    with write_transaction() as transaction:
        _require_administrator(transaction)
        user = _target(transaction, user_id)
        _require_profile_version(user, expected_version)
        _protect_last_administrator(transaction, user, profile)
        previous = Profile(user.username, user.email, user.department, user.role, user.is_active)
        if profile == previous:
            return []
        events = [Action.USER_UPDATED]
        if user.role != profile.role:
            events.append(Action.ROLE_CHANGED)
        if user.is_active != profile.is_active:
            events.append(Action.USER_ACTIVATED if profile.is_active else Action.USER_DEACTIVATED)
        user.username = profile.username
        user.email = profile.email
        user.department = profile.department
        user.role = profile.role
        user.is_active = profile.is_active
        _revoke_access(transaction, user)
    return events


def reset_credentials(administrator, target, *, expected_version, own_password, code,
                      temporary_password, reset_mfa):
    if not check_password_hash(administrator.password_hash, own_password):
        return False
    _require_profile_version(target, expected_version)
    if check_password_hash(target.password_hash, temporary_password):
        raise ValueError("La contraseña temporal debe ser distinta de la anterior.")
    hashed = password_hash(temporary_password)
    with write_transaction() as transaction:
        actor = _require_administrator(transaction, expected=administrator)
        user = _target(transaction, target.id)
        _require_profile_version(user, expected_version)
        step = matching_step(actor.totp_secret_encrypted, code, now(), actor.last_totp_step)
        if step is None:
            return False
        actor.last_totp_step = step
        user.password_hash = hashed
        user.password_change_required = True
        if reset_mfa:
            user.mfa_enabled = False
            user.totp_secret_encrypted = None
            user.last_totp_step = None
        _revoke_access(transaction, user)
    return True


def _require_profile_version(user, expected_version):
    if user.auth_version != expected_version:
        raise ProfileChanged
