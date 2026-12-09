from dataclasses import dataclass
from functools import wraps

from flask import abort, redirect, request, url_for
from flask_login import current_user

from .audit import Action, Result, emit
from .models import Role


@dataclass(frozen=True, slots=True)
class Identity:
    id: int
    username: str
    role: Role
    department: str
    is_active: bool
    mfa_complete: bool


def get_identity() -> Identity | None:
    if not current_user.is_authenticated:
        return None
    return Identity(current_user.id, current_user.username, Role(current_user.role),
                    current_user.department, current_user.is_active, True)


def roles_required(*roles: Role | str):
    allowed = frozenset(Role(role) for role in roles)

    def decorate(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            identity = get_identity()
            if identity is None:
                emit(Action.ACCESS_DENIED, request.endpoint, result=Result.FAILURE)
                return redirect(url_for("auth.login"))
            if allowed and identity.role not in allowed:
                emit(Action.ACCESS_DENIED, request.endpoint, actor=identity, result=Result.FAILURE)
                abort(403)
            return view(*args, **kwargs)

        return guarded

    return decorate


fully_authenticated = roles_required()
