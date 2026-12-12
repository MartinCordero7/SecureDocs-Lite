from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from flask import current_app

from .storage import now


class Action(StrEnum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILED = "LOGIN_FAILED"
    MFA_SUCCESS = "MFA_SUCCESS"
    MFA_FAILED = "MFA_FAILED"
    MFA_ENABLED = "MFA_ENABLED"
    MFA_RESET = "MFA_RESET"
    LOGOUT = "LOGOUT"
    USER_CREATED = "USER_CREATED"
    USER_UPDATED = "USER_UPDATED"
    USER_ACTIVATED = "USER_ACTIVATED"
    USER_DEACTIVATED = "USER_DEACTIVATED"
    ROLE_CHANGED = "ROLE_CHANGED"
    PASSWORD_RESET = "PASSWORD_RESET"
    ACCESS_DENIED = "ACCESS_DENIED"
    DOCUMENT_UPLOAD = "DOCUMENT_UPLOAD"
    DOCUMENT_DOWNLOAD = "DOCUMENT_DOWNLOAD"
    DOCUMENT_SIGN = "DOCUMENT_SIGN"


class Result(StrEnum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"


@dataclass(frozen=True, slots=True)
class AuditEvent:
    action: Action
    actor_id: int | None
    actor_username: str | None
    timestamp: datetime
    resource: str
    result: Result


AuditSink = Callable[[AuditEvent], None]


def emit(action, resource, *, actor=None, result=Result.SUCCESS):
    sink: AuditSink | None = current_app.extensions["auth_audit_sink"]
    if sink is None:
        return
    event = AuditEvent(action, actor.id if actor else None, actor.username if actor else None,
                       datetime.fromtimestamp(now(), tz=UTC), resource, result)
    try:
        sink(event)
    except Exception:
        current_app.logger.error("El receptor de auditoría falló para %s", action.value)
