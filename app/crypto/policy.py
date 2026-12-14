"""Document authorization. Call with the current, server-resolved actor."""
from sqlalchemy import and_, exists, false, or_, select

from app.auth.models import Role
from .models import DocumentReadGrant, ProtectedDocument


def may_upload(actor):
    return bool(actor and actor.is_active and actor.role == Role.EMPLOYEE)


def may_manage(actor, document):
    return bool(may_upload(actor) and document.owner_id == actor.id
                and document.department == actor.department)


def may_sign(actor, document):
    return bool(actor and actor.is_active and actor.role == Role.MANAGER
                and document.assigned_signer_id == actor.id)


def readable_by(actor):
    """One SQL predicate for listing, lookup and service-side authorization."""
    if not actor or not actor.is_active or actor.role not in (Role.EMPLOYEE, Role.MANAGER, Role.ADMIN):
        return false()
    explicit_grant = exists(select(1).where(
        DocumentReadGrant.document_id == ProtectedDocument.id,
        DocumentReadGrant.user_id == actor.id,
    ))
    if actor.role == Role.EMPLOYEE:
        return or_(explicit_grant, and_(ProtectedDocument.owner_id == actor.id,
                                        ProtectedDocument.department == actor.department))
    if actor.role == Role.MANAGER:
        return or_(explicit_grant, ProtectedDocument.assigned_signer_id == actor.id)
    return explicit_grant
