"""Read-only projections for the authorized document views."""
from sqlalchemy import and_, exists, func, select

from app.auth.models import Role, User
from app.extensions import db
from .models import DocumentReadGrant, DocumentSignature, ProtectedDocument, SigningKey
from .policy import readable_by


def signed_document(*conditions):
    return exists(select(1).where(
        DocumentSignature.document_id == ProtectedDocument.id, *conditions,
    ))


def recent_documents(actor, *, limit, assigned_only=False):
    statement = (
        select(ProtectedDocument.id, ProtectedDocument.filename, ProtectedDocument.department,
               ProtectedDocument.classification, User.username.label("owner_username"),
               signed_document().label("signed"))
        .join(User, User.id == ProtectedDocument.owner_id)
        .where(readable_by(actor))
        .order_by(ProtectedDocument.created_at.desc(), ProtectedDocument.id)
        .limit(limit)
    )
    if assigned_only:
        statement = statement.where(ProtectedDocument.assigned_signer_id == actor.id)
    return db.session.execute(statement).all()


def document_overview(actor):
    count = func.count()
    if actor.role == Role.EMPLOYEE:
        owner = ProtectedDocument.owner_id == actor.id
        grant = exists(select(1).where(
            DocumentReadGrant.document_id == ProtectedDocument.id,
            DocumentReadGrant.user_id == actor.id,
        ))
        signed = signed_document()
        metrics = (
            count.filter(owner).label("owned"),
            count.filter(and_(~owner, grant)).label("shared"),
            count.filter(and_(ProtectedDocument.assigned_signer_id.is_not(None), ~signed)).label("pending"),
            count.filter(signed).label("signed"),
        )
    elif actor.role == Role.MANAGER:
        assigned = ProtectedDocument.assigned_signer_id == actor.id
        signed = signed_document(DocumentSignature.signer_id == actor.id)
        metrics = (
            count.filter(assigned).label("assigned"),
            count.filter(and_(assigned, ~signed)).label("pending"),
            count.filter(and_(assigned, signed)).label("signed"),
        )
    else:
        return None

    return db.session.execute(
        select(*metrics).select_from(ProtectedDocument).where(readable_by(actor))
    ).one()


def active_signature_key(actor):
    return db.session.scalar(select(SigningKey.id).where(
        SigningKey.user_id == actor.id, SigningKey.active.is_(True),
    ))
