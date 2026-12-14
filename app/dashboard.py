from datetime import UTC, datetime

from flask import render_template
from sqlalchemy import func, select

from .audit import AuditRecord, audit_counts
from .auth.models import ROLE_LABELS, Role, User
from .crypto.presentation import active_signature_key, document_overview, recent_documents
from .extensions import db


def render_dashboard(actor):
    if actor.role == Role.ADMIN:
        users = db.session.execute(select(
            func.count().label("total"),
            func.count().filter(User.is_active.is_(True)).label("active"),
            func.count().filter(User.is_active.is_(False)).label("inactive"),
            func.count().filter(User.mfa_enabled.is_(True)).label("mfa"),
        ).select_from(User)).one()
        roles = dict(db.session.execute(
            select(User.role, func.count()).group_by(User.role)
        ).all())
        events = db.session.execute(
            select(AuditRecord.action, AuditRecord.actor_username, AuditRecord.result,
                   AuditRecord.timestamp_utc).order_by(AuditRecord.id.desc()).limit(5)
        ).all()
        return render_template("auth/home.html", users=users,
                               roles=[(label, roles.get(role, 0)) for role, label in ROLE_LABELS.items()],
                               events=events, outcomes=audit_counts())

    return render_template(
        "auth/home.html", overview=document_overview(actor), documents=recent_documents(actor, limit=5),
        has_signing_key=bool(active_signature_key(actor)) if actor.role == Role.MANAGER else None,
    )


def utc_date(timestamp):
    if not isinstance(timestamp, datetime):
        timestamp = datetime.fromtimestamp(timestamp, UTC)
    return timestamp.strftime("%d/%m/%Y, %H:%M UTC")
