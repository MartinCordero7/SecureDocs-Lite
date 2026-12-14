from datetime import UTC

from flask import Blueprint, render_template

from .auth.audit import AuditEvent
from .auth.decorators import roles_required
from .auth.models import Role
from .extensions import db


audit = Blueprint("audit", __name__, url_prefix="/admin")


class AuditRecord(db.Model):
    __tablename__ = "audit_events"

    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String, nullable=False)
    actor_id = db.Column(db.Integer)
    actor_username = db.Column(db.String)
    timestamp_utc = db.Column(db.DateTime, nullable=False)
    resource = db.Column(db.String, nullable=False)
    result = db.Column(db.String, nullable=False)


@audit.get("/audit")
@roles_required(Role.ADMIN)
def index():
    records = db.paginate(db.select(AuditRecord).order_by(AuditRecord.id.desc()),
                          per_page=50)
    return render_template("audit/index.html", records=records)


def persist_event(event: AuditEvent) -> None:
    """Append a snapshot without committing the caller's ORM session."""
    with db.engine.begin() as connection:
        connection.execute(AuditRecord.__table__.insert(), {
            "action": event.action.value,
            "actor_id": event.actor_id,
            "actor_username": event.actor_username,
            "timestamp_utc": event.timestamp.astimezone(UTC).replace(tzinfo=None),
            "resource": event.resource,
            "result": event.result.value,
        })
