from datetime import UTC, date

from flask import Blueprint, render_template, request
from sqlalchemy import false, func

from .auth.audit import Action, AuditEvent, Result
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


ACTION_LABELS = {
    Action.LOGIN_SUCCESS: "Inicio de sesión",
    Action.LOGIN_FAILED: "Inicio de sesión rechazado",
    Action.MFA_SUCCESS: "Segundo factor verificado",
    Action.MFA_FAILED: "Segundo factor rechazado",
    Action.MFA_ENABLED: "Autenticador vinculado",
    Action.MFA_RESET: "Autenticador restablecido",
    Action.LOGOUT: "Cierre de sesión",
    Action.USER_CREATED: "Usuario creado",
    Action.USER_UPDATED: "Usuario actualizado",
    Action.USER_ACTIVATED: "Cuenta activada",
    Action.USER_DEACTIVATED: "Cuenta desactivada",
    Action.ROLE_CHANGED: "Rol modificado",
    Action.PASSWORD_RESET: "Contraseña restablecida",
    Action.ACCESS_DENIED: "Acceso denegado",
    Action.DOCUMENT_LISTED: "Listado consultado",
    Action.DOCUMENT_VIEWED: "Documento consultado",
    Action.DOCUMENT_UPLOADED: "Documento cargado",
    Action.DOCUMENT_DOWNLOADED: "Descarga de documento",
    Action.DOCUMENT_READ_GRANTED: "Lectura concedida",
    Action.DOCUMENT_READ_REVOKED: "Lectura revocada",
    Action.DOCUMENT_ASSIGNED: "Asignación de gerente",
    Action.DOCUMENT_SIGNED: "Firma de documento",
    Action.DOCUMENT_VERIFIED: "Verificación de documento",
    Action.DOCUMENT_INTEGRITY_FAILED: "Integridad comprometida",
    Action.SIGNING_KEY_CREATED: "Clave de firma generada",
}
OUTCOME_LABELS = {"success": "Éxito", "denied": "Denegada", "failure": "Fallo"}
OUTCOME_FILTERS = {
    "success": AuditRecord.result == Result.SUCCESS,
    "denied": (AuditRecord.result == Result.FAILURE) & (AuditRecord.action == Action.ACCESS_DENIED),
    "failure": (AuditRecord.result == Result.FAILURE) & (AuditRecord.action != Action.ACCESS_DENIED),
}


@audit.app_context_processor
def audit_labels():
    return {"audit_actions": ACTION_LABELS, "audit_outcomes": OUTCOME_LABELS}


def audit_counts(*criteria):
    return db.session.execute(db.select(
        *(func.count().filter(condition).label(name) for name, condition in OUTCOME_FILTERS.items())
    ).select_from(AuditRecord).where(*criteria)).one()


@audit.get("/audit")
@roles_required(Role.ADMIN)
def index():
    filters = {name: request.args.get(name, "").strip()
               for name in ("actor", "action", "outcome", "day")}
    filters["actor"] = filters["actor"][:64]
    criteria = []
    filter_error = None
    if filters["actor"]:
        criteria.append(AuditRecord.actor_username.collate("NOCASE") == filters["actor"])
    if filters["action"] in ACTION_LABELS:
        criteria.append(AuditRecord.action == filters["action"])
    else:
        filters["action"] = ""
    if filters["outcome"] in OUTCOME_FILTERS:
        criteria.append(OUTCOME_FILTERS[filters["outcome"]])
    else:
        filters["outcome"] = ""
    if filters["day"]:
        try:
            day = date.fromisoformat(filters["day"])
        except ValueError:
            filter_error = "Introduce una fecha válida para consultar los eventos."
            criteria.append(false())
        else:
            filters["day"] = day.isoformat()
            criteria.append(func.date(AuditRecord.timestamp_utc) == filters["day"])
    records = db.paginate(db.select(AuditRecord).where(*criteria).order_by(AuditRecord.id.desc()),
                          per_page=50)
    return render_template("audit/index.html", records=records, outcomes=audit_counts(*criteria),
                           filters=filters, filter_error=filter_error)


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
