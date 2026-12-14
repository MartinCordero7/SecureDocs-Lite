from io import BytesIO

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from sqlalchemy import select
from werkzeug.exceptions import RequestEntityTooLarge
from wtforms.fields.choices import SelectChoice

from app.auth.audit import Action, Result, emit
from app.auth.decorators import fully_authenticated, get_identity, roles_required
from app.auth.models import Role, User
from app.extensions import db
from .forms import ActionForm, AssignForm, GrantReadForm, UploadForm, VerifyForm
from .models import DocumentReadGrant, DocumentSignature, SigningKey
from .services import (AccessDenied, Conflict, CryptoUnavailable, MAX_DOCUMENT_BYTES,
                       assign_signer, grant_read, read_document, require_document, require_managed_document, revoke_read,
                       rotate_key, sign_document,
                       upload_document, verify_document)
from .policy import may_manage, may_sign, may_upload
from .presentation import active_signature_key, recent_documents
from .primitives import IntegrityError
from .upload_policy import InvalidUpload

blueprint = Blueprint("crypto", __name__, url_prefix="/crypto")

# For business failures that are not already recorded by the authorization/CSRF guards.
_DOCUMENT_ACTIONS = {
    "crypto.assign": Action.DOCUMENT_ASSIGNED,
    "crypto.grant": Action.DOCUMENT_READ_GRANTED,
    "crypto.revoke": Action.DOCUMENT_READ_REVOKED,
    "crypto.download": Action.DOCUMENT_DOWNLOADED,
    "crypto.sign": Action.DOCUMENT_SIGNED,
    "crypto.verify": Action.DOCUMENT_VERIFIED,
}


def record_operation_failure():
    action = _DOCUMENT_ACTIONS.get(request.endpoint)
    if action is None:
        return
    document_id = (request.view_args or {}).get("document_id")
    resource = f"documents/{document_id}" if document_id else request.endpoint
    emit(action, resource, actor=get_identity(), result=Result.FAILURE)



@blueprint.after_request
def private_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
    return response


@blueprint.errorhandler(AccessDenied)
def access_denied(_error):
    emit(Action.ACCESS_DENIED, request.path, actor=get_identity(), result=Result.FAILURE)
    return error_page("Tu cuenta no tiene permiso para realizar esta operación.", 403)


def error_page(message, status):
    return render_template("auth/error.html", heading="Protección documental", message=message), status


@blueprint.errorhandler(IntegrityError)
def integrity_error(_error):
    emit(Action.DOCUMENT_INTEGRITY_FAILED, request.path, actor=get_identity(), result=Result.FAILURE)
    return error_page("Se detectó una alteración o no se pudo autenticar el documento o su clave. "
                      "La operación fue detenida.", 409)


@blueprint.errorhandler(CryptoUnavailable)
def unavailable(error):
    record_operation_failure()
    return error_page(str(error), 503)


@blueprint.errorhandler(Conflict)
def conflict(error):
    record_operation_failure()
    return error_page(str(error), 409)


@blueprint.errorhandler(ValueError)
def invalid_input(error):
    record_operation_failure()
    return error_page(str(error), 422)


@blueprint.get("")
@fully_authenticated
def index():
    actor = get_identity()
    assigned_only = actor.role == Role.MANAGER and request.args.get("view") == "assigned"
    documents = recent_documents(actor, limit=100, assigned_only=assigned_only)
    page = render_template("crypto/index.html", documents=documents, can_upload=may_upload(actor),
                           assigned_only=assigned_only)
    emit(Action.DOCUMENT_LISTED, "documents", actor=actor)
    return page


def record_upload_rejection():
    emit(Action.DOCUMENT_UPLOAD, "crypto.upload", actor=get_identity(), result=Result.FAILURE)


@blueprint.errorhandler(RequestEntityTooLarge)
def oversized_request(_error):
    if request.endpoint == "crypto.upload" and request.method == "POST":
        record_upload_rejection()
    else:
        record_operation_failure()
    return error_page("La solicitud supera los límites de carga.", 413)


@blueprint.route("/upload", methods=["GET", "POST"])
@roles_required(Role.EMPLOYEE)
def upload():
    form = UploadForm()
    limit = current_app.config["DOCUMENT_MAX_BYTES"]
    extensions = current_app.config["DOCUMENT_ALLOWED_EXTENSIONS"].split(",")
    if request.method == "POST":
        if not form.validate_on_submit() or len(list(request.files.items(multi=True))) != 1:
            record_upload_rejection()
            if not form.errors:
                return error_page("Envía un solo archivo por carga.", 422)
            return render_template("crypto/upload.html", form=form, limit=limit,
                                   extensions=extensions), 422
        try:
            document = upload_document(form.file.data.stream.read(limit + 1),
                                       form.file.data.filename, form.classification.data)
        except (InvalidUpload, CryptoUnavailable) as error:
            record_upload_rejection()
            return error_page(str(error), 422 if isinstance(error, InvalidUpload) else 503)
        emit(Action.DOCUMENT_UPLOADED, f"documents/{document.id}", actor=get_identity())
        flash("Documento cifrado con AES-256-GCM y SHA-256 registrado.", "success")
        return redirect(url_for("crypto.detail", document_id=document.id))
    return render_template("crypto/upload.html", form=form, limit=limit, extensions=extensions)


def visible_document(document_id):
    return require_document(db.session, document_id, get_identity())


@blueprint.get("/documents/<uuid:document_id>")
@fully_authenticated
def detail(document_id):
    actor = get_identity()
    document = visible_document(str(document_id))
    names = dict(db.session.execute(select(User.id, User.username).where(
        User.id.in_([document.owner_id, document.assigned_signer_id])
    )).all())
    can_manage = may_manage(actor, document)
    can_sign = may_sign(actor, document)
    assign_form = grant_form = None
    grants = []
    if can_manage:
        assign_form = AssignForm()
        assign_form.signer_id.choices = signer_choices()
        grant_form = GrantReadForm()
        grants = db.session.execute(
            select(DocumentReadGrant.user_id, User.username, User.is_active)
            .join(User, User.id == DocumentReadGrant.user_id)
            .where(DocumentReadGrant.document_id == document.id)
            .order_by(User.username)
        ).all()
    signatures = db.session.execute(select(
        DocumentSignature.signer_id, DocumentSignature.key_id, DocumentSignature.created_at,
        User.username, SigningKey.fingerprint,
    ).outerjoin(User, User.id == DocumentSignature.signer_id)
        .outerjoin(SigningKey, SigningKey.id == DocumentSignature.key_id)
        .where(DocumentSignature.document_id == document.id)
        .order_by(DocumentSignature.created_at.desc(), DocumentSignature.id)).all()
    active_key = active_signature_key(actor) if can_sign else None
    page = render_template("crypto/detail.html", document=document, signatures=signatures,
                           owner_username=names.get(document.owner_id),
                           signer_username=names.get(document.assigned_signer_id),
                           can_manage=can_manage, can_sign=can_sign, grants=grants,
                           active_key=active_key,
                           already_signed=bool(active_key and any(s.key_id == active_key for s in signatures)),
                           grant_form=grant_form, action_form=ActionForm(),
                           verify_form=VerifyForm(), assign_form=assign_form)
    emit(Action.DOCUMENT_VIEWED, f"documents/{document.id}", actor=get_identity())
    return page


@blueprint.get("/documents/<uuid:document_id>/download")
@fully_authenticated
def download(document_id):
    document, data = read_document(str(document_id))
    emit(Action.DOCUMENT_DOWNLOADED, f"documents/{document.id}", actor=get_identity())
    return send_file(BytesIO(data), mimetype="application/octet-stream", as_attachment=True,
                     download_name=document.filename, max_age=0)


def signer_choices():
    return [SelectChoice(str(row.id), row.username) for row in db.session.execute(
        select(User.id, User.username)
        .where(User.role == Role.MANAGER, User.is_active.is_(True))
        .order_by(User.username)
    )]


@blueprint.post("/documents/<uuid:document_id>/assign")
@roles_required(Role.EMPLOYEE)
def assign(document_id):
    require_managed_document(db.session, str(document_id), get_identity())
    form = AssignForm()
    form.signer_id.choices = signer_choices()
    if not form.validate_on_submit():
        raise ValueError("Selecciona un gerente activo.")
    assign_signer(str(document_id), form.signer_id.data)
    emit(Action.DOCUMENT_ASSIGNED, f"documents/{document_id}", actor=get_identity())
    flash("Gerente asignado. Esta asignación autoriza su lectura y firma.", "success")
    return redirect(url_for("crypto.detail", document_id=document_id))


@blueprint.post("/documents/<uuid:document_id>/grants")
@roles_required(Role.EMPLOYEE)
def grant(document_id):
    require_managed_document(db.session, str(document_id), get_identity())
    form = GrantReadForm()
    if not form.validate_on_submit():
        raise ValueError("Indica el nombre de un usuario activo.")
    target = grant_read(str(document_id), form.username.data)
    emit(Action.DOCUMENT_READ_GRANTED, f"documents/{document_id}/grants/{target}",
         actor=get_identity())
    flash("Permiso de lectura concedido.", "success")
    return redirect(url_for("crypto.detail", document_id=document_id))


@blueprint.post("/documents/<uuid:document_id>/grants/<int:user_id>/revoke")
@roles_required(Role.EMPLOYEE)
def revoke(document_id, user_id):
    if not ActionForm().validate_on_submit():
        abort(400)
    revoke_read(str(document_id), user_id)
    emit(Action.DOCUMENT_READ_REVOKED, f"documents/{document_id}/grants/{user_id}",
         actor=get_identity())
    flash("Permiso de lectura revocado.", "success")
    return redirect(url_for("crypto.detail", document_id=document_id))


@blueprint.post("/documents/<uuid:document_id>/sign")
@roles_required(Role.MANAGER)
def sign(document_id):
    if not ActionForm().validate_on_submit():
        abort(400)
    signature = sign_document(str(document_id))
    emit(Action.DOCUMENT_SIGNED, f"documents/{signature.document_id}", actor=get_identity())
    flash("Firma RSA-PSS con SHA-256 registrada.", "success")
    return redirect(url_for("crypto.detail", document_id=document_id))


@blueprint.post("/documents/<uuid:document_id>/verify")
@fully_authenticated
def verify(document_id):
    visible_document(str(document_id))
    form = VerifyForm()
    if not form.validate_on_submit():
        abort(400)
    candidate = form.file.data.stream.read(MAX_DOCUMENT_BYTES + 1) if form.file.data else None
    result = verify_document(str(document_id), candidate)
    success = (result.integrity_valid and result.candidate_matches is not False
               and all(item["valid"] for item in result.signatures))
    emit(Action.DOCUMENT_VERIFIED, f"documents/{document_id}", actor=get_identity(),
         result=Result.SUCCESS if success else Result.FAILURE)
    return render_template("crypto/verification.html", result=result, document_id=str(document_id))


@blueprint.route("/keys", methods=["GET", "POST"])
@roles_required(Role.MANAGER)
def keys():
    form = ActionForm()
    if form.validate_on_submit():
        key = rotate_key()
        emit(Action.SIGNING_KEY_CREATED, f"signing-keys/{key.id}", actor=get_identity())
        flash("Clave RSA generada. Las claves públicas anteriores se conservan para verificar firmas.", "success")
        return redirect(url_for("crypto.keys"))
    records = db.session.execute(select(
        SigningKey.id, SigningKey.fingerprint, SigningKey.active, SigningKey.created_at,
    ).where(SigningKey.user_id == get_identity().id)
        .order_by(SigningKey.active.desc(), SigningKey.created_at.desc(), SigningKey.id)).all()
    return render_template("crypto/keys.html", keys=records, form=form)


@blueprint.get("/keys/<uuid:key_id>/public.pem")
@roles_required(Role.MANAGER)
def public_key(key_id):
    key = db.session.get(SigningKey, str(key_id))
    if key is None or key.user_id != get_identity().id:
        raise AccessDenied()
    return send_file(BytesIO(key.public_key), mimetype="application/x-pem-file", as_attachment=True,
                     download_name=f"rsa-{key.id}-public.pem", max_age=0)
