from io import BytesIO

from flask import Blueprint, abort, flash, redirect, render_template, request, send_file, url_for
from sqlalchemy import and_, or_, select
from wtforms.fields.choices import SelectChoice

from app.auth.audit import Action, Result, emit
from app.auth.decorators import fully_authenticated, get_identity, roles_required
from app.auth.models import Role, User
from app.extensions import db
from .forms import ActionForm, AssignForm, UploadForm, VerifyForm
from .models import DocumentSignature, ProtectedDocument, SigningKey
from .services import (AccessDenied, Conflict, CryptoUnavailable, MAX_DOCUMENT_BYTES,
                       assign_signer, may_read, read_document, rotate_key, sign_document,
                       upload_document, verify_document)
from .primitives import IntegrityError

blueprint = Blueprint("crypto", __name__, url_prefix="/crypto")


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
    return error_page(str(error), 503)


@blueprint.errorhandler(Conflict)
def conflict(error):
    return error_page(str(error), 409)


@blueprint.errorhandler(ValueError)
def invalid_input(error):
    return error_page(str(error), 422)


@blueprint.get("")
@fully_authenticated
def index():
    actor = get_identity()
    # Filter in SQL: do not load other users' content or disclose their metadata.
    allowed = or_(and_(ProtectedDocument.owner_id == actor.id,
                        ProtectedDocument.department == actor.department,
                        actor.role == Role.EMPLOYEE),
                  and_(ProtectedDocument.assigned_signer_id == actor.id, actor.role == Role.MANAGER))
    documents = db.session.scalars(select(ProtectedDocument).where(allowed).order_by(
        ProtectedDocument.created_at.desc()).limit(100)).all()
    return render_template("crypto/index.html", documents=documents)


@blueprint.route("/upload", methods=["GET", "POST"])
@roles_required(Role.EMPLOYEE)
def upload():
    form = UploadForm()
    if form.validate_on_submit():
        document = upload_document(form.file.data.stream.read(MAX_DOCUMENT_BYTES + 1),
                                   form.file.data.filename, form.classification.data)
        emit(Action.DOCUMENT_UPLOADED, f"documents/{document.id}", actor=get_identity())
        flash("Documento cifrado con AES-256-GCM y SHA-256 registrado.", "success")
        return redirect(url_for("crypto.detail", document_id=document.id))
    return render_template("crypto/upload.html", form=form), 422 if form.errors else 200


def visible_document(document_id):
    document = db.session.get(ProtectedDocument, document_id)
    if document is None or not may_read(get_identity(), document):
        raise AccessDenied()
    return document


@blueprint.get("/documents/<uuid:document_id>")
@fully_authenticated
def detail(document_id):
    document = visible_document(str(document_id))
    managers = db.session.scalars(select(User).where(User.role == Role.MANAGER,
                                                    User.is_active.is_(True)).order_by(User.username)).all()
    assign_form = AssignForm()
    assign_form.signer_id.choices = [SelectChoice(str(user.id), user.username) for user in managers]
    signatures = db.session.scalars(select(DocumentSignature).where(
        DocumentSignature.document_id == document.id)).all()
    return render_template("crypto/detail.html", document=document, signatures=signatures,
                           action_form=ActionForm(), verify_form=VerifyForm(), assign_form=assign_form)


@blueprint.get("/documents/<uuid:document_id>/download")
@fully_authenticated
def download(document_id):
    document, data = read_document(str(document_id))
    emit(Action.DOCUMENT_DOWNLOADED, f"documents/{document.id}", actor=get_identity())
    return send_file(BytesIO(data), mimetype="application/octet-stream", as_attachment=True,
                     download_name=document.filename, max_age=0)


@blueprint.post("/documents/<uuid:document_id>/assign")
@roles_required(Role.EMPLOYEE)
def assign(document_id):
    form = AssignForm()
    form.signer_id.choices = [SelectChoice(str(user.id), user.username) for user in db.session.scalars(
        select(User).where(User.role == Role.MANAGER, User.is_active.is_(True)))]
    if not form.validate_on_submit():
        return error_page("Selecciona un gerente activo.", 422)
    assign_signer(str(document_id), form.signer_id.data)
    emit(Action.DOCUMENT_ASSIGNED, f"documents/{document_id}", actor=get_identity())
    flash("Gerente asignado. Esta asignación autoriza su lectura y firma.", "success")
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
    records = db.session.scalars(select(SigningKey).where(SigningKey.user_id == get_identity().id)
                                 .order_by(SigningKey.created_at.desc())).all()
    return render_template("crypto/keys.html", keys=records, form=form)


@blueprint.get("/keys/<uuid:key_id>/public.pem")
@roles_required(Role.MANAGER)
def public_key(key_id):
    key = db.session.get(SigningKey, str(key_id))
    if key is None or key.user_id != get_identity().id:
        raise AccessDenied()
    return send_file(BytesIO(key.public_key), mimetype="application/x-pem-file", as_attachment=True,
                     download_name=f"rsa-{key.id}-public.pem", max_age=0)
