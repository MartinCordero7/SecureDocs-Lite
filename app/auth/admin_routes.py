from flask import Blueprint, flash, redirect, render_template, url_for
from flask_login import current_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.extensions import db

from .audit import Action, Result, emit
from .decorators import get_identity, roles_required
from .forms import CreateUserForm, EditUserForm, ResetForm
from .models import Role, User
from .throttle import reserve_attempt
from .users import LastAdministrator, Profile, ProfileChanged, create_user, reset_credentials, update_user

admin = Blueprint("users", __name__, url_prefix="/admin/users")
administrator_required = roles_required(Role.ADMIN)
DUPLICATE_MESSAGE = "El nombre de usuario o el correo ya está en uso."
PROFILE_CHANGED_MESSAGE = "El usuario cambió desde que abriste el formulario. Vuelve a cargar la página."


@admin.get("")
@administrator_required
def index():
    users = db.session.scalars(select(User).order_by(User.username)).all()
    return render_template("auth/users.html", users=users)


@admin.route("/new", methods=["GET", "POST"])
@administrator_required
def create():
    form = CreateUserForm()
    if form.validate_on_submit():
        actor = get_identity()
        try:
            user = create_user(Profile.from_form(form), form.password.data)
        except IntegrityError:
            flash(DUPLICATE_MESSAGE, "error")
            return render_template("auth/user_form.html", form=form), 409
        emit(Action.USER_CREATED, f"users/{user.id}", actor=actor)
        flash("Usuario creado. Entrega la contraseña temporal por un canal verificado.", "success")
        return redirect(url_for("users.detail", user_id=user.id))
    return render_template("auth/user_form.html", form=form), 422 if form.errors else 200


@admin.get("/<int:user_id>")
@administrator_required
def detail(user_id):
    return render_template("auth/user_detail.html", user=db.get_or_404(User, user_id))


@admin.route("/<int:user_id>/edit", methods=["GET", "POST"])
@administrator_required
def edit(user_id):
    user = db.get_or_404(User, user_id)
    form = EditUserForm(obj=user, data={"profile_version": str(user.auth_version)})
    status = 200
    if form.validate_on_submit():
        actor = get_identity()
        try:
            events = update_user(user_id, Profile.from_form(form),
                                 expected_version=int(form.profile_version.data))
        except ProfileChanged:
            flash(PROFILE_CHANGED_MESSAGE, "error")
            status = 409
        except LastAdministrator:
            flash("Debe permanecer al menos un administrador activo.", "error")
            status = 409
        except IntegrityError:
            flash(DUPLICATE_MESSAGE, "error")
            status = 409
        else:
            for action in events:
                emit(action, f"users/{user_id}", actor=actor)
            flash("Usuario actualizado.", "success")
            endpoint = "auth.login" if user_id == actor.id and events else "users.detail"
            return redirect(url_for(endpoint) if endpoint == "auth.login"
                            else url_for(endpoint, user_id=user_id))
    return render_template("auth/user_form.html", form=form, user=user), 422 if form.errors else status


@admin.route("/<int:user_id>/reset-password", methods=["GET", "POST"])
@administrator_required
def reset_password(user_id):
    return _reset(user_id, reset_mfa=False)


@admin.route("/<int:user_id>/reset-mfa", methods=["GET", "POST"])
@administrator_required
def reset_mfa(user_id):
    return _reset(user_id, reset_mfa=True)


def _reset(user_id, *, reset_mfa):
    user = db.get_or_404(User, user_id)
    actor = get_identity()
    form = ResetForm(data={"profile_version": str(user.auth_version)})
    resource = f"users/{user_id}"
    status = 200
    retry_after = 0
    if form.validate_on_submit():
        retry_after = reserve_attempt("PASSWORD", actor.username) or reserve_attempt("MFA", actor.id)
        if retry_after:
            flash("Espera unos minutos y vuelve a intentarlo.", "error")
            status = 429
        else:
            status = _apply_reset(form, actor, resource, user, reset_mfa)
        if status == 302:
            return redirect(url_for("auth.login") if user_id == actor.id
                            else url_for("users.detail", user_id=user_id))
        if status in (401, 429):
            emit(Action.ACCESS_DENIED, resource, actor=actor, result=Result.FAILURE)
    response = render_template("auth/reset.html", form=form, user=user, reset_mfa=reset_mfa)
    headers = {"Retry-After": str(retry_after)} if retry_after else {}
    return response, 422 if form.errors else status, headers


def _apply_reset(form, actor, resource, user, reset_mfa):
    try:
        succeeded = reset_credentials(
            current_user._get_current_object(), user,
            expected_version=int(form.profile_version.data),
            own_password=form.administrator_password.data, code=form.code.data,
            temporary_password=form.password.data, reset_mfa=reset_mfa,
        )
    except ProfileChanged:
        flash(PROFILE_CHANGED_MESSAGE, "error")
        return 409
    except ValueError as exc:
        flash(str(exc), "error")
        return 422
    if not succeeded:
        flash("No se pudo confirmar la operación.", "error")
        return 401
    emit(Action.PASSWORD_RESET, resource, actor=actor)
    if reset_mfa:
        emit(Action.MFA_RESET, resource, actor=actor)
    flash("Restablecimiento aplicado. Entrega la contraseña temporal por un canal verificado.", "success")
    return 302
