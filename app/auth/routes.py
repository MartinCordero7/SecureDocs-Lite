from cryptography.fernet import InvalidToken
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, session, url_for

from .audit import Action, Result, emit
from .decorators import get_identity
from .forms import LoginForm, RenewPasswordForm, TotpForm
from .services import change_temporary_password, start_challenge, verify_password, verify_second_factor
from .sessions import complete_login, end_login, pending_login
from .throttle import reserve_attempt
from .totp import enrollment_qr

auth = Blueprint("auth", __name__, url_prefix="/auth")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if get_identity():
        return redirect(url_for("home"))
    form = LoginForm()
    if not form.is_submitted():
        return render_template("auth/login.html", form=form)

    valid = form.validate()
    retry_after = reserve_attempt("PASSWORD", form.username.data if valid else "")
    user = verify_password(form.username.data, form.password.data) if valid and not retry_after else None
    challenge = start_challenge(user) if user else None
    if challenge:
        session.clear()
        session["pending_token"], session["pending_expires_at"] = challenge
        return redirect(url_for("auth.setup" if not user.mfa_enabled else "auth.verify"))
    emit(Action.LOGIN_FAILED, "auth/login", result=Result.FAILURE)
    message = ("Demasiados intentos. Vuelve a intentarlo en unos minutos." if retry_after
               else "No se pudo iniciar sesión con las credenciales proporcionadas.")
    flash(message, "error")
    headers = {"Retry-After": str(retry_after)} if retry_after else {}
    return render_template("auth/login.html", form=form), 429 if retry_after else 401, headers


@auth.route("/mfa/setup", methods=["GET", "POST"])
def setup():
    return _mfa(enrolling=True)


@auth.route("/mfa/verify", methods=["GET", "POST"])
def verify():
    return _mfa(enrolling=False)


def _mfa(*, enrolling):
    user, challenge = pending_login()
    if challenge is None:
        if request.method == "POST":
            emit(Action.MFA_FAILED, "auth/mfa", result=Result.FAILURE)
        return _expired()
    if challenge.mfa_verified:
        return redirect(url_for("auth.renew_password"))
    if (challenge.enrollment_secret is not None) != enrolling:
        return redirect(url_for("auth.setup" if challenge.enrollment_secret else "auth.verify"))

    form = TotpForm()
    heading = "Vincula tu autenticador" if enrolling else "Verifica tu identidad"
    context = {"form": form, "enrolling": enrolling, "heading": heading}
    if not form.is_submitted():
        return render_template("auth/mfa.html", **context)
    retry_after = reserve_attempt("MFA", user.id)
    if not retry_after and form.validate():
        verified, token, enabled = verify_second_factor(form.code.data)
        if verified:
            resource = f"users/{verified.id}"
            if enabled:
                emit(Action.MFA_ENABLED, resource, actor=verified)
            emit(Action.MFA_SUCCESS, resource, actor=verified)
            return _finish(verified, token) if token else redirect(url_for("auth.renew_password"))
    emit(Action.MFA_FAILED, f"users/{user.id}", actor=user, result=Result.FAILURE)
    message = ("Demasiados intentos. Espera unos minutos." if retry_after
               else "No se pudo verificar el código. Prueba con un código nuevo.")
    flash(message, "error")
    headers = {"Retry-After": str(retry_after)} if retry_after else {}
    return render_template("auth/mfa.html", **context), 429 if retry_after else 401, headers


@auth.get("/mfa/qr")
def qr():
    user, challenge = pending_login()
    if challenge is None or not challenge.enrollment_secret or challenge.mfa_verified:
        emit(Action.ACCESS_DENIED, "auth/mfa/qr", result=Result.FAILURE)
        abort(404)
    try:
        image = enrollment_qr(challenge.enrollment_secret, user.username)
    except InvalidToken:
        current_app.logger.error("No se pudo descifrar el secreto de vinculación.")
        abort(503)
    response = send_file(image, mimetype="image/png", conditional=False)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return response


@auth.route("/password/renew", methods=["GET", "POST"])
def renew_password():
    user, challenge = pending_login()
    if challenge is None:
        return _expired()
    if not challenge.mfa_verified or not user.password_change_required:
        return redirect(url_for("auth.setup" if challenge.enrollment_secret else "auth.verify"))
    form = RenewPasswordForm()
    retry_after = reserve_attempt("RENEWAL", user.id) if form.is_submitted() else 0
    if retry_after:
        flash("Demasiados intentos. Vuelve a iniciar sesión cuando termine la espera.", "error")
        return render_template("auth/renew.html", form=form), 429, {"Retry-After": str(retry_after)}
    if form.validate_on_submit():
        try:
            verified, token = change_temporary_password(form.password.data)
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("auth/renew.html", form=form), 422
        return _finish(verified, token) if token else _expired()
    return render_template("auth/renew.html", form=form), 422 if form.errors else 200


@auth.post("/logout")
def logout():
    actor = get_identity()
    end_login()
    if actor:
        emit(Action.LOGOUT, "auth/session", actor=actor)
    flash("Sesión cerrada.", "success")
    return redirect(url_for("auth.login"))


def _expired():
    session.pop("pending_token", None)
    session.pop("pending_expires_at", None)
    flash("Inicia sesión para continuar.", "error")
    return redirect(url_for("auth.login"))


def _finish(user, token):
    complete_login(user, token)
    emit(Action.LOGIN_SUCCESS, "auth/session", actor=user)
    return redirect(url_for("home"))
