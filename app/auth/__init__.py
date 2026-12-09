from flask import redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError

from app.extensions import login_manager

from .admin_routes import admin
from .audit import Action, Result, emit
from .cli import create_admin, init_db
from .decorators import get_identity
from .routes import auth
from .sessions import session_user


@login_manager.user_loader
def load_user(user_id):
    user = session_user()
    return user if user and user.get_id() == user_id else None


@login_manager.unauthorized_handler
def unauthorized():
    emit(Action.ACCESS_DENIED, request.endpoint or "http/request", result=Result.FAILURE)
    return redirect(url_for("auth.login"))


def init_auth(app, audit_sink):
    app.extensions["auth_audit_sink"] = audit_sink
    app.register_blueprint(auth)
    app.register_blueprint(admin)
    app.cli.add_command(init_db)
    app.cli.add_command(create_admin)

    @app.errorhandler(CSRFError)
    def invalid_csrf(_error):
        emit(Action.ACCESS_DENIED, request.endpoint or "http/request", actor=get_identity(),
             result=Result.FAILURE)
        return render_template("auth/error.html", heading="Solicitud no válida",
                               message="Vuelve a abrir el formulario e inténtalo de nuevo."), 400

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("auth/error.html", heading="Acceso denegado",
                               message="Tu cuenta no tiene permiso para realizar esta operación."), 403
