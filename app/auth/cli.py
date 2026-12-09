import click
from flask.cli import with_appcontext
from werkzeug.datastructures import MultiDict

from app.extensions import db

from .audit import Action, emit
from .forms import PASSWORD_MAX, PASSWORD_MIN, CreateUserForm
from .models import Role
from .users import AdministratorAlreadyInitialized, Profile, initialize_administrator


@click.command("init-db")
@with_appcontext
def init_db():
    """Create missing SQLite tables without deleting existing records."""
    db.create_all()
    click.echo("Base de datos inicializada.")


@click.command("create-admin")
@with_appcontext
def create_admin():
    """Provision the first administrator with an interactive hidden password."""
    username = click.prompt("Nombre de usuario")
    email = click.prompt("Correo electrónico")
    department = click.prompt("Departamento")
    password = click.prompt(
        f"Contraseña ({PASSWORD_MIN} a {PASSWORD_MAX} caracteres)",
        hide_input=True,
        confirmation_prompt="Repite la contraseña",
        value_proc=_validate_password,
    )
    form = CreateUserForm(MultiDict({"username": username, "email": email, "department": department,
                                    "password": password, "role": Role.ADMIN, "is_active": "y"}),
                          meta={"csrf": False})
    if not form.validate():
        invalid_fields = ", ".join(form[name].label.text for name in form.errors)
        raise click.ClickException(f"Revisa estos campos: {invalid_fields}.")
    try:
        user = initialize_administrator(Profile.from_form(form), password)
    except AdministratorAlreadyInitialized:
        raise click.ClickException("El administrador inicial solo se crea en una base sin usuarios.") from None
    emit(Action.USER_CREATED, f"users/{user.id}")
    click.echo("Administrador creado. Vincula MFA al iniciar sesión.")


def _validate_password(password: str) -> str:
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise click.BadParameter(f"La contraseña debe tener entre {PASSWORD_MIN} y {PASSWORD_MAX} caracteres.")
    return password
