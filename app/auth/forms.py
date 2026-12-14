import unicodedata

from email_validator import EmailNotValidError, validate_email
from wtforms import BooleanField, HiddenField, PasswordField, SelectField, StringField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import EqualTo, InputRequired, Length, Regexp, ValidationError

from app.extensions import SpanishForm
from .models import ROLE_LABELS

USERNAME = r"[a-z0-9][a-z0-9._-]{2,63}\Z"
PASSWORD_MIN = 15
PASSWORD_MAX = 128


def normalized_text(value):
    return unicodedata.normalize("NFC", value.strip()) if value else value


def normalized_username(value):
    return value.strip().lower() if value else value


def valid_department(_, field):
    if any(unicodedata.category(char).startswith("C") for char in field.data):
        raise ValidationError("El departamento contiene caracteres no admitidos.")


def replacement_password(label):
    return PasswordField(label, validators=[
        InputRequired(), Length(min=PASSWORD_MIN, max=PASSWORD_MAX),
    ])


class LoginForm(SpanishForm):
    username = StringField("Nombre de usuario", validators=[InputRequired(), Regexp(USERNAME)],
                           filters=[normalized_username])
    password = PasswordField("Contraseña", validators=[InputRequired(), Length(max=PASSWORD_MAX)])


class TotpForm(SpanishForm):
    code = StringField("Código de seis dígitos", validators=[InputRequired(), Regexp(r"[0-9]{6}\Z")])


class RenewPasswordForm(SpanishForm):
    password = replacement_password("Nueva contraseña")
    confirmation = PasswordField("Confirmar contraseña", validators=[
        InputRequired(), EqualTo("password", message="Las contraseñas deben coincidir."),
    ])


class UserForm(SpanishForm):
    username = StringField("Nombre de usuario", validators=[InputRequired(), Regexp(
        USERNAME, message="Usa de 3 a 64 letras ASCII, números, puntos, guiones o guiones bajos.",
    )], filters=[normalized_username])
    email = StringField("Correo electrónico", validators=[InputRequired(), Length(max=254)],
                        filters=[normalized_text])
    department = StringField("Departamento", validators=[
        InputRequired(), Length(min=1, max=80), valid_department,
    ], filters=[normalized_text])
    role = SelectField("Rol", choices=[SelectChoice(role.value, label) for role, label in ROLE_LABELS.items()],
                       validators=[InputRequired()])
    is_active = BooleanField("Cuenta activa", default=True)

    def validate_email(self, field):
        try:
            field.data = validate_email(field.data, check_deliverability=False).normalized.casefold()
            if len(field.data) > 254:
                raise ValidationError("El correo es demasiado largo.")
        except EmailNotValidError as exc:
            raise ValidationError("Introduce un correo válido.") from exc


class CreateUserForm(UserForm):
    password = replacement_password("Contraseña temporal")


def profile_version_field():
    return HiddenField(validators=[InputRequired(), Regexp(r"[1-9][0-9]{0,18}\Z")])


class EditUserForm(UserForm):
    profile_version = profile_version_field()


class ResetForm(TotpForm):
    profile_version = profile_version_field()
    administrator_password = PasswordField("Tu contraseña de administrador", validators=[
        InputRequired(), Length(max=PASSWORD_MAX),
    ])
    password = replacement_password("Nueva contraseña temporal")
