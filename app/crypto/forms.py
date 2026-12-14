from flask_wtf.file import FileField, FileRequired
from wtforms import SelectField, StringField, SubmitField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length

from app.extensions import SpanishForm


class UploadForm(SpanishForm):
    file = FileField("Archivo", validators=[FileRequired()])
    classification = SelectField("Clasificación", choices=[SelectChoice("INTERNO", "Interno"),
                                                            SelectChoice("CONFIDENCIAL", "Confidencial")],
                                  validators=[DataRequired()])
    submit = SubmitField("Cargar y cifrar")


class AssignForm(SpanishForm):
    signer_id = SelectField("Gerente autorizado para leer y firmar", coerce=int,
                            validators=[DataRequired()])
    submit = SubmitField("Asignar gerente")


class ActionForm(SpanishForm):
    submit = SubmitField("Confirmar")


class VerifyForm(SpanishForm):
    file = FileField("Copia local (opcional)")
    submit = SubmitField("Verificar integridad y firmas")


class GrantReadForm(SpanishForm):
    username = StringField("Usuario autorizado a leer",
                           validators=[DataRequired(), Length(min=3, max=64)])
    submit = SubmitField("Conceder lectura")
