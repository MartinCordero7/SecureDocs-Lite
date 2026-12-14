from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import SelectField, StringField, SubmitField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length


class UploadForm(FlaskForm):
    file = FileField("Documento ficticio", validators=[FileRequired()])
    classification = SelectField("Clasificación", choices=[SelectChoice("INTERNO", "Interno"),
                                                            SelectChoice("CONFIDENCIAL", "Confidencial")],
                                  validators=[DataRequired()])
    submit = SubmitField("Cargar y cifrar")


class AssignForm(FlaskForm):
    signer_id = SelectField("Gerente autorizado para leer y firmar", coerce=int,
                            validators=[DataRequired()])
    submit = SubmitField("Asignar gerente")


class ActionForm(FlaskForm):
    submit = SubmitField("Confirmar")


class VerifyForm(FlaskForm):
    file = FileField("Copia local opcional para comparar y verificar")
    submit = SubmitField("Verificar integridad y firmas")


class GrantReadForm(FlaskForm):
    username = StringField("Usuario autorizado a leer",
                           validators=[DataRequired(), Length(min=3, max=64)])
    submit = SubmitField("Conceder lectura")
