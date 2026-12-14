from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect, FlaskForm
from wtforms.i18n import get_translations

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()


class SpanishForm(FlaskForm):
    class Meta(FlaskForm.Meta):
        def get_translations(self, form):
            return get_translations(("es",))
