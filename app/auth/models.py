from enum import StrEnum

from flask_login import UserMixin

from app.extensions import db
from .storage import now


class Role(StrEnum):
    ADMIN = "ADMIN"
    MANAGER = "MANAGER"
    EMPLOYEE = "EMPLOYEE"


ROLE_LABELS = {
    Role.ADMIN: "Administrador",
    Role.MANAGER: "Gerente",
    Role.EMPLOYEE: "Empleado",
}


class User(UserMixin, db.Model):
    __tablename__ = "users"
    __table_args__ = (
        db.CheckConstraint("role IN ('ADMIN', 'MANAGER', 'EMPLOYEE')", name="valid_role"),
        db.CheckConstraint("length(username) BETWEEN 3 AND 64", name="valid_username_length"),
        db.CheckConstraint("length(email) BETWEEN 3 AND 254", name="valid_email_length"),
        db.CheckConstraint("length(trim(department)) BETWEEN 1 AND 80", name="valid_department"),
        db.CheckConstraint(
            "(mfa_enabled = 0 AND totp_secret_encrypted IS NULL AND last_totp_step IS NULL) "
            "OR (mfa_enabled = 1 AND totp_secret_encrypted IS NOT NULL)",
            name="valid_mfa_state",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64, collation="NOCASE"), nullable=False, unique=True)
    email = db.Column(db.String(254, collation="NOCASE"), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(8), nullable=False)
    department = db.Column(db.String(80), nullable=False)
    totp_secret_encrypted = db.Column(db.LargeBinary)
    mfa_enabled = db.Column(db.Boolean(create_constraint=True), nullable=False, default=False)
    last_totp_step = db.Column(db.BigInteger)
    is_active = db.Column(db.Boolean(create_constraint=True), nullable=False, default=True)
    password_change_required = db.Column(db.Boolean(create_constraint=True), nullable=False, default=False)
    auth_version = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.BigInteger, nullable=False, default=now)
    updated_at = db.Column(db.BigInteger, nullable=False, default=now, onupdate=now)

    @property
    def role_label(self):
        return ROLE_LABELS[self.role]


class LoginChallenge(db.Model):
    __tablename__ = "auth_challenges"

    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    auth_version = db.Column(db.Integer, nullable=False)
    expires_at = db.Column(db.BigInteger, nullable=False, index=True)
    enrollment_secret = db.Column(db.LargeBinary)
    mfa_verified = db.Column(db.Boolean, nullable=False, default=False)


class AuthSession(db.Model):
    __tablename__ = "auth_sessions"

    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    auth_version = db.Column(db.Integer, nullable=False)
    expires_at = db.Column(db.BigInteger, nullable=False, index=True)


class AttemptBucket(db.Model):
    __tablename__ = "auth_attempt_buckets"

    key = db.Column(db.String(64), primary_key=True)
    expires_at = db.Column(db.BigInteger, nullable=False, index=True)
    count = db.Column(db.Integer, nullable=False)
