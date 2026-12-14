"""Shared persistence for encrypted documents, explicit read grants and signatures."""
from uuid import uuid4

from app.auth.storage import now
from app.extensions import db


def identifier():
    return str(uuid4())


class ProtectedDocument(db.Model):
    __tablename__ = "crypto_documents"
    __table_args__ = (
        db.CheckConstraint("classification IN ('INTERNO', 'CONFIDENCIAL')", name="crypto_classification"),
        db.CheckConstraint("length(nonce) = 12 AND length(wrap_nonce) = 12", name="crypto_nonces"),
        db.CheckConstraint("length(digest) = 64", name="crypto_digest"),
    )

    id = db.Column(db.String(36), primary_key=True, default=identifier)
    owner_id = db.Column(db.ForeignKey("users.id"), nullable=False, index=True)
    department = db.Column(db.String(80), nullable=False)
    filename = db.Column(db.String(180), nullable=False)
    classification = db.Column(db.String(12), nullable=False)
    size = db.Column(db.Integer, nullable=False)
    digest = db.Column(db.String(64), nullable=False)
    nonce = db.Column(db.LargeBinary, nullable=False)
    ciphertext = db.Column(db.LargeBinary, nullable=False)
    wrap_nonce = db.Column(db.LargeBinary, nullable=False)
    wrapped_key = db.Column(db.LargeBinary, nullable=False)
    assigned_signer_id = db.Column(db.ForeignKey("users.id"), index=True)
    created_at = db.Column(db.BigInteger, nullable=False, default=now)


class DocumentReadGrant(db.Model):
    """An explicit read permission consumed by the shared document policy."""

    __tablename__ = "document_read_grants"

    document_id = db.Column(db.ForeignKey("crypto_documents.id", ondelete="CASCADE"),
                            primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id"), primary_key=True, index=True)
    granted_by_id = db.Column(db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.BigInteger, nullable=False, default=now)


class SigningKey(db.Model):
    __tablename__ = "crypto_signing_keys"
    __table_args__ = (db.Index("crypto_one_active_key", "user_id", unique=True,
                               sqlite_where=db.text("active = 1")),)

    id = db.Column(db.String(36), primary_key=True, default=identifier)
    user_id = db.Column(db.ForeignKey("users.id"), nullable=False, index=True)
    public_key = db.Column(db.LargeBinary, nullable=False)
    fingerprint = db.Column(db.String(64), nullable=False)
    private_nonce = db.Column(db.LargeBinary, nullable=False)
    private_ciphertext = db.Column(db.LargeBinary, nullable=False)
    active = db.Column(db.Boolean(create_constraint=True), nullable=False, default=True)
    created_at = db.Column(db.BigInteger, nullable=False, default=now)


class DocumentSignature(db.Model):
    __tablename__ = "crypto_signatures"
    __table_args__ = (db.UniqueConstraint("document_id", "key_id", name="crypto_unique_signature"),)

    id = db.Column(db.String(36), primary_key=True, default=identifier)
    document_id = db.Column(db.ForeignKey("crypto_documents.id"), nullable=False, index=True)
    signer_id = db.Column(db.ForeignKey("users.id"), nullable=False)
    key_id = db.Column(db.ForeignKey("crypto_signing_keys.id"), nullable=False)
    digest = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.LargeBinary, nullable=False)
    created_at = db.Column(db.BigInteger, nullable=False, default=now)
