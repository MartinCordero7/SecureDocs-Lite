"""Authorized document operations, revalidated under the SQLite write lock."""
from dataclasses import dataclass

from flask import current_app
from sqlalchemy import select, update

from app.auth.models import Role, User
from app.auth.sessions import session_user
from app.auth.storage import now, write_transaction
from . import primitives as crypto
from .models import DocumentReadGrant, DocumentSignature, ProtectedDocument, SigningKey, identifier
from .policy import may_manage, may_sign, may_upload, readable_by

from .upload_policy import MAX_DOCUMENT_BYTES, InvalidUpload, validate_upload


class AccessDenied(Exception):
    pass


class CryptoUnavailable(Exception):
    pass


class Conflict(Exception):
    pass


def master_key():
    key = current_app.extensions.get("crypto_master_key")
    if key is None:
        raise CryptoUnavailable("Configura SECUREDOCS_CRYPTO_MASTER_KEY para habilitar criptografía.")
    return key


def require_actor(transaction):
    actor = session_user(transaction)
    if actor is None:
        raise AccessDenied()
    return actor


def require_document(transaction, document_id, actor):
    document = transaction.scalar(select(ProtectedDocument).where(
        ProtectedDocument.id == document_id, readable_by(actor)))
    if document is None:
        raise AccessDenied()
    return document


def require_managed_document(transaction, document_id, actor):
    document = require_document(transaction, document_id, actor)
    if not may_manage(actor, document):
        raise AccessDenied()
    return document


def grant_read(document_id, username):
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        document = require_managed_document(transaction, document_id, actor)
        target = transaction.scalar(select(User).where(User.username == username.strip(),
                                                       User.is_active.is_(True)))
        if target is None or target.id == actor.id:
            raise ValueError("Indica otro usuario activo.")
        if transaction.get(DocumentReadGrant, (document.id, target.id)) is None:
            transaction.add(DocumentReadGrant(document_id=document.id, user_id=target.id,
                                               granted_by_id=actor.id))
        return target.id


def revoke_read(document_id, user_id):
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        document = require_managed_document(transaction, document_id, actor)
        grant = transaction.get(DocumentReadGrant, (document.id, user_id))
        if grant is None:
            raise ValueError("No hay un permiso explícito para este usuario.")
        transaction.delete(grant)


def context(document):
    return crypto.canonical({"format": "securedocs-document-v1", "id": document.id,
                             "owner_id": document.owner_id, "department": document.department,
                             "filename": document.filename, "classification": document.classification,
                             "size": document.size, "sha256": document.digest})


def recover(document):
    return crypto.recover(crypto.Envelope(document.nonce, document.ciphertext,
                                          document.wrap_nonce, document.wrapped_key),
                          master_key(), context(document), document.digest)


def upload_document(data, filename, classification):
    filename = validate_upload(data, filename, max_bytes=current_app.config["DOCUMENT_MAX_BYTES"],
                               allowed_extensions=current_app.config["DOCUMENT_ALLOWED_EXTENSIONS"].split(","))
    if classification not in {"INTERNO", "CONFIDENCIAL"}:
        raise InvalidUpload("Clasificación documental no válida.")
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        if not may_upload(actor):
            raise AccessDenied()
        document = ProtectedDocument(id=identifier(), owner_id=actor.id, department=actor.department,
                                     filename=filename, classification=classification, size=len(data),
                                     digest=crypto.sha256(data))
        envelope = crypto.protect(data, master_key(), context(document))
        document.nonce, document.ciphertext = envelope.nonce, envelope.ciphertext
        document.wrap_nonce, document.wrapped_key = envelope.wrap_nonce, envelope.wrapped_key
        transaction.add(document)
    return document


def read_document(document_id):
    with write_transaction() as transaction:
        document = require_document(transaction, document_id, require_actor(transaction))
        data = recover(document)
    return document, data


def assign_signer(document_id, signer_id):
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        document = require_managed_document(transaction, document_id, actor)
        signer = transaction.get(User, signer_id)
        if not signer or not signer.is_active or signer.role != Role.MANAGER:
            raise ValueError("Selecciona un gerente activo.")
        document.assigned_signer_id = signer.id


def rotate_key():
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        if actor.role != Role.MANAGER:
            raise AccessDenied()
        master = master_key()
        private = crypto.new_rsa_key()
        key_id = identifier()
        nonce, encrypted = crypto.seal_private(private, master, key_id)
        public = crypto.public_pem(private)
        transaction.execute(update(SigningKey).where(SigningKey.user_id == actor.id,
                                                     SigningKey.active.is_(True)).values(active=False))
        key = SigningKey(id=key_id, user_id=actor.id, public_key=public,
                         fingerprint=crypto.fingerprint(public), private_nonce=nonce,
                         private_ciphertext=encrypted, active=True)
        transaction.add(key)
    return key


def manifest(document_id, digest, signer_id, key_id, timestamp):
    return crypto.canonical({"format": "securedocs-signature-v1", "document_id": document_id,
                             "sha256": digest, "signer_id": signer_id, "key_id": key_id,
                             "created_at": timestamp})


def sign_document(document_id):
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        document = require_document(transaction, document_id, actor)
        if not may_sign(actor, document):
            raise AccessDenied()
        recover(document)  # Authenticate ciphertext and metadata before signing anything.
        key = transaction.scalar(select(SigningKey).where(SigningKey.user_id == actor.id,
                                                          SigningKey.active.is_(True)))
        if key is None:
            raise Conflict("Primero genera tu clave RSA en Mis claves.")
        if transaction.scalar(select(DocumentSignature.id).where(
                DocumentSignature.document_id == document.id, DocumentSignature.key_id == key.id)):
            raise Conflict("Este documento ya está firmado con tu clave activa.")
        private = crypto.open_private(key.private_nonce, key.private_ciphertext, master_key(), key.id)
        if crypto.public_pem(private) != key.public_key or crypto.fingerprint(key.public_key) != key.fingerprint:
            raise crypto.IntegrityError("La clave pública no corresponde a la privada.")
        timestamp = now()
        signature = DocumentSignature(document_id=document.id, signer_id=actor.id, key_id=key.id,
                                       digest=document.digest, created_at=timestamp,
                                       signature=crypto.sign(private, manifest(document.id, document.digest,
                                                                              actor.id, key.id, timestamp)))
        transaction.add(signature)
    return signature


@dataclass(frozen=True)
class Verification:
    integrity_valid: bool
    candidate_matches: bool | None
    signatures: tuple


def verify_document(document_id, candidate=None):
    if candidate is not None and len(candidate) > MAX_DOCUMENT_BYTES:
        raise ValueError("Archivo superior a 10 MiB.")
    with write_transaction() as transaction:
        document = require_document(transaction, document_id, require_actor(transaction))
        try:
            original = recover(document)
        except crypto.IntegrityError:
            original = None
        matches = None if candidate is None else crypto.verify_hash(candidate, document.digest)
        checked_digest = crypto.sha256(candidate) if candidate is not None else document.digest
        results = []
        for signature, key in transaction.execute(select(DocumentSignature, SigningKey).join(
                SigningKey, SigningKey.id == DocumentSignature.key_id).where(
                DocumentSignature.document_id == document.id).order_by(DocumentSignature.created_at)):
            try:
                trusted_key = crypto.fingerprint(key.public_key) == key.fingerprint
            except (ValueError, TypeError):
                trusted_key = False
            valid = bool(original is not None and trusted_key and key.user_id == signature.signer_id
                         and signature.digest == checked_digest == document.digest
                         and crypto.verify(key.public_key, signature.signature,
                                           manifest(document.id, checked_digest, signature.signer_id,
                                                    key.id, signature.created_at)))
            results.append({"id": signature.id, "signer_id": signature.signer_id,
                            "key_id": key.id, "fingerprint": key.fingerprint, "valid": valid})
    return Verification(original is not None, matches, tuple(results))
