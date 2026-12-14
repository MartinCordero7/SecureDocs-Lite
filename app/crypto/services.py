"""Authorized document operations, revalidated under the SQLite write lock."""
from dataclasses import dataclass

from flask import current_app
from sqlalchemy import select, update
from werkzeug.utils import secure_filename

from app.auth.models import Role, User
from app.auth.sessions import session_user
from app.auth.storage import now, write_transaction
from . import primitives as crypto
from .models import DocumentSignature, ProtectedDocument, SigningKey, identifier

MAX_DOCUMENT_BYTES = 10 * 1024 * 1024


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


def may_read(actor, document):
    return bool(actor and actor.is_active and (
        (actor.role == Role.EMPLOYEE and document.owner_id == actor.id
         and document.department == actor.department)
        or (actor.role == Role.MANAGER and document.assigned_signer_id == actor.id)
    ))


def require_document(transaction, document_id, actor):
    document = transaction.get(ProtectedDocument, document_id)
    if document is None or not may_read(actor, document):
        raise AccessDenied()
    return document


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
    filename = secure_filename(filename or "")
    if not filename or len(filename) > 180 or not data or len(data) > MAX_DOCUMENT_BYTES:
        raise ValueError("Archivo vacío, nombre inválido o tamaño superior a 10 MiB.")
    # Deliberately narrow demo upload surface. Persona 2 owns the final file policy.
    if not filename.lower().endswith(".txt"):
        raise ValueError("La demostración admite únicamente archivos TXT UTF-8 ficticios.")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("El archivo TXT debe usar UTF-8.") from None
    if b"\x00" in data or classification not in {"INTERNO", "CONFIDENCIAL"}:
        raise ValueError("Contenido o clasificación no válidos.")
    with write_transaction() as transaction:
        actor = require_actor(transaction)
        if actor.role != Role.EMPLOYEE:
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
        document = require_document(transaction, document_id, actor)
        if actor.role != Role.EMPLOYEE or document.owner_id != actor.id:
            raise AccessDenied()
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
        if actor.role != Role.MANAGER or document.assigned_signer_id != actor.id:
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
