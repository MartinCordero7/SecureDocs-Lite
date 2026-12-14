"""Versioned cryptographic formats. These primitives do not grant authorization."""
import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class IntegrityError(Exception):
    """Authenticated content, metadata or protected key could not be validated."""


def load_master_key(encoded):
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise ValueError("La clave maestra debe usar Base64 estándar.") from None
    if len(raw) != 32:
        raise ValueError("La clave maestra debe contener exactamente 32 bytes.")
    return raw


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_hash(data: bytes, expected: str) -> bool:
    return hmac.compare_digest(sha256(data), expected)


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Envelope:
    nonce: bytes
    ciphertext: bytes
    wrap_nonce: bytes
    wrapped_key: bytes


def protect(data: bytes, master: bytes, context: bytes) -> Envelope:
    # A fresh data key for each immutable document; GCM includes its 128-bit tag.
    data_key = AESGCM.generate_key(bit_length=256)
    nonce, wrap_nonce = secrets.token_bytes(12), secrets.token_bytes(12)
    return Envelope(nonce, AESGCM(data_key).encrypt(nonce, data, context), wrap_nonce,
                    AESGCM(master).encrypt(wrap_nonce, data_key, b"securedocs:dek:v1:" + context))


def recover(envelope: Envelope, master: bytes, context: bytes, expected_hash: str) -> bytes:
    try:
        data_key = AESGCM(master).decrypt(envelope.wrap_nonce, envelope.wrapped_key,
                                         b"securedocs:dek:v1:" + context)
        data = AESGCM(data_key).decrypt(envelope.nonce, envelope.ciphertext, context)
    except (InvalidTag, ValueError):
        raise IntegrityError("No se pudo autenticar el documento.") from None
    if not verify_hash(data, expected_hash):
        raise IntegrityError("El SHA-256 no coincide.")
    return data


def new_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def public_pem(private_key) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)


def fingerprint(pem: bytes) -> str:
    key = serialization.load_pem_public_key(pem)
    return sha256(key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo))


def seal_private(private_key, master: bytes, key_id: str) -> tuple[bytes, bytes]:
    # PKCS8 plaintext exists only in process memory and is immediately AEAD wrapped.
    raw = private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    nonce = secrets.token_bytes(12)
    return nonce, AESGCM(master).encrypt(nonce, raw, b"securedocs:rsa:v1:" + key_id.encode("ascii"))


def open_private(nonce: bytes, ciphertext: bytes, master: bytes, key_id: str):
    try:
        raw = AESGCM(master).decrypt(nonce, ciphertext, b"securedocs:rsa:v1:" + key_id.encode("ascii"))
        key = serialization.load_der_private_key(raw, password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 3072:
            raise ValueError("Clave RSA no válida")
        return key
    except (InvalidTag, ValueError, TypeError):
        raise IntegrityError("No se pudo autenticar la clave privada.") from None


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sign(private_key, manifest: bytes) -> bytes:
    return private_key.sign(manifest, _pss(), hashes.SHA256())


def verify(pem: bytes, signature: bytes, manifest: bytes) -> bool:
    try:
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 3072:
            return False
        key.verify(signature, manifest, _pss(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
