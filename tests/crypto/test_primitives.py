import secrets

import pytest

from app.crypto import primitives as crypto


def test_sha256_known_vector_and_alteration_P05():
    assert crypto.sha256(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert crypto.verify_hash(b"abc", crypto.sha256(b"abc"))
    assert not crypto.verify_hash(b"abd", crypto.sha256(b"abc"))


def test_fresh_encryption_and_recovery_P04():
    master = secrets.token_bytes(32)
    first = crypto.protect(b"documento ficticio", master, b"contexto")
    second = crypto.protect(b"documento ficticio", master, b"contexto")
    assert first != second
    assert len(first.nonce) == len(first.wrap_nonce) == 12
    assert len(first.ciphertext) == len(b"documento ficticio") + 16
    assert len(first.wrapped_key) == 32 + 16
    assert crypto.recover(first, master, b"contexto", crypto.sha256(b"documento ficticio")) == b"documento ficticio"


@pytest.mark.parametrize("field", ["nonce", "ciphertext", "wrap_nonce", "wrapped_key"])
def test_envelope_tampering_P05(field):
    from dataclasses import replace

    master = secrets.token_bytes(32)
    envelope = crypto.protect(b"original", master, b"doc-1")
    raw = getattr(envelope, field)
    tampered = replace(envelope, **{field: bytes([raw[0] ^ 1]) + raw[1:]})
    with pytest.raises(crypto.IntegrityError):
        crypto.recover(tampered, master, b"doc-1", crypto.sha256(b"original"))


@pytest.mark.parametrize("fault", ["key", "context", "hash"])
def test_wrong_key_context_or_hash_fails_closed(fault):
    master = secrets.token_bytes(32)
    envelope = crypto.protect(b"original", master, b"doc-1")
    with pytest.raises(crypto.IntegrityError):
        crypto.recover(envelope, secrets.token_bytes(32) if fault == "key" else master,
                       b"doc-2" if fault == "context" else b"doc-1",
                       crypto.sha256(b"alterado" if fault == "hash" else b"original"))


def test_rsa_valid_signature_P06_and_altered_message_P07():
    private = crypto.new_rsa_key()
    assert private.key_size == 3072
    signature = crypto.sign(private, b"manifiesto original")
    assert crypto.verify(crypto.public_pem(private), signature, b"manifiesto original")
    assert not crypto.verify(crypto.public_pem(private), signature, b"manifiesto alterado")
    assert not crypto.verify(crypto.public_pem(private), bytes([signature[0] ^ 1]) + signature[1:],
                             b"manifiesto original")
    assert not crypto.verify(crypto.public_pem(crypto.new_rsa_key()), signature, b"manifiesto original")


def test_private_key_protection_and_context_binding():
    master = secrets.token_bytes(32)
    private = crypto.new_rsa_key()
    nonce, encrypted = crypto.seal_private(private, master, "key-1")
    restored = crypto.open_private(nonce, encrypted, master, "key-1")
    assert crypto.public_pem(private) == crypto.public_pem(restored)
    with pytest.raises(crypto.IntegrityError):
        crypto.open_private(nonce, encrypted, master, "key-2")


@pytest.mark.parametrize("encoded", [None, "bad!", "YQ==", ""])
def test_invalid_master_key(encoded):
    with pytest.raises(ValueError):
        crypto.load_master_key(encoded)
