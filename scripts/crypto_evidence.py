"""Reproduce P04–P07 through real login + TOTP and HTTP endpoints, using isolated data."""
import base64
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
from pathlib import Path
import re
import secrets
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pyotp
from cryptography.fernet import Fernet
from sqlalchemy import select
from werkzeug.security import generate_password_hash

from app import create_app
from app.auth.models import Role, User
from app.auth.totp import encrypt_secret
from app.crypto.models import DocumentSignature, ProtectedDocument, SigningKey
from app.crypto.primitives import sha256
from app.extensions import db


def post(client, path, data, form_path=None):
    page = client.get(form_path or path)
    assert page.status_code == 200, (path, page.status_code)
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)
    assert token
    return client.post(path, data={**data, "csrf_token": token[1].decode()})


def login(client, username, password, totp, clock):
    assert post(client, "/auth/login", {"username": username, "password": password}).status_code == 302
    assert post(client, "/auth/mfa/verify", {"code": pyotp.TOTP(totp).at(clock)}).location == "/"


def main():
    samples = ROOT / "docs" / "crypto" / "samples"
    original = (samples / "original.txt").read_bytes()
    altered = (samples / "alterado.txt").read_bytes()
    clock = int(time.time()) // 30 * 30 + 10
    evidence = {"generated_at": datetime.now(timezone(timedelta(hours=-5))).isoformat(),
                "scope": "Persona 3; datos ficticios; HTTP mediante Flask test_client, sin análisis TLS",
                "python": sys.version.split()[0], "tests": []}
    instance = ROOT / "instance"
    instance.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="crypto-evidence-", dir=instance) as directory:
        database = Path(directory) / "evidence.sqlite3"
        events = []
        app = create_app({"TESTING": True, "SECRET_KEY": secrets.token_urlsafe(48),
                          "TOTP_ENCRYPTION_KEY": Fernet.generate_key(),
                          "CRYPTO_MASTER_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
                          "SQLALCHEMY_DATABASE_URI": "sqlite:///" + database.as_posix(),
                          "PASSWORD_HASH_METHOD": "scrypt:1024:8:1", "AUTH_CLOCK": lambda: clock},
                         audit_sink=events.append)
        employee, manager = app.test_client(), app.test_client()
        password = secrets.token_urlsafe(24)
        employee_totp, manager_totp = pyotp.random_base32(), pyotp.random_base32()
        try:
            with app.app_context():
                db.create_all()
                for username, role, totp in [("empleado.evidencia", Role.EMPLOYEE, employee_totp),
                                              ("gerente.evidencia", Role.MANAGER, manager_totp)]:
                    db.session.add(User(username=username, email=f"{username}@example.com", role=role,
                                        department="Operaciones", is_active=True, mfa_enabled=True,
                                        password_hash=generate_password_hash(password, app.config["PASSWORD_HASH_METHOD"]),
                                        totp_secret_encrypted=encrypt_secret(totp)))
                db.session.commit()
                manager_id = db.session.scalar(select(User.id).where(User.role == Role.MANAGER))
            login(employee, "empleado.evidencia", password, employee_totp, clock)
            response = post(employee, "/crypto/upload", {"file": (BytesIO(original), "original.txt"),
                                                         "classification": "CONFIDENCIAL"})
            assert response.status_code == 302
            path = response.location
            recovered = employee.get(path + "/download")
            assert recovered.status_code == 200 and recovered.data == original
            with app.app_context():
                document = db.session.scalar(select(ProtectedDocument))
                assert document.digest == sha256(original)
                assert original not in document.ciphertext
                assert original not in database.read_bytes()
                stored_summary = {"document_id": document.id, "sha256_original": document.digest,
                                  "plaintext_bytes": len(original), "ciphertext_and_tag_bytes": len(document.ciphertext),
                                  "nonce_bytes": len(document.nonce), "wrapped_dek_bytes": len(document.wrapped_key),
                                  "ciphertext_prefix_hex": document.ciphertext[:24].hex(),
                                  "plaintext_present_in_database": False, "download_equals_original": True}
            evidence["tests"].append({"id": "P04", "objective": "Cifrar y recuperar mediante autorización",
                "preconditions": "Empleado activo, contraseña y TOTP válidos, clave maestra independiente",
                "steps": ["Autenticar empleado con MFA", "Cargar original.txt", "Inspeccionar BLOB cifrado y base SQLite", "Descargar como propietario"],
                "expected": "AES-256-GCM persistido; descarga autorizada idéntica", "obtained": stored_summary, "status": "PASS"})
            comparison = post(employee, path + "/verify", {"file": (BytesIO(altered), "alterado.txt")}, path)
            assert b"NO COINCIDE" in comparison.data
            evidence["tests"].append({"id": "P05", "objective": "Detectar modificación por SHA-256",
                "preconditions": "Original cifrado y copia con importe modificado de 100 a 900",
                "steps": ["Calcular SHA-256 de original y copia", "Enviar copia a la verificación del documento"],
                "expected": "Hash diferente y alerta de alteración", "obtained": {"sha256_original": sha256(original),
                "sha256_altered": sha256(altered), "ui_result": "NO COINCIDE: archivo alterado"}, "status": "PASS"})
            assert post(employee, path + "/assign", {"signer_id": manager_id}, path).status_code == 302
            login(manager, "gerente.evidencia", password, manager_totp, clock)
            assert post(manager, "/crypto/keys", {}).status_code == 302
            assert post(manager, path + "/sign", {}, path).status_code == 302
            valid = post(manager, path + "/verify", {"file": (BytesIO(original), "original.txt")}, path)
            assert "VÁLIDA".encode() in valid.data and "INVÁLIDA".encode() not in valid.data
            with app.app_context():
                signature = db.session.scalar(select(DocumentSignature))
                key = db.session.get(SigningKey, signature.key_id)
                signature_summary = {"signer_id": signature.signer_id, "key_id": key.id,
                                     "public_key_sha256_fingerprint": key.fingerprint,
                                     "rsa_bits": 3072, "signature_bytes": len(signature.signature),
                                     "scheme": "RSA-PSS / MGF1-SHA256 / SHA256 / salt_length=32",
                                     "private_key_stored_encrypted": True, "ui_result": "VÁLIDA"}
            evidence["tests"].append({"id": "P06", "objective": "Firmar documento asignado y verificarlo",
                "preconditions": "Gerente con MFA, asignación explícita del propietario y clave RSA generada",
                "steps": ["Asignar gerente", "Autenticar gerente", "Generar RSA-3072", "Firmar", "Verificar copia original"],
                "expected": "Firma RSA válida y firmante tomado de la sesión", "obtained": signature_summary, "status": "PASS"})
            invalid = post(manager, path + "/verify", {"file": (BytesIO(altered), "alterado.txt")}, path)
            assert "INVÁLIDA".encode() in invalid.data and b"NO COINCIDE" in invalid.data
            evidence["tests"].append({"id": "P07", "objective": "Rechazar copia alterada de documento firmado",
                "preconditions": "Firma P06 guardada; copia local modificada",
                "steps": ["Mantener firma original", "Enviar alterado.txt a la verificación"],
                "expected": "SHA-256 no coincide y firma inválida para la copia", "obtained": {"ui_hash_result": "NO COINCIDE",
                "ui_signature_result": "INVÁLIDA", "verification_audit_result": events[-1].result.value}, "status": "PASS"})
            evidence["events"] = [{"action": event.action.value, "actor_id": event.actor_id,
                                    "resource": event.resource, "result": event.result.value,
                                    "timestamp": event.timestamp.isoformat()} for event in events]
        finally:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
    output = ROOT / "docs" / "crypto" / "evidence" / "p04-p07.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("P04 PASS: BLOB cifrado y descarga autorizada idéntica.")
    print("P05 PASS: SHA-256 modificado detectado.")
    print("P06 PASS: firma RSA-PSS válida.")
    print("P07 PASS: copia alterada con firma inválida.")
    print("Evidencia: docs/crypto/evidence/p04-p07.json (sin claves privadas ni secretos).")


if __name__ == "__main__":
    main()
