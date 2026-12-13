"""Prepare local secrets without printing them or replacing existing values."""
import base64
from pathlib import Path
import secrets

from cryptography.fernet import Fernet
from dotenv import dotenv_values


def main():
    path = Path(__file__).resolve().parents[1] / ".env"
    existing = dotenv_values(path) if path.exists() else {}
    candidates = {
        "SECUREDOCS_SECRET_KEY": lambda: secrets.token_urlsafe(48),
        "SECUREDOCS_TOTP_KEY": lambda: Fernet.generate_key().decode(),
        "SECUREDOCS_CRYPTO_MASTER_KEY": lambda: base64.b64encode(secrets.token_bytes(32)).decode(),
    }
    lines = [f"{name}={generate()}" for name, generate in candidates.items() if not existing.get(name)]
    if not path.exists():
        lines.append("SECUREDOCS_SECURE_COOKIE=0")
    if lines:
        # A single append keeps existing credentials, database selection and TLS settings.
        with path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write("\n" + "\n".join(lines) + "\n")
        print("Configuración local preparada; los secretos no se muestran. Conserva .env en privado.")
    else:
        print("Las tres claves ya están configuradas. No se modificó .env.")


if __name__ == "__main__":
    main()
