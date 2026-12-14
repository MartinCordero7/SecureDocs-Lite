import base64
import os

from .primitives import load_master_key


def init_crypto(app):
    from .routes import blueprint

    encoded = app.config.get("CRYPTO_MASTER_KEY", os.getenv("SECUREDOCS_CRYPTO_MASTER_KEY"))
    if encoded:
        try:
            master = load_master_key(encoded)
            # Fernet uses the same 32-byte representation with URL-safe Base64.
            totp = app.config["TOTP_ENCRYPTION_KEY"]
            if isinstance(totp, str):
                totp = totp.encode()
            session_secret = app.config["SECRET_KEY"]
            if isinstance(session_secret, str):
                session_secret = session_secret.encode()
            if (master in (base64.urlsafe_b64decode(totp), session_secret)
                    or (encoded.encode() if isinstance(encoded, str) else encoded) == session_secret):
                raise ValueError("Usa una clave criptográfica independiente de sesiones y TOTP.")
        except ValueError as error:
            raise RuntimeError(f"SECUREDOCS_CRYPTO_MASTER_KEY: {error}") from None
        app.extensions["crypto_master_key"] = master
    app.register_blueprint(blueprint)
