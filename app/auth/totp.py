from hmac import compare_digest
from io import BytesIO

import pyotp
import qrcode
from cryptography.fernet import InvalidToken
from flask import current_app

INTERVAL = 30
ISSUER = "SecureDocs Lite"


def new_secret():
    return pyotp.random_base32()


def encrypt_secret(secret):
    return current_app.extensions["totp_cipher"].encrypt(secret.encode("ascii"))


def decrypt_secret(ciphertext):
    return current_app.extensions["totp_cipher"].decrypt(ciphertext).decode("ascii")


def matching_step(ciphertext, code, timestamp, last_step):
    try:
        secret = decrypt_secret(ciphertext)
    except InvalidToken:
        current_app.logger.error("No se pudo descifrar el secreto MFA.")
        return None
    totp = pyotp.TOTP(secret, digits=6, interval=INTERVAL)
    current_step = timestamp // INTERVAL
    for step in (current_step, current_step - 1):
        if (last_step is None or step > last_step) and compare_digest(totp.generate_otp(step), code):
            return step
    return None


def enrollment_qr(ciphertext, username):
    totp = pyotp.TOTP(decrypt_secret(ciphertext), digits=6, interval=INTERVAL)
    uri = totp.provisioning_uri(name=username, issuer_name=ISSUER)
    image = BytesIO()
    qrcode.make(uri).save(image, format="PNG")
    image.seek(0)
    return image
