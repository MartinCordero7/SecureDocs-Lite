import re
from secrets import token_urlsafe
from xml.etree import ElementTree

import pyotp

PASSWORD = token_urlsafe(24)
NEW_PASSWORD = token_urlsafe(24)
FINAL_PASSWORD = token_urlsafe(24)


def post_form(client, path, data, form_path=None):
    page = client.get(form_path or path)
    return client.post(path, data={**hidden_fields(page), **data, "csrf_token": csrf_token(page)})


def hidden_fields(page):
    fields = {}
    version = re.search(rb'name="profile_version"[^>]*value="([0-9]+)"', page.data)
    if version:
        fields["profile_version"] = version[1].decode()
    return fields


def csrf_token(page):
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)
    assert token, page.status_code
    return token[1].decode()


def audit_rows(page):
    for row in re.findall(r"<tr>.*?</tr>", page.text, re.DOTALL):
        cells = ElementTree.fromstring(row).findall("td")
        if cells:
            yield (cells[0].findtext("time"), cells[1].text, cells[2].findtext("code"),
                   cells[3].findtext("code"), "".join(cells[4].itertext()).strip())


def password_login(client, username="prueba", password=PASSWORD):
    return post_form(client, "/auth/login", {"username": username, "password": password})


def totp_code(app, secret, steps=0):
    return pyotp.TOTP(secret).generate_otp(app.test_time[0] // 30 + steps)


def wrong_code(app, secret):
    used = {totp_code(app, secret, step) for step in (0, -1)}
    return next(f"{number:06}" for number in range(3) if f"{number:06}" not in used)


def sign_in(client, app, username, secret):
    assert password_login(client, username).location == "/auth/mfa/verify"
    response = post_form(client, "/auth/mfa/verify", {"code": totp_code(app, secret)})
    assert response.location == "/"
