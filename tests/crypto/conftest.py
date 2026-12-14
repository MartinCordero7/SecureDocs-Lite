import secrets

import pytest

from tests.auth.conftest import app, client, make_user  # noqa: F401


@pytest.fixture(autouse=True)
def configure_crypto(app):
    app.extensions["crypto_master_key"] = secrets.token_bytes(32)
