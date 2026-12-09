from contextlib import contextmanager
from hashlib import sha256
from secrets import token_urlsafe

from flask import current_app
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.extensions import db


def now():
    return int(current_app.config["AUTH_CLOCK"]())


def new_token():
    return token_urlsafe(32)


def token_hash(token):
    return sha256(token.encode()).hexdigest()


@contextmanager
def write_transaction():
    """Reserve the SQLite write lock before checking any mutable invariant."""
    with Session(db.engine, expire_on_commit=False) as transaction, transaction.begin():
        transaction.execute(text("BEGIN IMMEDIATE"))
        yield transaction
