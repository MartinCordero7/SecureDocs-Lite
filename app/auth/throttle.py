import hmac

from flask import current_app, request
from sqlalchemy import delete
from sqlalchemy.dialects.sqlite import insert

from .models import AttemptBucket
from .storage import now, write_transaction


def reserve_attempt(scope, account):
    config = current_app.config
    source = request.remote_addr or "unknown"
    limits = (
        ("source", source, config[f"AUTH_{scope}_SOURCE_LIMIT"]),
        ("account", str(account), config[f"AUTH_{scope}_ACCOUNT_LIMIT"]),
    )
    with write_transaction() as transaction:
        timestamp = now()
        window = config["AUTH_RATE_WINDOW"]
        expires = (timestamp // window + 1) * window
        transaction.execute(delete(AttemptBucket).where(AttemptBucket.expires_at <= timestamp))
        for kind, value, limit in limits:
            key = _bucket_key(config["SECRET_KEY"], scope, kind, value)
            statement = insert(AttemptBucket).values(key=key, count=1, expires_at=expires)
            count = transaction.scalar(statement.on_conflict_do_update(
                index_elements=[AttemptBucket.key],
                set_={"count": AttemptBucket.count + 1},
                where=AttemptBucket.count < limit,
            ).returning(AttemptBucket.count))
            if count is None:
                return expires - timestamp
    return 0


def _bucket_key(key, scope, kind, value):
    if isinstance(key, str):
        key = key.encode()
    return hmac.digest(key, f"auth-rate:{scope}:{kind}:{value}".encode(), "sha256").hex()
