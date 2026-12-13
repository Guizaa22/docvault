"""Request correlation helpers shared by the WSGI middleware and logging."""
import contextvars
import re
import uuid

# Accept only short, safe correlation ids from clients. Anything else is replaced
# with a server-generated UUID so log injection and unbounded values are impossible.
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
request_id_var = contextvars.ContextVar("request_id", default="-")


def make_request_id(incoming):
    if isinstance(incoming, str) and REQUEST_ID_RE.fullmatch(incoming):
        return incoming
    return uuid.uuid4().hex
