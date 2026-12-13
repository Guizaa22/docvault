"""Tests for request correlation, JSON logging and Prometheus metrics."""
import io
import json
import logging
import re

import pytest

from conftest import auth, token_for
from app.logging_config import JsonFormatter, RequestIdFilter

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
ALICE = ("alice", "correct-horse-battery")
BOB = ("bob", "another-long-password")


@pytest.fixture
def captured_logs(app):
    records = []

    class ListHandler(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = ListHandler()
    handler.addFilter(RequestIdFilter())
    app.logger.addHandler(handler)
    yield records
    app.logger.removeHandler(handler)


def _metric_value(text, name):
    total = 0.0
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        key, _, value = line.rpartition(" ")
        if (key == name or key.startswith(name + "{")) and value:
            total += float(value)
    return total


def _metrics(client):
    return client.get("/metrics").get_data(as_text=True)


def test_request_id_is_generated_and_safe(client):
    r = client.get("/api/health")
    rid = r.headers.get("X-Request-ID")
    assert rid and REQUEST_ID_RE.fullmatch(rid)


def test_safe_incoming_request_id_is_preserved(client):
    r = client.get("/api/health", headers={"X-Request-ID": "audit-demo-0001"})
    assert r.headers["X-Request-ID"] == "audit-demo-0001"


def test_unsafe_incoming_request_id_is_replaced(client):
    r = client.get("/api/health", headers={"X-Request-ID": "bad id with spaces"})
    assert r.headers["X-Request-ID"] != "bad id with spaces"
    assert REQUEST_ID_RE.fullmatch(r.headers["X-Request-ID"])


def test_request_id_is_in_the_json_request_log(client, captured_logs):
    rid = "audit-demo-0002"
    client.get("/api/health", headers={"X-Request-ID": rid})

    events = [json.loads(JsonFormatter().format(record)) for record in captured_logs]
    requests = [e for e in events if e.get("message") == "request" and e.get("path") == "/api/health"]
    assert requests
    assert requests[-1]["request_id"] == rid
    assert requests[-1]["method"] == "GET"
    assert requests[-1]["status"] == 200
    assert "query" not in requests[-1]["path"]


def test_security_event_log_carries_the_same_request_id(client, captured_logs):
    rid = "audit-demo-0003"
    client.post(
        "/api/auth/login",
        headers={"X-Request-ID": rid},
        json={"username": "alice", "password": "wrong-password-123"},
    )

    events = [json.loads(JsonFormatter().format(record)) for record in captured_logs]
    failures = [e for e in events if e.get("event") == "login_failed"]
    assert failures
    assert failures[-1]["request_id"] == rid


def test_metrics_endpoint_exposes_security_series(client):
    body = _metrics(client)
    for name in (
        "docvault_http_requests_total",
        "docvault_request_duration_seconds",
        "docvault_login_failures_total",
        "docvault_lockouts_total",
        "docvault_idor_probes_total",
        "docvault_admin_denied_total",
        "docvault_db_errors_total",
    ):
        assert name in body


def test_failed_login_increments_counter(client):
    before = _metric_value(_metrics(client), "docvault_login_failures_total")
    r = client.post("/api/auth/login", json={"username": "alice", "password": "wrong-password-123"})
    assert r.status_code == 401
    after = _metric_value(_metrics(client), "docvault_login_failures_total")
    assert after == before + 1


def test_idor_probe_increments_counter(client):
    alice = token_for(client, *ALICE)
    bob = token_for(client, *BOB)
    upload = client.post(
        "/api/documents",
        headers=auth(bob),
        data={"file": (io.BytesIO(b"bob only"), "bob.txt"), "title": "Bob only"},
        content_type="multipart/form-data",
    )
    doc_id = upload.get_json()["id"]

    before = _metric_value(_metrics(client), "docvault_idor_probes_total")
    r = client.get(f"/api/documents/{doc_id}/download", headers=auth(alice))
    assert r.status_code == 404
    after = _metric_value(_metrics(client), "docvault_idor_probes_total")
    assert after == before + 1


def test_login_logs_never_contain_password_or_token(client, captured_logs):
    password = "do-not-log-this-password-123"
    client.post("/api/auth/login", json={"username": "alice", "password": password})
    ok = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "correct-horse-battery"},
    )
    token = ok.get_json()["access_token"]

    output = "\n".join(JsonFormatter().format(record) for record in captured_logs)
    assert password not in output
    assert token not in output
    assert "Authorization" not in output
    assert '"message":"request"' in output
