"""Readiness is DB-aware; liveness stays cheap and independent of the database."""


def test_ready_returns_200_when_database_works(client):
    r = client.get("/api/ready")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ready"}


def test_ready_returns_503_without_leaking_details_when_database_is_unavailable(app, client):
    # Point the app at a directory that cannot contain a SQLite database.
    app.config["DATABASE"] = "/nonexistent/docvault/audit.db"

    r = client.get("/api/ready")
    assert r.status_code == 503
    assert r.get_json() == {"status": "unavailable"}
    body = r.get_data(as_text=True).lower()
    assert "sqlite" not in body
    assert "nonexistent" not in body

    # Liveness must not flap when only the database is broken.
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.get_json() == {"status": "ok"}
