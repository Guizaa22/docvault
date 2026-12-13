import os
import time
import uuid

from dotenv import load_dotenv
from flask import Flask, Response, g, jsonify, request

from .limiter import limiter
from .logging_config import configure_logging
from .metrics import metrics_payload, observe_request
from .middleware import RequestIdMiddleware, ServerHeaderMiddleware
from .request_context import request_id_var
from .secrets import get_secret


def create_app(test_config=None):
    load_dotenv()
    app = Flask(__name__)
    configure_logging(app)
    root = os.path.abspath(os.path.join(app.root_path, os.pardir))

    app.config["JWT_SECRET"] = get_secret("jwt_secret", "JWT_SECRET")
    app.config["FERNET_KEY"] = get_secret("fernet_key", "FERNET_KEY")
    app.config["DATABASE"] = os.environ.get("DATABASE", os.path.join(root, "app.db"))
    app.config["DATABASE_URL"] = os.environ.get("DATABASE_URL")
    app.config["SIGNING_KEY_PATH"] = os.environ.get("SIGNING_KEY_PATH", os.path.join(root, "keys", "signing_key.pem"))
    app.config["SIGNING_PUBKEY_PATH"] = os.environ.get("SIGNING_PUBKEY_PATH", os.path.join(root, "keys", "signing_pub.pem"))
    app.config["JWT_EC_PRIVATE_KEY_PATH"] = os.environ.get("JWT_EC_PRIVATE_KEY_PATH", os.path.join(root, "keys", "jwt_ec_key.pem"))
    app.config["JWT_EC_PUBLIC_KEY_PATH"] = os.environ.get("JWT_EC_PUBLIC_KEY_PATH", os.path.join(root, "keys", "jwt_ec_pub.pem"))
    app.config["RATELIMIT_ENABLED"] = True
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # reject oversized requests early
    for path in (app.config["SIGNING_KEY_PATH"], app.config["SIGNING_PUBKEY_PATH"],
                 app.config["JWT_EC_PRIVATE_KEY_PATH"], app.config["JWT_EC_PUBLIC_KEY_PATH"]):
        if not os.path.isfile(path):
            raise RuntimeError(f"Missing signing key file: {path}")

    if test_config:
        app.config.update(test_config)

    for _sk in ("JWT_SECRET", "FERNET_KEY"):
        if not app.config.get(_sk):
            raise RuntimeError(f"Missing required secret: {_sk}")

    from .db import close_db, init_db
    if app.config.get("INIT_DB"):
        with app.app_context():
            init_db()

    app.teardown_appcontext(close_db)
    limiter.init_app(app)

    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .documents import bp as documents_bp
    from .users import bp as users_bp
    for blueprint in (auth_bp, users_bp, admin_bp, documents_bp):
        app.register_blueprint(blueprint)

    @app.get("/api/health")
    def health():
        # Cheap liveness check: the process can answer HTTP. It deliberately does
        # not touch the database, so a DB outage does not cause a restart loop.
        return jsonify(status="ok")

    @app.get("/api/ready")
    def ready():
        # Readiness check: the app can actually serve requests, including DB access.
        from .db import get_db
        try:
            get_db().execute("SELECT 1").fetchone()
        except Exception:
            return jsonify(status="unavailable"), 503
        return jsonify(status="ready")

    @app.get("/metrics")
    def metrics():
        payload, content_type = metrics_payload()
        return Response(payload, headers={"Content-Type": content_type})

    @app.get("/api/public-key")
    def public_key():
        from .signing import public_key_pem
        return jsonify(algorithm="Ed25519", public_key=public_key_pem())

    @app.get("/")
    def dashboard():
        return app.send_static_file("index.html")

    @app.get("/.well-known/jwks.json")
    def jwks_route():
        from .jwt_keys import jwks
        return jsonify(jwks())

    @app.errorhandler(404)
    def not_found(e):
        return jsonify(error="Not found"), 404

    @app.errorhandler(405)
    def method_not_allowed(e):
        return jsonify(error="Method not allowed"), 405

    @app.errorhandler(413)
    def too_large(e):
        return jsonify(error="Request too large"), 413

    @app.errorhandler(429)
    def too_many(e):
        return jsonify(error="Too many requests, slow down"), 429

    @app.errorhandler(500)
    def server_error(e):
        # Fix for V5: details go to the server log only; the client gets a generic message and a
        # correlation id that support can look up in the logs.
        error_id = uuid.uuid4().hex[:12]
        original = getattr(e, "original_exception", None) or e
        app.logger.error("unhandled error id=%s", error_id, exc_info=original)
        return jsonify(error="Internal server error", error_id=error_id), 500

    @app.before_request
    def start_request_context():
        g.request_id = request_id_var.get()
        g.request_started = time.perf_counter()

    @app.after_request
    def log_request(response):
        route = request.url_rule.rule if request.url_rule is not None else "unmatched"
        duration = time.perf_counter() - getattr(g, "request_started", time.perf_counter())
        user = getattr(g, "user", None)
        app.logger.info(
            "request",
            extra={
                "method": request.method,
                "path": request.path,          # no query string, no body
                "status": response.status_code,
                "duration_ms": round(duration * 1000, 3),
                "user_id": user["id"] if user is not None else None,
                "remote_addr": request.remote_addr,
            },
        )
        observe_request(request.method, route, response.status_code, duration)
        response.headers["X-Request-ID"] = getattr(g, "request_id", "-")
        return response

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        # ZAP finding F1 (Cross-Origin-Resource-Policy missing): other sites may not load our responses.
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if response.mimetype == "application/json":
            # API responses never need to run scripts or be framed.
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    app.wsgi_app = ServerHeaderMiddleware(app.wsgi_app)
    if os.environ.get("TRUST_PROXY") == "1":
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    # Outermost: assign the request id before Flask and expose it to gunicorn's access log.
    app.wsgi_app = RequestIdMiddleware(app.wsgi_app)
    return app
