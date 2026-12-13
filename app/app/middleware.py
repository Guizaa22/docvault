from .request_context import make_request_id, request_id_var


class RequestIdMiddleware:
    """Assign a safe correlation id before Flask runs and expose it to gunicorn.

    The id is validated or replaced, stored in the WSGI environ (so the gunicorn
    access-log format can read it with %({DOCVAULT_REQUEST_ID}e)s), put in a
    context variable for logging, and returned in X-Request-ID on every response.
    """

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        request_id = make_request_id(environ.get("HTTP_X_REQUEST_ID"))
        environ["DOCVAULT_REQUEST_ID"] = request_id
        token = request_id_var.set(request_id)

        def custom_start_response(status, headers, exc_info=None):
            headers = [(k, v) for (k, v) in headers if k.lower() != "x-request-id"]
            headers.append(("X-Request-ID", request_id))
            return start_response(status, headers, exc_info)

        try:
            return self.app(environ, custom_start_response)
        finally:
            request_id_var.reset(token)


class ServerHeaderMiddleware:
    """Removes/overrides the Server header the WSGI server adds, which
    runs below Flask's after_request and so can't be changed there."""

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        def custom_start_response(status, headers, exc_info=None):
            headers = [(k, v) for (k, v) in headers if k.lower() != "server"]
            headers.append(("Server", "api"))
            return start_response(status, headers, exc_info)

        return self.app(environ, custom_start_response)
