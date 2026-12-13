"""Gunicorn configuration: JSON access logs for prometheus/observability demos.

The application itself emits one JSON request line per request with the request
id. This access line is gunicorn's view; it reuses the id assigned by the WSGI
middleware through the DOCVAULT_REQUEST_ID environ entry.
"""
bind = "0.0.0.0:5000"
workers = 2
worker_tmp_dir = "/dev/shm"          # writable with a read-only root filesystem
accesslog = "-"
errorlog = "-"
loglevel = "info"
access_log_format = (
    '{"timestamp":"%(t)s","level":"info","logger":"gunicorn.access",'
    '"request_id":"%({DOCVAULT_REQUEST_ID}e)s","remote_addr":"%(h)s",'
    '"method":"%(m)s","path":"%(U)s","status":"%(s)s","duration_ms":"%(L)s"}'
)
