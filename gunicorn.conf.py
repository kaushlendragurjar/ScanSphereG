"""
Gunicorn configuration for ScanSphareG production deployment
"""
import multiprocessing
import os

# Server socket
bind = os.environ.get('GUNICORN_BIND', '127.0.0.1:8000')
backlog = 2048

# Worker processes
workers = multiprocessing.cpu_count() * 2 + 1
worker_class = 'sync'
worker_connections = 1000
timeout = 30
keepalive = 2

# Process naming
proc_name = 'scansphare'

# Server mechanics
daemon = False
pidfile = '/tmp/scansphare.pid'
umask = 0
user = None
group = None
tmp_upload_dir = None

# Logging
errorlog = 'logs/gunicorn-error.log'
accesslog = 'logs/gunicorn-access.log'
loglevel = 'info'
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s"'

# Security
limit_request_line = 4094
limit_request_fields = 100
limit_request_field_size = 8190

# Development reload (disable in production)
reload = False

# SSL (configure if using HTTPS directly with Gunicorn)
# keyfile = '/path/to/key.pem'
# certfile = '/path/to/cert.pem'
