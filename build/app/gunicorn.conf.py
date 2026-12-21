"""gunicorn for the RMF Ready web service: plain HTTP on port 8000 inside the container network. nginx, in front of
it, terminates TLS and is the only thing that listens outside."""
import multiprocessing
import os

bind = os.environ.get("RMFREADY_BIND", "0.0.0.0:8000")
forwarded_allow_ips = os.environ.get("RMFREADY_FORWARDED_ALLOW_IPS", "127.0.0.1")    # only nginx reaches this port

worker_class = "gthread"
workers = int(os.environ.get("RMFREADY_WEB_WORKERS") or min(4, multiprocessing.cpu_count() + 1))
threads = int(os.environ.get("RMFREADY_WEB_THREADS") or 8)
timeout = int(os.environ.get("RMFREADY_WEB_TIMEOUT") or 600)       # large evidence uploads over slow links
graceful_timeout = 30
keepalive = 5
max_requests = 2000
max_requests_jitter = 200
worker_tmp_dir = "/dev/shm" if os.path.isdir("/dev/shm") else None

accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("RMFREADY_LOG_LEVEL", "info").lower()
access_log_format = '%(h)s %(t)s "%(r)s" %(s)s %(b)s %(L)ss "%(a)s"'

limit_request_line = 8190
limit_request_field_size = 16380
