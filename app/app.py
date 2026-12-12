"""Internal banking service stub: a liveness probe and a database-backed health check."""

import logging
import os
from pathlib import Path

import psycopg
from flask import Flask
from waitress import serve

app = Flask(__name__)
log = logging.getLogger("health-service")

# Host, port, database, user and TLS mode come from the standard libpq PG* variables.
PASSWORD_FILE = Path(os.environ.get("DB_PASSWORD_FILE", "/var/run/secrets/db/password"))
CONNECT_TIMEOUT = os.environ.get("PGCONNECT_TIMEOUT", "2")


@app.get("/livez")
def livez():
    return {"status": "alive"}


@app.get("/healthz")
def healthz():
    try:
        # Read per request so a rotated credential applies without a restart.
        password = PASSWORD_FILE.read_text().strip()
        with psycopg.connect(password=password, connect_timeout=CONNECT_TIMEOUT) as conn:
            conn.execute("SELECT 1")
    except (OSError, psycopg.Error) as exc:
        log.warning("database check failed: %s", type(exc).__name__)
        return {"status": "unavailable", "database": "down"}, 503
    return {"status": "ok", "database": "up"}


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    serve(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))  # nosec B104: container port
