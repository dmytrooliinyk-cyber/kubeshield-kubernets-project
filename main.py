import os
import socket
import logging
import psycopg

from fastapi import FastAPI, HTTPException

from database import get_connection
from incidents import router as incidents_router


VERSION = "0.3.0"

logger = logging.getLogger(__name__)

app = FastAPI(
    title="KubeShield API",
    version=VERSION,
    description="Kubernetes Security Infrastructure Platform"
)

app.include_router(incidents_router)


@app.get("/")
def home():
    return {
        "project": "KubeShield",
        "status": "running",
        "version": VERSION
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


@app.get("/ready")
def readiness():

    try:
        with get_connection() as conn:
            conn.execute("SELECT 1")

        return {
            "status": "ready"
        }

    except (psycopg.Error, KeyError):

        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        )


@app.get("/info")
def info():
    return {
        "hostname": socket.gethostname(),
        "process_id": os.getpid(),
        "version": VERSION
    }


@app.get("/version")
def version():
    return {
        "project": "KubeShield",
        "version": VERSION,
        "environment": "kubernetes"
    }


@app.get("/database/health")
def database_health():

    try:
        with get_connection() as conn:
            conn.execute("SELECT 1")

        return {
            "database": "connected"
        }

    except (psycopg.Error, KeyError):

        logger.exception("Database connection failed")

        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        )