from fastapi import FastAPI
import socket
import os

app = FastAPI(title="KubeShield API", version="0.2.0")


@app.get("/")
def home():
    return {
        "project": "KubeShield",
        "status": "running"
    }

@app.get("/health")
def health():
    return {
        "status": "healthy"
    }

@app.get ("/info")
def info():
    return {
        "hostname": socket.gethostname(),
        "process_id": os.getpid(),
        "version": "0.2.0"
    }


@app.get("/version")
def version():
    return {
        "project": "KubeShield",
        "version": "0.2.0",
        "environment": "kubernetes"
    }