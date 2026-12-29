
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.services.tls_scanner import (
    TLSScanError,
    scan_tls_host,
)
from app.services.certificate_analyzer import (
    analyze_certificate_host,
)

# ==========================================
# TLS GUARDIAN API
# ==========================================

app = FastAPI(
    title="TLS Guardian API",
    description=(
        "SSL/TLS Security Analysis Platform. "
        "Scan HTTPS connections, analyze certificates "
        "and evaluate TLS configurations."
    ),
    version="1.0.0",
)


# ==========================================
# CORS CONFIGURATION
# ==========================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Accept"],
)


# ==========================================
# REQUEST MODELS
# ==========================================

class TLSScanRequest(BaseModel):
    domain: str = Field(
        min_length=3,
        max_length=2048,
        description="Website domain to scan",
        examples=["google.com"],
    )


# ==========================================
# ROOT
# ==========================================

@app.get("/")
def root():
    return {
        "message": "Welcome to TLS Guardian API",
        "version": "1.0.0",
        "status": "running",
    }


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": "TLS Guardian API",
        "version": "1.0.0",
        "stage": "tls-scanner",
    }


# ==========================================
# TLS SCANNER
# ==========================================

@app.post("/api/tls/scan")
def tls_scan(payload: TLSScanRequest):
    try:
        result = scan_tls_host(payload.domain)

        return {
            "success": True,
            "data": result,
        }

    except TLSScanError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

# ==========================================
# CERTIFICATE ANALYZER
# ==========================================

@app.post("/api/certificate/analyze")
def certificate_analyze(payload: TLSScanRequest):
    try:
        result = analyze_certificate_host(
            payload.domain
        )

        return {
            "success": True,
            "data": result,
        }

    except TLSScanError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc