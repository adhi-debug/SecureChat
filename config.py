"""
config.py — Centralised configuration loaded from .env
"""

import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    # Flask
    SECRET_KEY = os.getenv("SECRET_KEY", os.urandom(32).hex())
    WEB_PORT   = int(os.getenv("WEB_PORT", "5000"))

    # Google OAuth & API
    GOOGLE_CLIENT_ID     = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_API_KEY       = os.getenv("GOOGLE_API_KEY", "")
    GOOGLE_REDIRECT_URI  = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5000/auth/callback")
    GOOGLE_AUTH_ENABLED  = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

    # P2P
    P2P_PORT = int(os.getenv("P2P_PORT", "9000"))

    # Uploads
    UPLOAD_FOLDER   = os.getenv("UPLOAD_FOLDER", "uploads")
    MAX_IMAGE_BYTES = int(os.getenv("MAX_IMAGE_MB", "8")) * 1024 * 1024
    ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
