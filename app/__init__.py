import enum
import os
from datetime import date
from pathlib import Path
from typing import Any, override

from dotenv import load_dotenv
from flask import Flask, jsonify
from flask.json.provider import DefaultJSONProvider
from flask_cors import CORS

from .api import api_bp
from .database import init_app
from .extensions import limiter

load_dotenv()


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", "change-me-in-development"),
        JWT_ACCESS_MINUTES=int(os.getenv("JWT_ACCESS_MINUTES", "15")),
        JWT_REFRESH_DAYS=int(os.getenv("JWT_REFRESH_DAYS", "30")),
        CORS_ORIGINS=os.getenv("CORS_ORIGINS", "http://localhost:5173"),
        RATELIMIT_STORAGE_URI=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
        GOOGLE_CLIENT_ID=os.getenv("GOOGLE_CLIENT_ID"),
        GOOGLE_CLIENT_SECRET=os.getenv("GOOGLE_CLIENT_SECRET"),
        GOOGLE_REDIRECT_URI=os.getenv(
            "GOOGLE_REDIRECT_URI",
            "http://127.0.0.1:5000/api/auth/google/callback",
        ),
        FRONTEND_URL=os.getenv("FRONTEND_URL", "http://localhost:5173"),
        TOTP_ENCRYPTION_KEY=os.getenv("TOTP_ENCRYPTION_KEY"),
        MFA_CHALLENGE_MINUTES=int(os.getenv("MFA_CHALLENGE_MINUTES", "5")),
        OAUTH_EXCHANGE_MINUTES=int(os.getenv("OAUTH_EXCHANGE_MINUTES", "5")),
        INIT_DB=True,
        DATABASE_URL=os.getenv("DATABASE_URL"),
        ALEMBIC_CONFIG=str(Path(__file__).resolve().parent.parent / "alembic.ini"),
        DOMAIN=os.getenv("DOMAIN", "localhost"),
        MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", str(256 * 1024))),
    )
    if test_config is not None:
        app.config.update(test_config)

    @app.errorhandler(413)
    def payload_too_large(_error):
        return jsonify(error="Payload too large"), 413

    @app.after_request
    def forbid_mime_sniffing(response):
        # Stops browsers from rendering stored user input in JSON as HTML (XSS).
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        return response

    app.json = CustomJSONProvider(app)
    limiter.init_app(app)
    init_app(app)
    app.register_blueprint(api_bp)
    origins = [
        origin.strip()
        for origin in app.config["CORS_ORIGINS"].split(",")
        if origin.strip()
    ]
    CORS(
        app,
        resources={r"/api/*": {"origins": origins or ["http://localhost:5173"]}},
        methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    return app


class CustomJSONProvider(DefaultJSONProvider):
    @override
    @staticmethod
    def default(o: Any) -> Any:
        # Convert date and datetime to ISO 8601 format
        if isinstance(o, date):
            return o.isoformat()
        # Enums as their underlying values
        if isinstance(o, enum.Enum):
            return o.value
        return super(CustomJSONProvider, CustomJSONProvider).default(o)
