from __future__ import annotations

import os

class Settings:
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./framework.db")
    APP_NAME: str = "framework-analyse-vulnerabilites-dependances"

    OSV_API_URL: str = os.getenv("OSV_API_URL", "https://api.osv.dev/v1/query")
    NVD_API_KEY: str | None = os.getenv("NVD_API_KEY")

settings = Settings()
