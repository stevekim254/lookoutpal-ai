from __future__ import annotations

import os
from dataclasses import dataclass

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "development").lower()
    secret_key: str = os.getenv("SECRET_KEY", "")
    encryption_key: str = os.getenv("ENCRYPTION_KEY", "")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./vendorshield.db")
    cookie_secure: bool = _bool("COOKIE_SECURE", os.getenv("APP_ENV", "development").lower() == "production")
    app_base_url: str = os.getenv("APP_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    enable_ai_analysis: bool = _bool("ENABLE_AI_ANALYSIS", False)
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-6-luna")
    stripe_secret_key: str = os.getenv("STRIPE_SECRET_KEY", "")
    stripe_webhook_secret: str = os.getenv("STRIPE_WEBHOOK_SECRET", "")
    stripe_price_starter: str = os.getenv("STRIPE_PRICE_STARTER", "")
    stripe_price_business: str = os.getenv("STRIPE_PRICE_BUSINESS", "")
    stripe_price_agency: str = os.getenv("STRIPE_PRICE_AGENCY", "")
    max_upload_bytes: int = 10 * 1024 * 1024

    @property
    def stripe_prices(self) -> dict[str, str]:
        return {
            "starter": self.stripe_price_starter,
            "business": self.stripe_price_business,
            "agency": self.stripe_price_agency,
        }

    @property
    def production(self) -> bool:
        return self.app_env == "production"


settings = Settings()
