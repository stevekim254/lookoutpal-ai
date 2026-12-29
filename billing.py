from __future__ import annotations

from datetime import datetime, timezone
from app.config import settings
from app.models import Workspace

PLAN_LIMITS = {
    "starter": {"businesses": 1, "users": 3, "checks": 100, "label": "Starter", "price": 19},
    "business": {"businesses": 1, "users": 10, "checks": 500, "label": "Business", "price": 49},
    "agency": {"businesses": 10, "users": 20, "checks": 2000, "label": "Accounting / Agency", "price": 99},
    "enterprise": {"businesses": 1000, "users": 1000, "checks": 100000, "label": "Enterprise", "price": None},
}


def is_access_active(workspace: Workspace) -> bool:
    if workspace.subscription_status in {"active", "trialing"}:
        if workspace.subscription_status == "trialing" and workspace.trial_ends_at:
            expires = workspace.trial_ends_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            return expires > datetime.now(timezone.utc)
        return True
    return False


def stripe_ready(plan: str) -> bool:
    return bool(settings.stripe_secret_key and settings.stripe_webhook_secret and settings.stripe_prices.get(plan))
