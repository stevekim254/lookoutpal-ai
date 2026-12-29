import re
import sys
import uuid
from dataclasses import replace
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import select

from app import main
from app.database import SessionLocal
from app.models import User, Workspace


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "CSRF token not rendered"
    return match.group(1)


def test_signed_stripe_subscription_update_sets_plan_and_status(monkeypatch):
    with TestClient(main.app) as client:
        email = f"stripe-test-{uuid.uuid4().hex[:8]}@example.com"
        page = client.get("/signup")
        response = client.post("/signup", data={
            "csrf_token": _csrf(page.text),
            "full_name": "Billing Owner",
            "workspace_name": "Billing Test Workspace",
            "email": email,
            "password": "StrongPasswordBilling1",
        }, follow_redirects=False)
        assert response.status_code == 303

        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email == email))
            workspace = db.get(Workspace, user.workspace_id)
            workspace.stripe_customer_id = "cus_vendorshield_test"
            db.commit()
            workspace_id = workspace.id

        event = {
            "type": "customer.subscription.updated",
            "data": {"object": {
                "id": "sub_vendorshield_test",
                "customer": "cus_vendorshield_test",
                "status": "active",
                "items": {"data": [{"price": {"id": "price_business_test"}}]},
                "metadata": {"plan": "business", "workspace_id": str(workspace_id)},
            }},
        }

        class FakeWebhook:
            @staticmethod
            def construct_event(payload, signature, secret):
                assert payload == b"{}"
                assert signature == "mock-signature"
                assert secret == "whsec_mock"
                return event

        monkeypatch.setitem(sys.modules, "stripe", SimpleNamespace(Webhook=FakeWebhook))
        monkeypatch.setattr(main, "settings", replace(
            main.settings,
            stripe_webhook_secret="whsec_mock",
            stripe_price_business="price_business_test",
        ))

        response = client.post("/webhooks/stripe", content=b"{}", headers={
            "stripe-signature": "mock-signature",
            "content-type": "application/json",
        })
        assert response.status_code == 200
        assert response.json() == {"received": True}

        with SessionLocal() as db:
            updated = db.get(Workspace, workspace_id)
            assert updated.plan == "business"
            assert updated.subscription_status == "active"
            assert updated.stripe_subscription_id == "sub_vendorshield_test"
