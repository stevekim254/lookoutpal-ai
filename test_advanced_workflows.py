from __future__ import annotations

import io
import json
import re
import uuid
import zipfile

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import (
    Business, BusinessClientProfile, CountryVerificationRecord, FraudIncident,
    InvoiceMatch, Supplier, SupplierChangeRequest, Workspace, WorkspaceProfile,
)
from app.security import decrypt_text


def csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "Missing CSRF token"
    return match.group(1)


def signup(client: TestClient, account_type: str = "business") -> str:
    page = client.get("/signup")
    email = f"advanced-{uuid.uuid4().hex[:10]}@example.com"
    response = client.post("/signup", data={
        "csrf_token": csrf(page.text),
        "full_name": "Advanced Test User",
        "workspace_name": f"Workspace {uuid.uuid4().hex[:5]}",
        "account_type": account_type,
        "email": email,
        "password": "StrongPasswordAdvanced123",
    }, follow_redirects=False)
    assert response.status_code == 303
    return email


def create_business(client: TestClient, name: str = "Client One Ltd", country: str = "Kenya") -> int:
    page = client.get("/businesses")
    response = client.post("/businesses", data={
        "csrf_token": csrf(page.text), "name": name, "country": country,
        "default_currency": "KES", "client_code": "CL-001",
        "client_contact_email": "client@example.com", "engagement_reference": "ENG-2026-01",
    }, follow_redirects=False)
    assert response.status_code == 303
    match = re.search(r"/businesses/(\d+)/suppliers", client.get("/businesses").text)
    assert match
    return int(match.group(1))


def create_supplier(client: TestClient, business_id: int, name: str = "Northstar Supplies", account: str = "123456789012") -> int:
    page = client.get(f"/businesses/{business_id}/suppliers")
    response = client.post(f"/businesses/{business_id}/suppliers", data={
        "csrf_token": csrf(page.text), "name": name,
        "contact_email": f"accounts@{name.split()[0].lower()}.example",
        "contact_phone": "+254700000001", "bank_name": "Example Bank",
        "bank_country": "Kenya", "currency": "KES", "beneficiary_name": name,
        "account_number": account, "independently_verified": "on",
    }, follow_redirects=False)
    assert response.status_code == 303
    with SessionLocal() as db:
        supplier = db.scalar(select(Supplier).where(Supplier.business_id == business_id, Supplier.name == name))
        assert supplier
        return supplier.id


def test_accountant_portfolio_and_three_way_invoice_matching():
    with TestClient(app) as client:
        signup(client, "accountant")
        business_id = create_business(client, "Acme Client Ltd", "Kenya")
        supplier_id = create_supplier(client, business_id)

        portfolio = client.get("/portfolio")
        assert portfolio.status_code == 200
        assert "Client register" in portfolio.text
        assert "Acme Client Ltd" in portfolio.text
        assert "ENG-2026-01" in portfolio.text

        procurement = client.get(f"/businesses/{business_id}/procurement")
        po = client.post(f"/businesses/{business_id}/purchase-orders", data={
            "csrf_token": csrf(procurement.text), "po_number": "PO-2026-77",
            "supplier_id": str(supplier_id), "description": "Office equipment",
            "amount": "1000.00", "currency": "KES",
        }, follow_redirects=False)
        assert po.status_code == 303
        procurement = client.get(f"/businesses/{business_id}/procurement")
        assert "PO-2026-77" in procurement.text
        with SessionLocal() as db:
            from app.models import PurchaseOrder
            purchase_order = db.scalar(select(PurchaseOrder).where(PurchaseOrder.business_id == business_id))
            assert purchase_order
            purchase_order_id = purchase_order.id

        receipt = client.post(f"/businesses/{business_id}/purchase-orders/{purchase_order_id}/receipts", data={
            "csrf_token": csrf(procurement.text), "receipt_reference": "GRN-0099",
            "received_amount": "1000.00", "currency": "KES", "notes": "Signed delivery note",
        }, follow_redirects=False)
        assert receipt.status_code == 303

        page = client.get(f"/checks/new?business_id={business_id}")
        assert f'value="{purchase_order_id}"' in page.text
        with SessionLocal() as db:
            from app.models import DeliveryReceipt
            receipt_record = db.scalar(select(DeliveryReceipt).where(DeliveryReceipt.business_id == business_id))
            assert receipt_record
            receipt_id = receipt_record.id

        created = client.post("/checks/new", data={
            "csrf_token": csrf(page.text), "business_id": str(business_id),
            "supplier_id": str(supplier_id), "invoice_number": "INV-3WAY-100",
            "amount": "1000.00", "currency": "KES",
            "sender_email": "accounts@northstar.example", "bank_name": "Example Bank",
            "beneficiary": "Northstar Supplies", "payment_account": "123456789012",
            "purchase_order_id": str(purchase_order_id), "delivery_receipt_id": str(receipt_id),
        }, follow_redirects=False)
        assert created.status_code == 303
        report = client.get(created.headers["location"])
        assert report.status_code == 200
        assert "Invoice-to-delivery match" in report.text
        assert "MATCHED" in report.text
        assert "Country-aware account assessment" in report.text
        assert "manual required" in report.text.lower()

        with SessionLocal() as db:
            match = db.scalar(select(InvoiceMatch).where(InvoiceMatch.business_id == business_id))
            country_record = db.scalar(select(CountryVerificationRecord).where(CountryVerificationRecord.business_id == business_id))
            profile = db.scalar(select(WorkspaceProfile))
            client_profile = db.scalar(select(BusinessClientProfile).where(BusinessClientProfile.business_id == business_id))
            assert match and match.match_status == "matched"
            assert country_record and country_record.country_code == "KE"
            assert profile and profile.account_type == "accountant"
            assert client_profile and client_profile.client_code == "CL-001"

        # A material procurement mismatch must influence the overall risk result,
        # not merely appear as an advisory panel.
        mismatch_page = client.get(f"/checks/new?business_id={business_id}")
        mismatch = client.post("/checks/new", data={
            "csrf_token": csrf(mismatch_page.text), "business_id": str(business_id),
            "supplier_id": str(supplier_id), "invoice_number": "INV-3WAY-101",
            "amount": "1500.00", "currency": "KES",
            "sender_email": "accounts@northstar.example", "bank_name": "Example Bank",
            "beneficiary": "Northstar Supplies", "payment_account": "123456789012",
            "purchase_order_id": str(purchase_order_id), "delivery_receipt_id": str(receipt_id),
        }, follow_redirects=False)
        mismatch_report = client.get(mismatch.headers["location"])
        assert "HIGH RISK" in mismatch_report.text
        assert "Invoice does not fully match procurement records" in mismatch_report.text

        country_page = client.get("/country-verification")
        assert country_page.status_code == 200
        assert "Kenya" in country_page.text
        assert "not connected" in country_page.text


def test_secure_supplier_change_room_requires_supplier_submission_and_callback():
    with TestClient(app) as owner:
        signup(owner)
        business_id = create_business(owner, "Callback Client Ltd")
        supplier_id = create_supplier(owner, business_id, account="111122223333")

        change_page = owner.get(f"/businesses/{business_id}/suppliers/{supplier_id}/change-requests")
        created = owner.post(f"/businesses/{business_id}/suppliers/{supplier_id}/change-requests", data={
            "csrf_token": csrf(change_page.text), "supplier_message": "Please submit your updated bank details.",
        }, follow_redirects=False)
        assert created.status_code == 303
        change_page = owner.get(created.headers["location"])
        link_match = re.search(r'value="[^"]*/supplier-change/([A-Za-z0-9_-]+)"', change_page.text)
        assert link_match, change_page.text
        token = link_match.group(1)

        with SessionLocal() as db:
            original = db.get(Supplier, supplier_id)
            assert original and decrypt_text(original.account_ciphertext) == "111122223333"
            change = db.scalar(select(SupplierChangeRequest).where(SupplierChangeRequest.supplier_id == supplier_id))
            assert change and change.status == "awaiting_supplier"
            assert change.requested_account_ciphertext == ""

        with TestClient(app) as supplier_client:
            public_page = supplier_client.get(f"/supplier-change/{token}")
            assert public_page.status_code == 200
            public_csrf = csrf(public_page.text)
            submitted = supplier_client.post(f"/supplier-change/{token}", data={
                "csrf_token": public_csrf, "bank_name": "New Example Bank",
                "bank_country": "Kenya", "currency": "KES", "beneficiary_name": "Northstar Supplies",
                "account_number": "444455556666", "confirm_supplier_identity": "on",
            })
            assert submitted.status_code == 200
            assert "Submission received" in submitted.text
            replay = supplier_client.post(f"/supplier-change/{token}", data={
                "csrf_token": public_csrf, "bank_name": "New Example Bank",
                "bank_country": "Kenya", "currency": "KES", "beneficiary_name": "Northstar Supplies",
                "account_number": "444455556666", "confirm_supplier_identity": "on",
            })
            assert replay.status_code == 409

        review_page = owner.get(f"/businesses/{business_id}/suppliers/{supplier_id}/change-requests")
        with SessionLocal() as db:
            change = db.scalar(select(SupplierChangeRequest).where(SupplierChangeRequest.supplier_id == supplier_id))
            change_id = change.id
        # Approval without a recorded callback is rejected and leaves the reference unchanged.
        incomplete = owner.post(f"/supplier-change-requests/{change_id}/review", data={
            "csrf_token": csrf(review_page.text), "action": "approve", "callback_method": "known_phone",
            "callback_evidence": "", "confirmed_callback": "on",
        }, follow_redirects=False)
        assert incomplete.status_code == 303
        with SessionLocal() as db:
            supplier = db.get(Supplier, supplier_id)
            assert supplier and decrypt_text(supplier.account_ciphertext) == "111122223333"

        review_page = owner.get(f"/businesses/{business_id}/suppliers/{supplier_id}/change-requests")
        approved = owner.post(f"/supplier-change-requests/{change_id}/review", data={
            "csrf_token": csrf(review_page.text), "action": "approve", "callback_method": "known_phone",
            "callback_evidence": "Called known supplier phone and confirmed beneficiary and new account.",
            "confirmed_callback": "on",
        }, follow_redirects=False)
        assert approved.status_code == 303
        with SessionLocal() as db:
            supplier = db.get(Supplier, supplier_id)
            change = db.get(SupplierChangeRequest, change_id)
            assert supplier and decrypt_text(supplier.account_ciphertext) == "444455556666"
            assert supplier.is_verified is True
            assert change and change.status == "approved"
            assert change.callback_method == "known_phone"


def test_same_workspace_vendor_intelligence_is_opt_in_and_masked():
    with TestClient(app) as client:
        signup(client, "accountant")
        first_business = create_business(client, "First Client Ltd")
        first_supplier = create_supplier(client, first_business, "Atlas Traders", "555566667777")
        # Expand the workspace to the Agency plan for this multi-client test.
        with SessionLocal() as db:
            workspace = db.scalar(select(Workspace))
            assert workspace
            workspace.plan = "agency"
            db.commit()
        second_business = create_business(client, "Second Client Ltd")
        second_supplier = create_supplier(client, second_business, "Beacon Logistics", "5555-6666-7777")

        disabled = client.get("/intelligence")
        assert disabled.status_code == 200
        assert "currently disabled" in disabled.text
        page = client.post("/intelligence/settings", data={
            "csrf_token": csrf(disabled.text), "enabled": "on",
        }, follow_redirects=False)
        assert page.status_code == 303
        enabled = client.get("/intelligence")
        assert "Atlas Traders" in enabled.text
        assert "Beacon Logistics" in enabled.text
        assert "•••• 7777" in enabled.text
        assert "555566667777" not in enabled.text

        # A separate workspace must never be included in this firm's intelligence.
        with TestClient(app) as other:
            signup(other, "accountant")
            outsider_business = create_business(other, "Outside Client Ltd")
            create_supplier(other, outsider_business, "Outside Supplier", "555566667777")
        refreshed = client.get("/intelligence")
        assert "Outside Supplier" not in refreshed.text


def test_incident_response_timeline_and_evidence_export():
    with TestClient(app) as client:
        signup(client)
        business_id = create_business(client, "Incident Client Ltd")
        page = client.get("/incidents")
        created = client.post("/incidents", data={
            "csrf_token": csrf(page.text), "business_id": str(business_id),
            "title": "Unexpected supplier payment instruction",
            "incident_type": "invoice_redirection", "severity": "critical",
            "amount": "4200.50", "currency": "KES", "payment_provider": "Example Bank",
            "transaction_reference": "TX-987", "description": "Payment may have been sent to an unverified account.",
        }, follow_redirects=False)
        assert created.status_code == 303
        incident_path = created.headers["location"]
        detail = client.get(incident_path)
        assert detail.status_code == 200
        incident_id = int(incident_path.rsplit("/", 1)[-1])
        action = client.post(f"/incidents/{incident_id}/actions", data={
            "csrf_token": csrf(detail.text), "action_type": "recall_requested",
            "note": "Called the bank fraud desk and requested an urgent recall.",
        }, follow_redirects=False)
        assert action.status_code == 303
        detail = client.get(incident_path)
        assert "recall requested" in detail.text.lower()

        evidence = client.get(f"/incidents/{incident_id}/evidence.zip")
        assert evidence.status_code == 200
        assert evidence.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(evidence.content)) as archive:
            assert set(archive.namelist()) == {"incident.json", "readme.txt"}
            payload = json.loads(archive.read("incident.json"))
            assert payload["incident"]["transaction_reference"] == "TX-987"
            assert payload["timeline"][-1]["action_type"] == "recall_requested"
            assert "Original uploaded documents are not retained" in payload["export_note"]

        listing = client.get("/incidents")
        assert "Unexpected supplier payment instruction" in listing.text


def test_country_format_checks_do_not_claim_bank_ownership():
    from app.services.country_verification import assess_account_format

    kenya = assess_account_format("Kenya", "12345678")
    assert kenya["format_status"] == "manual_required"
    assert kenya["provider_status"] == "not_connected"
    assert "cannot validate" in kenya["message"] or "Confirm ownership" in kenya["message"]

    us = assess_account_format("United States", "123456789012")
    assert us["format_status"] == "manual_required"
    assert us["method"] == "us_bank_provider_or_callback"
    assert "ownership" in us["message"].lower()

    gb_valid = assess_account_format("United Kingdom", "GB82 WEST 1234 5698 7654 32")
    assert gb_valid["format_status"] == "format_valid"
    assert "not been verified" in gb_valid["message"]
