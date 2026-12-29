import re
import uuid

from fastapi.testclient import TestClient

from app.main import app


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "CSRF token not rendered"
    return match.group(1)


def test_signup_business_supplier_and_risk_check_flow():
    with TestClient(app) as client:
        email = f"tester-{uuid.uuid4().hex[:8]}@example.com"
        response = client.get("/signup")
        assert response.status_code == 200
        token = _csrf(response.text)
        response = client.post("/signup", data={
            "csrf_token": token,
            "full_name": "Test User",
            "workspace_name": "Test Workspace",
            "email": email,
            "password": "CorrectHorseBattery1",
        }, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/dashboard"

        response = client.get("/businesses")
        token = _csrf(response.text)
        response = client.post("/businesses", data={
            "csrf_token": token, "name": "Test Trading Ltd", "country": "Kenya", "default_currency": "USD",
        }, follow_redirects=False)
        assert response.status_code == 303

        response = client.get("/businesses")
        business_match = re.search(r"/businesses/(\d+)/suppliers", response.text)
        assert business_match
        business_id = int(business_match.group(1))

        response = client.get(f"/businesses/{business_id}/suppliers")
        token = _csrf(response.text)
        response = client.post(f"/businesses/{business_id}/suppliers", data={
            "csrf_token": token,
            "name": "Northstar Supplies",
            "contact_email": "accounts@northstar.example",
            "bank_name": "Example Bank",
            "bank_country": "United Kingdom",
            "currency": "USD",
            "beneficiary_name": "Northstar Supplies Ltd",
            "account_number": "1234567890",
            "independently_verified": "on",
        }, follow_redirects=False)
        assert response.status_code == 303

        response = client.get("/checks/new")
        token = _csrf(response.text)
        supplier_match = re.search(r'<option value="(\d+)">Northstar Supplies', response.text)
        assert supplier_match
        supplier_id = int(supplier_match.group(1))
        response = client.post("/checks/new", data={
            "csrf_token": token,
            "business_id": str(business_id),
            "supplier_id": str(supplier_id),
            "invoice_number": "INV-1001",
            "amount": "1250.50",
            "currency": "USD",
            "sender_email": "accounts@northstar.example",
            "bank_name": "Example Bank",
            "beneficiary": "Northstar Supplies Ltd",
            "payment_account": "1234567890",
        }, follow_redirects=False)
        assert response.status_code == 303
        check_path = response.headers["location"]
        report = client.get(check_path)
        assert report.status_code == 200
        assert "LOW RISK" in report.text
        assert "Bank account does not match" not in report.text

        response = client.get("/checks/new")
        token = _csrf(response.text)
        response = client.post("/checks/new", data={
            "csrf_token": token,
            "business_id": str(business_id),
            "supplier_id": str(supplier_id),
            "invoice_number": "INV-1002",
            "amount": "1250.50",
            "currency": "USD",
            "sender_email": "accounts@northstar.example",
            "bank_name": "Example Bank",
            "beneficiary": "Northstar Supplies Ltd",
            "payment_account": "9999999999",
        }, follow_redirects=False)
        assert response.status_code == 303
        report = client.get(response.headers["location"])
        assert report.status_code == 200
        assert "HIGH RISK" in report.text
        assert "Bank account does not match" in report.text

        # An uploaded text invoice is parsed in memory; only its summary/hash are retained.
        response = client.get("/checks/new")
        token = _csrf(response.text)
        invoice_text = (
            "Northstar Supplies\nInvoice Number: INV-1003\nTotal Due: USD 875.25\n"
            "accounts@northstar.example\nBank Name: Example Bank\nAccount Number: 1234567890"
        )
        response = client.post("/checks/new", data={
            "csrf_token": token, "business_id": str(business_id), "supplier_id": str(supplier_id),
            "currency": "USD",
        }, files={"document": ("invoice.txt", invoice_text, "text/plain")}, follow_redirects=False)
        assert response.status_code == 303
        uploaded_report = client.get(response.headers["location"])
        assert uploaded_report.status_code == 200
        assert "INV-1003" in uploaded_report.text
        assert "875.25" in uploaded_report.text

        # A verification outcome requires explicit confirmation of independent contact.
        check_id = int(response.headers["location"].rsplit("/", 1)[-1])
        token = _csrf(uploaded_report.text)
        response = client.post(f"/checks/{check_id}/status", data={
            "csrf_token": token, "action": "verified",
        }, follow_redirects=False)
        assert response.status_code == 303
        assert "Confirm" in response.headers["location"]
        uploaded_report = client.get(f"/checks/{check_id}")
        token = _csrf(uploaded_report.text)
        response = client.post(f"/checks/{check_id}/status", data={
            "csrf_token": token, "action": "verified", "confirmed_contact": "on",
        }, follow_redirects=False)
        assert response.status_code == 303
        assert "Workflow+updated" in response.headers["location"]

        exported = client.get(f"/reports/{business_id}.csv")
        assert exported.status_code == 200
        assert "INV-1001" in exported.text
        assert "INV-1003" in exported.text
        assert "1234567890" not in exported.text

        # Owner can invite a teammate with a single-use, expiring link.
        response = client.get("/team")
        assert response.status_code == 200
        token = _csrf(response.text)
        invited_email = f"colleague-{uuid.uuid4().hex[:8]}@example.com"
        invitation_page = client.post("/team/invite", data={
            "csrf_token": token, "email": invited_email,
        })
        assert invitation_page.status_code == 200
        link_match = re.search(r'value="http://127\.0\.0\.1:8000/invite/([A-Za-z0-9_-]+)"', invitation_page.text)
        if not link_match:
            link_match = re.search(r'value="[^"]*/invite/([A-Za-z0-9_-]+)"', invitation_page.text)
        assert link_match, "Invitation URL is not shown to the owner"
        invite_token = link_match.group(1)

        with TestClient(app) as teammate_client:
            accept_page = teammate_client.get(f"/invite/{invite_token}")
            assert accept_page.status_code == 200
            invite_csrf = _csrf(accept_page.text)
            accepted = teammate_client.post(f"/invite/{invite_token}", data={
                "csrf_token": invite_csrf, "full_name": "Finance Teammate", "password": "AnotherStrongPass123",
            }, follow_redirects=False)
            assert accepted.status_code == 303
            assert accepted.headers["location"] == "/dashboard"
            assert teammate_client.get("/dashboard").status_code == 200
            assert teammate_client.get("/team").status_code == 403

        # The invitation token is one-time use.
        with TestClient(app) as replay_client:
            replay = replay_client.get(f"/invite/{invite_token}")
            assert replay.status_code == 404

        # A separate workspace cannot access another workspace's business records.
        with TestClient(app) as other_workspace:
            page = other_workspace.get("/signup")
            other_csrf = _csrf(page.text)
            other_email = f"outsider-{uuid.uuid4().hex[:8]}@example.com"
            created = other_workspace.post("/signup", data={
                "csrf_token": other_csrf, "full_name": "Outside User", "workspace_name": "Separate Workspace",
                "email": other_email, "password": "StrongPasswordOutsider1",
            }, follow_redirects=False)
            assert created.status_code == 303
            hidden_business = other_workspace.get(f"/businesses/{business_id}/suppliers")
            assert hidden_business.status_code == 404
            assert "Content-Security-Policy" in hidden_business.headers



def test_supplier_edit_updates_encrypted_reference_and_normalizes_iban_formatting():
    with TestClient(app) as client:
        email = f"supplier-edit-{uuid.uuid4().hex[:8]}@example.com"
        signup = client.get("/signup")
        created = client.post("/signup", data={
            "csrf_token": _csrf(signup.text), "full_name": "Supplier Owner",
            "workspace_name": "Supplier Edit Workspace", "email": email,
            "password": "StrongPasswordSupplier1",
        }, follow_redirects=False)
        assert created.status_code == 303

        page = client.get("/businesses")
        response = client.post("/businesses", data={
            "csrf_token": _csrf(page.text), "name": "Currency Test Ltd",
            "country": "Kenya", "default_currency": "KES",
        }, follow_redirects=False)
        assert response.status_code == 303
        page = client.get("/businesses")
        business_id = int(re.search(r"/businesses/(\d+)/suppliers", page.text).group(1))

        page = client.get(f"/businesses/{business_id}/suppliers")
        response = client.post(f"/businesses/{business_id}/suppliers", data={
            "csrf_token": _csrf(page.text), "name": "Example Vendor",
            "contact_email": "payments@example-vendor.test", "bank_name": "Example Bank",
            "bank_country": "Kenya", "currency": "KES", "beneficiary_name": "Example Vendor Ltd",
            "account_number": "1234567890", "independently_verified": "on",
        }, follow_redirects=False)
        assert response.status_code == 303

        page = client.get(f"/businesses/{business_id}/suppliers")
        supplier_id = int(re.search(r"/suppliers/(\d+)/edit", page.text).group(1))
        edit_page = client.get(f"/businesses/{business_id}/suppliers/{supplier_id}/edit")
        assert edit_page.status_code == 200
        assert "•••• 7890" in edit_page.text
        assert "1234567890" not in edit_page.text

        saved = client.post(f"/businesses/{business_id}/suppliers/{supplier_id}/edit", data={
            "csrf_token": _csrf(edit_page.text), "name": "Example Vendor",
            "contact_email": "payments@example-vendor.test", "bank_name": "Example Bank",
            "bank_country": "Kenya", "currency": "KES", "beneficiary_name": "Example Vendor Ltd",
            "account_number": "1234-5678-90", "independently_verified": "on",
        }, follow_redirects=False)
        assert saved.status_code == 303

        page = client.get("/checks/new")
        check = client.post("/checks/new", data={
            "csrf_token": _csrf(page.text), "business_id": str(business_id),
            "supplier_id": str(supplier_id), "invoice_number": "KES-INV-1",
            "amount": "0", "currency": "KES", "sender_email": "payments@example-vendor.test",
            "bank_name": "Example Bank", "beneficiary": "Example Vendor Ltd",
            "payment_account": "1234 5678 90",
        }, follow_redirects=False)
        assert check.status_code == 303
        report = client.get(check.headers["location"])
        assert report.status_code == 200
        assert "Bank account does not match" not in report.text
        assert "KES 0.00" in report.text
        assert "HIGH RISK" not in report.text
