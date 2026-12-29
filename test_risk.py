import os
os.environ.setdefault("SECRET_KEY", "test-secret-key-long-enough-for-unit-tests")
os.environ.setdefault("ENCRYPTION_KEY", "test-encryption-key-long-enough-for-unit-tests")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import Business, DocumentCheck, Supplier, Workspace
from app.security import encrypt_text
from app.services.risk import calculate_risk


def setup_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def create_supplier(db, account="1234567890", verified=True):
    workspace = Workspace(name="Test Workspace", plan="starter", subscription_status="trialing")
    db.add(workspace)
    db.flush()
    business = Business(workspace_id=workspace.id, name="Test Co", country="Kenya", default_currency="USD")
    db.add(business)
    db.flush()
    supplier = Supplier(
        workspace_id=workspace.id, business_id=business.id, name="Northstar Supplies",
        contact_email="accounts@northstar.example", bank_name="Example Bank",
        beneficiary_name="Northstar Supplies Ltd", account_ciphertext=encrypt_text(account),
        account_last4=account[-4:], is_verified=verified,
    )
    db.add(supplier)
    db.commit()
    return business, supplier


def test_matching_supplier_details_produce_no_mismatch_flags():
    db = setup_db()
    business, supplier = create_supplier(db)
    score, level, reasons = calculate_risk(
        db, business_id=business.id, supplier=supplier, invoice_number="INV-1",
        sender_email="accounts@northstar.example", bank_name="Example Bank",
        beneficiary="Northstar Supplies Ltd", payment_account="1234567890",
    )
    codes = {r["code"] for r in reasons}
    assert "account_mismatch" not in codes
    assert "sender_domain_mismatch" not in codes
    assert level == "low"


def test_changed_account_is_high_risk():
    db = setup_db()
    business, supplier = create_supplier(db)
    score, level, reasons = calculate_risk(
        db, business_id=business.id, supplier=supplier, invoice_number="INV-2",
        sender_email="accounts@northstar.example", bank_name="Example Bank",
        beneficiary="Northstar Supplies Ltd", payment_account="9999999999",
    )
    assert level == "high"
    assert any(reason["code"] == "account_mismatch" for reason in reasons)


def test_duplicate_invoice_is_flagged():
    db = setup_db()
    business, supplier = create_supplier(db)
    db.add(DocumentCheck(
        workspace_id=supplier.workspace_id, business_id=business.id, supplier_id=supplier.id,
        invoice_number="DUP-1", currency="USD", risk_score=0, risk_level="low", risk_reasons=[],
    ))
    db.commit()
    _, _, reasons = calculate_risk(
        db, business_id=business.id, supplier=supplier, invoice_number="DUP-1",
        sender_email="accounts@northstar.example", bank_name="Example Bank",
        beneficiary="Northstar Supplies Ltd", payment_account="1234567890",
    )
    assert any(reason["code"] == "duplicate_invoice" for reason in reasons)



def test_account_comparison_ignores_iban_punctuation():
    db = setup_db()
    business, supplier = create_supplier(db)
    _, _, reasons = calculate_risk(
        db,
        business_id=business.id,
        supplier=supplier,
        invoice_number="",
        sender_email=supplier.contact_email,
        bank_name=supplier.bank_name,
        beneficiary=supplier.beneficiary_name,
        payment_account="1234-5678 90",
    )
    assert not any(reason["code"] == "account_mismatch" for reason in reasons)
