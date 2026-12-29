from __future__ import annotations

import re
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DocumentCheck, Supplier
from app.security import decrypt_text


def normalized(value: str) -> str:
    return re.sub(r"[^\w]", "", (value or "").strip(), flags=re.UNICODE).casefold()


def domain_from_email(email: str) -> str:
    email = (email or "").strip().lower()
    return email.rsplit("@", 1)[1] if "@" in email else ""


def calculate_risk(
    db: Session,
    *,
    business_id: int,
    supplier: Supplier | None,
    invoice_number: str,
    sender_email: str,
    bank_name: str,
    beneficiary: str,
    payment_account: str,
    workspace_id: int | None = None,
    cross_client_intelligence: bool = False,
) -> tuple[int, str, list[dict]]:
    score = 0
    reasons: list[dict] = []

    def add(points: int, code: str, title: str, detail: str):
        nonlocal score
        score += points
        reasons.append({"code": code, "title": title, "detail": detail, "points": points})

    if supplier is None:
        add(35, "unknown_supplier", "Supplier is not on file", "This supplier is not in the business's saved supplier directory.")
    else:
        if not supplier.is_verified:
            add(20, "supplier_unverified", "Supplier record is not independently verified", "Confirm supplier identity and payment details using a previously trusted contact method.")
        if payment_account:
            saved_account = decrypt_text(supplier.account_ciphertext)
            if saved_account and normalized(payment_account) != normalized(saved_account):
                add(50, "account_mismatch", "Bank account does not match the saved supplier record", "The submitted payment account differs from the encrypted account on file. Do not pay until independently confirmed.")
            elif not saved_account:
                add(15, "no_saved_account", "No reference bank account is saved", "The submitted payment account cannot be compared with a previously recorded account.")
        else:
            add(25, "account_missing", "Payment account could not be checked", "Enter the account number from the invoice to compare it against the supplier record.")

        if bank_name and supplier.bank_name and normalized(bank_name) != normalized(supplier.bank_name):
            add(15, "bank_name_mismatch", "Bank name differs from the supplier record", "The bank name on the payment request does not match the saved supplier details.")
        if beneficiary and supplier.beneficiary_name and normalized(beneficiary) != normalized(supplier.beneficiary_name):
            add(15, "beneficiary_mismatch", "Beneficiary name differs from the supplier record", "The recipient name differs from the saved beneficiary name.")
        incoming_domain = domain_from_email(sender_email)
        saved_domain = domain_from_email(supplier.contact_email)
        if incoming_domain and saved_domain and incoming_domain != saved_domain:
            add(20, "sender_domain_mismatch", "Sender email domain differs", f"The message domain ({incoming_domain}) differs from the supplier contact domain ({saved_domain}).")

    # Workspace-scoped supplier intelligence: detect the same payment account
    # attached to a differently named supplier record elsewhere in this firm's
    # client portfolio. No account value is exposed in the result.
    if payment_account and workspace_id is not None and cross_client_intelligence:
        candidate_suppliers = db.scalars(
            select(Supplier).where(Supplier.workspace_id == workspace_id)
        ).all()
        current_supplier_name = normalized(supplier.name) if supplier else ""
        for candidate in candidate_suppliers:
            if supplier is not None and candidate.id == supplier.id:
                continue
            if not candidate.account_ciphertext:
                continue
            try:
                candidate_account = decrypt_text(candidate.account_ciphertext)
            except Exception:
                continue
            if candidate_account and normalized(candidate_account) == normalized(payment_account):
                if normalized(candidate.name) != current_supplier_name:
                    add(25, "reused_supplier_account", "Payment account is recorded under another supplier", "The same account reference appears on a differently named supplier record within this workspace. This may be legitimate, but confirm the relationship before payment.")
                    break

    if invoice_number.strip():
        duplicate = db.scalar(
            select(DocumentCheck.id).where(
                DocumentCheck.business_id == business_id,
                DocumentCheck.invoice_number == invoice_number.strip(),
            ).limit(1)
        )
        if duplicate:
            add(35, "duplicate_invoice", "Possible duplicate invoice number", "This invoice number has already been checked for this business.")

    score = min(score, 100)
    if score >= 50:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"
    if not reasons:
        reasons.append({"code": "no_rule_triggered", "title": "No configured risk rule was triggered", "detail": "This is not a guarantee that the invoice or payment request is genuine. Complete independent supplier verification before payment.", "points": 0})
    return score, level, reasons
