from __future__ import annotations

import re
from collections import defaultdict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Supplier
from app.security import decrypt_text


def normalize_account(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", value or "").upper()


def workspace_supplier_findings(db: Session, workspace_id: int) -> list[dict]:
    """Find reused payment account references inside one workspace only.

    The result deliberately exposes supplier/business labels and last four digits,
    never the full account reference. It does not compare data between customers.
    """
    suppliers = db.scalars(
        select(Supplier).where(Supplier.workspace_id == workspace_id).order_by(Supplier.business_id, Supplier.name)
    ).all()
    grouped: dict[str, list[Supplier]] = defaultdict(list)
    for supplier in suppliers:
        if not supplier.account_ciphertext:
            continue
        try:
            value = normalize_account(decrypt_text(supplier.account_ciphertext))
        except Exception:
            # A decryption failure must not break the whole intelligence dashboard.
            continue
        if len(value) >= 4:
            grouped[value].append(supplier)

    findings: list[dict] = []
    for value, records in grouped.items():
        business_ids = {record.business_id for record in records}
        names = {re.sub(r"\W+", " ", record.name).strip().casefold() for record in records}
        if len(records) < 2 or (len(business_ids) < 2 and len(names) < 2):
            continue
        # Do not surface exact details; only business and supplier names plus masked suffix.
        findings.append({
            "type": "reused_payment_account",
            "severity": "review",
            "last4": value[-4:],
            "records": [
                {"supplier_id": record.id, "supplier_name": record.name, "business_id": record.business_id,
                 "business_name": record.business.name if record.business else "Client business"}
                for record in records
            ],
            "message": "The same account reference is recorded for multiple supplier entries. This can be legitimate (for example, a parent group) but should be checked with each client using a trusted channel.",
        })
    return findings
