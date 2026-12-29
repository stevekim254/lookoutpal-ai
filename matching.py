from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import DeliveryReceipt, PurchaseOrder


def evaluate_invoice_match(
    db: Session,
    *,
    workspace_id: int,
    business_id: int,
    supplier_id: int | None,
    invoice_amount: float | None,
    invoice_currency: str,
    purchase_order_id: int | None = None,
    delivery_receipt_id: int | None = None,
) -> dict | None:
    """Compare an invoice with recorded PO/receipt amounts and supplier links.

    This is a record comparison, not proof of delivery, quality or quantity.
    Amount tolerance is the greater of one currency unit or one percent.
    """
    if not purchase_order_id and not delivery_receipt_id:
        return None

    findings: list[dict[str, str]] = []
    status = "matched"
    po: PurchaseOrder | None = None
    receipt: DeliveryReceipt | None = None
    difference: float | None = None

    if purchase_order_id:
        po = db.get(PurchaseOrder, purchase_order_id)
        if not po or po.workspace_id != workspace_id or po.business_id != business_id:
            raise ValueError("Selected purchase order does not belong to this client business.")
        if supplier_id and po.supplier_id != supplier_id:
            findings.append({"code": "supplier_mismatch", "title": "Purchase order supplier differs", "detail": "The selected purchase order belongs to a different supplier record."})
            status = "mismatch"
        if po.status != "open":
            findings.append({"code": "purchase_order_not_open", "title": "Purchase order is not open", "detail": "Review the PO status before associating this invoice."})
            if status != "mismatch":
                status = "review"
        if po.currency != invoice_currency:
            findings.append({"code": "currency_mismatch", "title": "Invoice and PO currencies differ", "detail": f"Invoice is {invoice_currency}; PO is {po.currency}."})
            status = "mismatch"
        if invoice_amount is None:
            findings.append({"code": "invoice_amount_missing", "title": "Invoice amount is missing", "detail": "Enter the invoice amount to compare it to the PO."})
            if status != "mismatch":
                status = "review"
        elif po.currency == invoice_currency:
            difference = round(invoice_amount - po.amount, 2)
            tolerance = max(1.0, abs(po.amount) * 0.01)
            if abs(difference) > tolerance:
                findings.append({"code": "po_amount_difference", "title": "Invoice amount differs from purchase order", "detail": f"Invoice differs from the PO by {difference:.2f} {invoice_currency}."})
                status = "mismatch"

    if delivery_receipt_id:
        receipt = db.get(DeliveryReceipt, delivery_receipt_id)
        if not receipt or receipt.workspace_id != workspace_id or receipt.business_id != business_id:
            raise ValueError("Selected delivery receipt does not belong to this client business.")
        related_po = db.get(PurchaseOrder, receipt.purchase_order_id)
        if not related_po or related_po.workspace_id != workspace_id or related_po.business_id != business_id:
            findings.append({"code": "receipt_po_missing", "title": "Delivery receipt has no valid purchase order", "detail": "Check the receipt's procurement record before relying on this match."})
            status = "mismatch"
        else:
            if po and receipt.purchase_order_id != po.id:
                findings.append({"code": "receipt_po_mismatch", "title": "Delivery receipt belongs to another PO", "detail": "Select a receipt linked to the chosen purchase order."})
                status = "mismatch"
            if not po:
                po = related_po
            if supplier_id and related_po.supplier_id != supplier_id:
                findings.append({"code": "receipt_supplier_mismatch", "title": "Delivery receipt belongs to a different supplier", "detail": "The receipt's purchase order is linked to a different supplier record."})
                status = "mismatch"
            if related_po.currency != invoice_currency:
                findings.append({"code": "po_currency_mismatch", "title": "Invoice and receipt purchase order currencies differ", "detail": f"Invoice is {invoice_currency}; PO is {related_po.currency}."})
                status = "mismatch"
        if receipt.currency != invoice_currency:
            findings.append({"code": "receipt_currency_mismatch", "title": "Receipt and invoice currencies differ", "detail": f"Receipt is {receipt.currency}; invoice is {invoice_currency}."})
            status = "mismatch"
        elif invoice_amount is not None:
            received_difference = round(invoice_amount - receipt.received_amount, 2)
            tolerance = max(1.0, abs(receipt.received_amount) * 0.01)
            if abs(received_difference) > tolerance:
                findings.append({"code": "delivery_amount_difference", "title": "Invoice differs from recorded delivery value", "detail": f"Invoice differs from the receipt value by {received_difference:.2f} {invoice_currency}. Confirm partial deliveries and receiving records."})
                if status != "mismatch":
                    status = "review"

    if not findings:
        findings.append({"code": "matched", "title": "Invoice matched to procurement records", "detail": "Selected supplier, purchase-order and delivery values are within the configured 1% or 1.00 currency-unit tolerance."})
    return {
        "purchase_order_id": po.id if po else None,
        "delivery_receipt_id": receipt.id if receipt else None,
        "match_status": status,
        "findings": findings,
        "amount_difference": difference,
    }
