from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import logging
import math
import re
import secrets
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload
from starlette.middleware.sessions import SessionMiddleware
from starlette.templating import Jinja2Templates

from app.config import settings
from app.database import Base, engine, get_db
from app.models import (
    AuditEvent, Business, BusinessClientProfile, CountryVerificationRecord, DeliveryReceipt,
    DocumentCheck, FraudIncident, IncidentAction, Invitation, InvoiceMatch, PaymentApproval,
    PurchaseOrder, Supplier, SupplierChangeRequest, User, Workspace, WorkspaceProfile, utcnow,
)
from app.security import csrf_token, decrypt_text, encrypt_text, hash_password, verify_csrf, verify_password
from app.services.billing import PLAN_LIMITS, is_access_active, stripe_ready
from app.services.extract import analyze_document
from app.services.risk import calculate_risk
from app.services.matching import evaluate_invoice_match
from app.services.country_verification import assess_account_format, country_code
from app.services.intelligence import workspace_supplier_findings

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("vendorshield")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.production:
        if len(settings.secret_key) < 32 or len(settings.encryption_key) < 32:
            raise RuntimeError("Production requires SECRET_KEY and ENCRYPTION_KEY values of at least 32 characters each.")
        if settings.secret_key == settings.encryption_key:
            raise RuntimeError("SECRET_KEY and ENCRYPTION_KEY must be different values.")
        if not settings.cookie_secure:
            raise RuntimeError("COOKIE_SECURE must be true in production.")
        if not settings.app_base_url.startswith("https://"):
            raise RuntimeError("APP_BASE_URL must use HTTPS in production.")
        if not settings.database_url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
            raise RuntimeError("Production must use PostgreSQL; configure Railway's DATABASE_URL reference.")
    # Railway Postgres can take a short time to become ready during the first deployment.
    last_error: Exception | None = None
    for attempt in range(5):
        try:
            Base.metadata.create_all(bind=engine)
            last_error = None
            break
        except Exception as exc:  # startup retry for database readiness
            last_error = exc
            logger.exception("Database initialization attempt %s failed", attempt + 1)
            import time
            time.sleep(2)
    if last_error:
        raise last_error
    yield


app = FastAPI(title="VendorShield AI", description="Supplier and invoice payment-risk checks for small businesses.", lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key or "local-development-secret-change-before-deploying",
    session_cookie="vendorshield_session",
    max_age=60 * 60 * 12,
    same_site="lax",
    https_only=settings.cookie_secure,
)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:")
    if settings.production:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


def _render(request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200):
    data = {"request": request, "csrf": csrf_token(request.session), "user": None, "workspace": None}
    if context:
        data.update(context)
    return templates.TemplateResponse(request, name, data, status_code=status_code)


def _current_user(request: Request, db: Session) -> User | None:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    user = db.get(User, int(user_id))
    if user is None:
        request.session.clear()
        return None
    return user



def _owned_business(db: Session, business_id: int, workspace_id: int) -> Business | None:
    return db.scalar(select(Business).where(Business.id == business_id, Business.workspace_id == workspace_id))


def _owned_check(db: Session, check_id: int, workspace_id: int) -> DocumentCheck | None:
    return db.scalar(
        select(DocumentCheck)
        .options(joinedload(DocumentCheck.supplier), joinedload(DocumentCheck.business))
        .where(DocumentCheck.id == check_id, DocumentCheck.workspace_id == workspace_id)
    )


def _audit(
    db: Session,
    workspace_id: int,
    user_id: int | None,
    event_type: str,
    description: str,
    business_id: int | None = None,
    metadata: dict | None = None,
) -> None:
    db.add(AuditEvent(
        workspace_id=workspace_id,
        business_id=business_id,
        actor_user_id=user_id,
        event_type=event_type,
        description=description[:500],
        metadata_json=metadata or {},
    ))


def _form_csrf_ok(request: Request, form: Any) -> bool:
    return verify_csrf(request.session, str(form.get("csrf_token", "")))


def _clean_account(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", value or "").upper()


def _valid_currency(value: str) -> bool:
    return len(value) == 3 and value.isascii() and value.isalpha()


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _account_fingerprint(account: str) -> str:
    if not account:
        return ""
    key = (settings.secret_key or "local-development-secret-change-before-deploying").encode("utf-8")
    return hmac.new(key, _clean_account(account).encode("utf-8"), hashlib.sha256).hexdigest()


def _workspace_context(user: User, db: Session | None = None) -> dict:
    context = {"user": user, "workspace": user.workspace, "plan_limits": PLAN_LIMITS.get(user.workspace.plan, PLAN_LIMITS["starter"])}
    if db is not None:
        context["workspace_profile"] = db.scalar(select(WorkspaceProfile).where(WorkspaceProfile.workspace_id == user.workspace_id))
    return context


def _can_write(workspace: Workspace) -> bool:
    return is_access_active(workspace)


def _access_error(request: Request, user: User):
    return _render(request, "billing.html", {
        **_workspace_context(user),
        "message": "Your trial or subscription is inactive. Choose a plan to continue creating new records.",
        "billing_configured": {p: stripe_ready(p) for p in ("starter", "business", "agency")},
    }, status_code=402)


@app.get("/health")
def health():
    return {"status": "ok", "service": "vendorshield-ai"}


@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return _render(request, "landing.html", {"user": None})


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request):
    return _render(request, "auth.html", {"mode": "signup", "error": ""})


@app.post("/signup")
async def signup(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired. Reload the page and try again.")
    full_name = str(form.get("full_name", "")).strip()[:120]
    email = str(form.get("email", "")).strip().lower()
    workspace_name = str(form.get("workspace_name", "")).strip()[:160] or f"{full_name}'s workspace"
    password = str(form.get("password", ""))
    account_type = str(form.get("account_type", "business")).strip().lower()
    if account_type not in {"business", "accountant"}:
        account_type = "business"
    if not full_name or not email or "@" not in email or len(email) > 254:
        return _render(request, "auth.html", {"mode": "signup", "error": "Enter your name and a valid email address."}, 400)
    if len(password) < 10 or len(password) > 128:
        return _render(request, "auth.html", {"mode": "signup", "error": "Choose a password between 10 and 128 characters."}, 400)
    if db.scalar(select(User.id).where(User.email == email)):
        return _render(request, "auth.html", {"mode": "signup", "error": "An account already exists for this email. Sign in instead."}, 409)
    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        return _render(request, "auth.html", {"mode": "signup", "error": str(exc)}, 400)
    workspace = Workspace(
        name=workspace_name,
        plan="starter",
        subscription_status="trialing",
        trial_ends_at=utcnow() + timedelta(days=14),
    )
    db.add(workspace)
    db.flush()
    db.add(WorkspaceProfile(workspace_id=workspace.id, account_type=account_type))
    user = User(workspace_id=workspace.id, email=email, full_name=full_name, password_hash=password_hash, role="owner")
    db.add(user)
    db.flush()
    _audit(db, workspace.id, user.id, "workspace.created", "Workspace created with a 14-day Starter trial.")
    db.commit()
    request.session.clear()
    request.session["user_id"] = user.id
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return _render(request, "auth.html", {"mode": "login", "error": ""})


@app.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired. Reload the page and try again.")
    email = str(form.get("email", "")).strip().lower()
    password = str(form.get("password", ""))
    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(password, user.password_hash):
        return _render(request, "auth.html", {"mode": "login", "error": "Email or password is incorrect."}, 401)
    request.session.clear()
    request.session["user_id"] = user.id
    return RedirectResponse("/dashboard", status_code=303)


@app.post("/logout")
async def logout(request: Request):
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired. Reload the page and try again.")
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    workspace = user.workspace
    business_ids = select(Business.id).where(Business.workspace_id == workspace.id)
    business_count = db.scalar(select(func.count(Business.id)).where(Business.workspace_id == workspace.id)) or 0
    supplier_count = db.scalar(select(func.count(Supplier.id)).where(Supplier.workspace_id == workspace.id)) or 0
    check_count = db.scalar(select(func.count(DocumentCheck.id)).where(DocumentCheck.workspace_id == workspace.id)) or 0
    high_count = db.scalar(select(func.count(DocumentCheck.id)).where(DocumentCheck.workspace_id == workspace.id, DocumentCheck.risk_level == "high")) or 0
    recent_checks = db.scalars(
        select(DocumentCheck).options(joinedload(DocumentCheck.business), joinedload(DocumentCheck.supplier))
        .where(DocumentCheck.workspace_id == workspace.id).order_by(DocumentCheck.created_at.desc()).limit(8)
    ).all()
    businesses = db.scalars(select(Business).where(Business.workspace_id == workspace.id).order_by(Business.name)).all()
    audits = db.scalars(select(AuditEvent).where(AuditEvent.workspace_id == workspace.id).order_by(AuditEvent.created_at.desc()).limit(6)).all()
    trial_days = None
    if workspace.subscription_status == "trialing" and workspace.trial_ends_at:
        end = workspace.trial_ends_at
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        trial_days = max(0, (end - datetime.now(timezone.utc)).days)
    return _render(request, "dashboard.html", {
        **_workspace_context(user, db), "businesses": businesses, "business_count": business_count,
        "supplier_count": supplier_count, "check_count": check_count, "high_count": high_count,
        "recent_checks": recent_checks, "audits": audits, "trial_days": trial_days,
        "access_active": _can_write(workspace),
    })


@app.get("/businesses", response_class=HTMLResponse)
def businesses_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    businesses = db.scalars(select(Business).where(Business.workspace_id == user.workspace_id).order_by(Business.created_at.desc())).all()
    return _render(request, "businesses.html", {**_workspace_context(user, db), "businesses": businesses, "message": request.query_params.get("message", ""), "access_active": _can_write(user.workspace)})


@app.post("/businesses")
async def create_business(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    name = str(form.get("name", "")).strip()[:160]
    country = str(form.get("country", "")).strip()[:80]
    currency = str(form.get("default_currency", "USD")).strip().upper()[:3]
    if not name or not _valid_currency(currency):
        return RedirectResponse("/businesses?message=Enter+a+business+name+and+three-letter+currency.", status_code=303)
    limit = PLAN_LIMITS.get(user.workspace.plan, PLAN_LIMITS["starter"])["businesses"]
    current = db.scalar(select(func.count(Business.id)).where(Business.workspace_id == user.workspace_id)) or 0
    if current >= limit:
        return RedirectResponse("/billing?message=Your+current+plan+has+reached+its+business+limit.", status_code=303)
    business = Business(workspace_id=user.workspace_id, name=name, country=country, default_currency=currency)
    db.add(business)
    db.flush()
    client_code = str(form.get("client_code", "")).strip()[:80]
    client_contact_email = str(form.get("client_contact_email", "")).strip().lower()[:254]
    engagement_reference = str(form.get("engagement_reference", "")).strip()[:120]
    client_notes = str(form.get("client_notes", "")).strip()[:500]
    db.add(BusinessClientProfile(
        business_id=business.id, client_code=client_code,
        client_contact_email=client_contact_email,
        engagement_reference=engagement_reference, notes=client_notes,
    ))
    _audit(db, user.workspace_id, user.id, "business.created", f"Added business/client: {name}.", business.id)
    db.commit()
    return RedirectResponse("/businesses?message=Business+added.", status_code=303)


@app.get("/businesses/{business_id}/suppliers", response_class=HTMLResponse)
def suppliers_page(business_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    suppliers = db.scalars(select(Supplier).where(Supplier.business_id == business.id, Supplier.workspace_id == user.workspace_id).order_by(Supplier.name)).all()
    for supplier in suppliers:
        supplier.display_account = ("•••• " + supplier.account_last4) if supplier.account_last4 else "Not saved"
    return _render(request, "suppliers.html", {**_workspace_context(user, db), "business": business, "suppliers": suppliers, "message": request.query_params.get("message", "")})


@app.post("/businesses/{business_id}/suppliers")
async def create_supplier(business_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    name = str(form.get("name", "")).strip()[:160]
    email = str(form.get("contact_email", "")).strip().lower()[:254]
    phone = str(form.get("contact_phone", "")).strip()[:40]
    bank_name = str(form.get("bank_name", "")).strip()[:120]
    bank_country = str(form.get("bank_country", "")).strip()[:80]
    currency = str(form.get("currency", business.default_currency)).strip().upper()[:3]
    account = str(form.get("account_number", "")).strip()[:64]
    beneficiary = str(form.get("beneficiary_name", "")).strip()[:160]
    independently_verified = form.get("independently_verified") == "on"
    if not name:
        return RedirectResponse(f"/businesses/{business_id}/suppliers?message=Supplier+name+is+required.", status_code=303)
    if not _valid_currency(currency):
        return RedirectResponse(f"/businesses/{business_id}/suppliers?message=Enter+a+valid+three-letter+currency.", status_code=303)
    if account and len(_clean_account(account)) < 4:
        return RedirectResponse(f"/businesses/{business_id}/suppliers?message=Enter+at+least+four+account+characters.", status_code=303)
    supplier = Supplier(
        workspace_id=user.workspace_id, business_id=business.id, name=name, contact_email=email,
        contact_phone=phone, bank_name=bank_name, bank_country=bank_country, currency=currency,
        account_ciphertext=encrypt_text(_clean_account(account)), account_last4=_clean_account(account)[-4:],
        beneficiary_name=beneficiary, is_verified=independently_verified,
        verified_at=utcnow() if independently_verified else None,
    )
    db.add(supplier)
    db.flush()
    _audit(db, user.workspace_id, user.id, "supplier.created", f"Added supplier record: {name}." + (" Marked independently verified by user." if independently_verified else " Not yet independently verified."), business.id, {"supplier_id": supplier.id})
    db.commit()
    return RedirectResponse(f"/businesses/{business_id}/suppliers?message=Supplier+added.", status_code=303)


@app.get("/businesses/{business_id}/suppliers/{supplier_id}/edit", response_class=HTMLResponse)
def edit_supplier_page(business_id: int, supplier_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    supplier = db.scalar(select(Supplier).where(
        Supplier.id == supplier_id, Supplier.business_id == business.id,
        Supplier.workspace_id == user.workspace_id,
    ))
    if not supplier:
        raise HTTPException(status_code=404, detail="Supplier not found.")
    return _render(request, "supplier_edit.html", {
        **_workspace_context(user, db), "business": business, "supplier": supplier,
        "message": request.query_params.get("message", ""),
        "access_active": _can_write(user.workspace),
    })


@app.post("/businesses/{business_id}/suppliers/{supplier_id}/edit")
async def edit_supplier(business_id: int, supplier_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    supplier = db.scalar(select(Supplier).where(
        Supplier.id == supplier_id, Supplier.business_id == business.id,
        Supplier.workspace_id == user.workspace_id,
    ))
    if not supplier:
        raise HTTPException(status_code=404, detail="Supplier not found.")

    name = str(form.get("name", "")).strip()[:160]
    email = str(form.get("contact_email", "")).strip().lower()[:254]
    phone = str(form.get("contact_phone", "")).strip()[:40]
    bank_name = str(form.get("bank_name", "")).strip()[:120]
    bank_country = str(form.get("bank_country", "")).strip()[:80]
    currency = str(form.get("currency", business.default_currency)).strip().upper()[:3]
    beneficiary = str(form.get("beneficiary_name", "")).strip()[:160]
    account = str(form.get("account_number", "")).strip()[:64]
    cleaned_account = _clean_account(account)
    if not name:
        return RedirectResponse(f"/businesses/{business_id}/suppliers/{supplier_id}/edit?message=Supplier+name+is+required.", status_code=303)
    if not _valid_currency(currency):
        return RedirectResponse(f"/businesses/{business_id}/suppliers/{supplier_id}/edit?message=Enter+a+valid+three-letter+currency.", status_code=303)
    if account and len(cleaned_account) < 4:
        return RedirectResponse(f"/businesses/{business_id}/suppliers/{supplier_id}/edit?message=Enter+at+least+four+account+characters.", status_code=303)

    supplier.name = name
    supplier.contact_email = email
    supplier.contact_phone = phone
    supplier.bank_name = bank_name
    supplier.bank_country = bank_country
    supplier.currency = currency
    supplier.beneficiary_name = beneficiary
    if cleaned_account:
        supplier.account_ciphertext = encrypt_text(cleaned_account)
        supplier.account_last4 = cleaned_account[-4:]
    elif form.get("clear_account") == "on":
        supplier.account_ciphertext = ""
        supplier.account_last4 = ""
    independently_verified = form.get("independently_verified") == "on"
    supplier.is_verified = independently_verified
    supplier.verified_at = utcnow() if independently_verified else None
    _audit(
        db, user.workspace_id, user.id, "supplier.updated",
        f"Updated supplier record: {name}." + (" User attested to independent verification." if independently_verified else " Supplier is marked as not independently verified."),
        business.id, {"supplier_id": supplier.id, "account_reference_changed": bool(cleaned_account or form.get("clear_account") == "on")},
    )
    db.commit()
    return RedirectResponse(f"/businesses/{business_id}/suppliers?message=Supplier+updated.", status_code=303)


@app.get("/checks/new", response_class=HTMLResponse)
def new_check_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    businesses = db.scalars(select(Business).where(Business.workspace_id == user.workspace_id).order_by(Business.name)).all()
    all_suppliers = db.scalars(select(Supplier).options(joinedload(Supplier.business)).where(Supplier.workspace_id == user.workspace_id).order_by(Supplier.name)).all()
    selected_business_id = request.query_params.get("business_id", "")
    if not selected_business_id and len(businesses) == 1:
        selected_business_id = str(businesses[0].id)
    suppliers = []
    purchase_orders = []
    delivery_receipts = []
    selected_currency = businesses[0].default_currency if len(businesses) == 1 else "USD"
    if selected_business_id.isdigit():
        business = _owned_business(db, int(selected_business_id), user.workspace_id)
        if business:
            selected_currency = business.default_currency
            suppliers = db.scalars(select(Supplier).where(Supplier.business_id == business.id, Supplier.workspace_id == user.workspace_id).order_by(Supplier.name)).all()
            purchase_orders = db.scalars(select(PurchaseOrder).where(PurchaseOrder.business_id == business.id, PurchaseOrder.workspace_id == user.workspace_id, PurchaseOrder.status == "open").order_by(PurchaseOrder.created_at.desc())).all()
            delivery_receipts = db.scalars(select(DeliveryReceipt).where(DeliveryReceipt.business_id == business.id, DeliveryReceipt.workspace_id == user.workspace_id).order_by(DeliveryReceipt.received_at.desc())).all()
    return _render(request, "new_check.html", {
        **_workspace_context(user, db), "businesses": businesses, "suppliers": suppliers, "all_suppliers": all_suppliers,
        "purchase_orders": purchase_orders, "delivery_receipts": delivery_receipts,
        "selected_business_id": selected_business_id, "selected_currency": selected_currency,
        "error": "", "access_active": _can_write(user.workspace),
    })


@app.post("/checks/new")
async def create_check(
    request: Request,
    db: Session = Depends(get_db),
):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)

    business_id_raw = str(form.get("business_id", ""))
    if not business_id_raw.isdigit():
        return RedirectResponse("/checks/new?error=Choose+a+business.", status_code=303)
    business = _owned_business(db, int(business_id_raw), user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    month_start = datetime.now(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    monthly_limit = PLAN_LIMITS.get(user.workspace.plan, PLAN_LIMITS["starter"])["checks"]
    checks_this_month = db.scalar(select(func.count(DocumentCheck.id)).where(
        DocumentCheck.workspace_id == user.workspace_id,
        DocumentCheck.created_at >= month_start,
    )) or 0
    if checks_this_month >= monthly_limit:
        return RedirectResponse("/billing?message=Your+monthly+invoice-check+allowance+has+been+used.+Upgrade+your+plan+to+continue.", status_code=303)

    supplier_id_raw = str(form.get("supplier_id", ""))
    supplier = None
    if supplier_id_raw.isdigit():
        supplier = db.scalar(select(Supplier).where(
            Supplier.id == int(supplier_id_raw), Supplier.business_id == business.id,
            Supplier.workspace_id == user.workspace_id,
        ))
    invoice_number = str(form.get("invoice_number", "")).strip()[:100]
    sender_email = str(form.get("sender_email", "")).strip().lower()[:254]
    bank_name = str(form.get("bank_name", "")).strip()[:120]
    beneficiary = str(form.get("beneficiary", "")).strip()[:160]
    account = str(form.get("payment_account", "")).strip()[:64]
    currency = str(form.get("currency", business.default_currency)).strip().upper()[:3]
    amount_raw = str(form.get("amount", "")).replace(",", "").strip()
    amount: float | None = None
    if amount_raw:
        try:
            amount = float(amount_raw)
            if not math.isfinite(amount) or amount < 0 or amount > 1_000_000_000_000:
                raise ValueError
        except ValueError:
            return RedirectResponse("/checks/new?error=Enter+a+valid+invoice+amount.", status_code=303)
    if not _valid_currency(currency):
        return RedirectResponse("/checks/new?error=Enter+a+valid+three-letter+currency.", status_code=303)

    file_content = b""
    filename = ""
    doc_hash = ""
    ai_used = False
    extracted: dict = {}
    upload = form.get("document")
    if upload and getattr(upload, "filename", ""):
        filename = Path(str(upload.filename)).name[:180]
        file_content = await upload.read(settings.max_upload_bytes + 1)
        if len(file_content) > settings.max_upload_bytes:
            return RedirectResponse("/checks/new?error=File+is+larger+than+10+MB.", status_code=303)
        try:
            result = analyze_document(filename, file_content)
            extracted = result.fields
            ai_used = result.ai_used
            doc_hash = hashlib.sha256(file_content).hexdigest()
        except ValueError as exc:
            return RedirectResponse(f"/checks/new?error={str(exc).replace(' ', '+')}", status_code=303)
        except Exception:
            logger.exception("Unable to extract uploaded invoice")
            return RedirectResponse("/checks/new?error=Unable+to+read+this+document.+Enter+the+details+manually.", status_code=303)
    invoice_number = invoice_number or str(extracted.get("invoice_number", ""))[:100]
    sender_email = sender_email or str(extracted.get("sender_email", ""))[:254]
    bank_name = bank_name or str(extracted.get("bank_name", ""))[:120]
    beneficiary = beneficiary or str(extracted.get("beneficiary", ""))[:160]
    account = account or str(extracted.get("account_number", ""))[:64]
    if amount is None and extracted.get("amount") is not None:
        try:
            amount = float(extracted["amount"])
        except (TypeError, ValueError):
            amount = None
    if not form.get("currency") and extracted.get("currency"):
        currency = str(extracted["currency"]).upper()[:3]
    if not _valid_currency(currency):
        currency = business.default_currency
    if amount is not None and (not math.isfinite(amount) or amount < 0 or amount > 1_000_000_000_000):
        amount = None

    workspace_profile = db.scalar(select(WorkspaceProfile).where(WorkspaceProfile.workspace_id == user.workspace_id))
    score, level, reasons = calculate_risk(
        db, business_id=business.id, supplier=supplier, invoice_number=invoice_number,
        sender_email=sender_email, bank_name=bank_name, beneficiary=beneficiary, payment_account=account,
        workspace_id=user.workspace_id,
        cross_client_intelligence=bool(workspace_profile and workspace_profile.cross_client_intelligence),
    )
    sender_domain = sender_email.rsplit("@", 1)[1] if "@" in sender_email else ""
    account_clean = _clean_account(account)
    po_raw = str(form.get("purchase_order_id", "")).strip()
    receipt_raw = str(form.get("delivery_receipt_id", "")).strip()
    try:
        match_result = evaluate_invoice_match(
            db, workspace_id=user.workspace_id, business_id=business.id,
            supplier_id=supplier.id if supplier else None, invoice_amount=amount,
            invoice_currency=currency,
            purchase_order_id=int(po_raw) if po_raw.isdigit() else None,
            delivery_receipt_id=int(receipt_raw) if receipt_raw.isdigit() else None,
        )
    except ValueError as exc:
        return RedirectResponse(f"/checks/new?error={str(exc).replace(' ', '+')}", status_code=303)
    country = (supplier.bank_country if supplier and supplier.bank_country else business.country)
    format_result = assess_account_format(country, account)
    # Procurement discrepancies and invalid country-specific formats contribute to
    # the overall review score as well as being shown separately in the report.
    if match_result and match_result["match_status"] in {"mismatch", "review"}:
        points = 50 if match_result["match_status"] == "mismatch" else 25
        score = min(100, score + points)
        reasons.append({
            "code": "procurement_mismatch" if points == 50 else "procurement_review",
            "title": "Invoice does not fully match procurement records" if points == 50 else "Invoice needs procurement review",
            "detail": "See the invoice-to-delivery findings for purchase-order, currency, supplier or receipt discrepancies.",
            "points": points,
        })
    if format_result["format_status"] == "format_invalid":
        score = min(100, score + 25)
        reasons.append({
            "code": "country_account_format_invalid", "title": "Payment account format failed a country rule",
            "detail": format_result["message"], "points": 25,
        })
    level = "high" if score >= 50 else "medium" if score >= 25 else "low"
    check = DocumentCheck(
        workspace_id=user.workspace_id, business_id=business.id, supplier_id=supplier.id if supplier else None,
        created_by_id=user.id, invoice_number=invoice_number, amount=amount, currency=currency,
        sender_email=sender_email, sender_domain=sender_domain, submitted_bank_name=bank_name,
        submitted_beneficiary=beneficiary, submitted_account_last4=account_clean[-4:],
        account_fingerprint=_account_fingerprint(account), document_sha256=doc_hash,
        original_filename=filename, risk_score=score, risk_level=level, risk_reasons=reasons,
        ai_used=ai_used, workflow_status="review_required",
    )
    db.add(check)
    db.flush()
    if match_result:
        db.add(InvoiceMatch(
            workspace_id=user.workspace_id, business_id=business.id, check_id=check.id,
            purchase_order_id=match_result["purchase_order_id"],
            delivery_receipt_id=match_result["delivery_receipt_id"],
            match_status=match_result["match_status"], findings=match_result["findings"],
            amount_difference=match_result["amount_difference"],
        ))
    db.add(CountryVerificationRecord(
        workspace_id=user.workspace_id, business_id=business.id, check_id=check.id,
        country_code=country_code(country), format_status=format_result["format_status"],
        method=format_result["method"], message=format_result["message"],
        provider_status=format_result["provider_status"],
    ))
    _audit(db, user.workspace_id, user.id, "invoice.checked", f"Checked invoice {invoice_number or '(number not supplied)'}: {level} risk ({score}/100).", business.id, {"check_id": check.id, "risk_level": level, "risk_score": score})
    db.commit()
    return RedirectResponse(f"/checks/{check.id}", status_code=303)


@app.get("/checks/{check_id}", response_class=HTMLResponse)
def check_detail(check_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check = _owned_check(db, check_id, user.workspace_id)
    if not check:
        raise HTTPException(status_code=404, detail="Check not found.")
    audits = db.scalars(select(AuditEvent).where(
        AuditEvent.workspace_id == user.workspace_id,
        AuditEvent.business_id == check.business_id,
    ).order_by(AuditEvent.created_at.desc()).limit(20)).all()
    invoice_match = db.scalar(select(InvoiceMatch).where(
        InvoiceMatch.check_id == check.id, InvoiceMatch.workspace_id == user.workspace_id
    ))
    country_record = db.scalar(select(CountryVerificationRecord).where(
        CountryVerificationRecord.check_id == check.id, CountryVerificationRecord.workspace_id == user.workspace_id
    ))
    return _render(request, "check_detail.html", {
        **_workspace_context(user, db), "check": check, "audits": audits,
        "invoice_match": invoice_match, "country_record": country_record,
        "message": request.query_params.get("message", ""),
    })


@app.post("/checks/{check_id}/status")
async def update_check_status(check_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    check = _owned_check(db, check_id, user.workspace_id)
    if not check:
        raise HTTPException(status_code=404, detail="Check not found.")
    action = str(form.get("action", ""))
    labels = {"verified": "independently_verified", "blocked": "blocked", "followup": "needs_followup"}
    if action not in labels:
        raise HTTPException(status_code=400, detail="Invalid workflow action.")
    if action == "verified" and form.get("confirmed_contact") != "on":
        return RedirectResponse(f"/checks/{check_id}?message=Confirm+that+you+independently+contacted+the+supplier+using+a+trusted+contact+method.", status_code=303)
    check.workflow_status = labels[action]
    check.updated_at = utcnow()
    descriptions = {
        "verified": "User recorded that supplier/payment details were independently verified using a trusted contact method.",
        "blocked": "User marked the invoice/payment request as blocked.",
        "followup": "User marked the check as needing follow-up.",
    }
    _audit(db, user.workspace_id, user.id, "invoice.workflow_updated", descriptions[action], check.business_id, {"check_id": check.id, "status": labels[action]})
    db.commit()
    return RedirectResponse(f"/checks/{check_id}?message=Workflow+updated.", status_code=303)


@app.get("/reports/{business_id}.csv")
def export_report(business_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    checks = db.scalars(select(DocumentCheck).where(
        DocumentCheck.workspace_id == user.workspace_id, DocumentCheck.business_id == business.id
    ).order_by(DocumentCheck.created_at.desc())).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Created (UTC)", "Invoice number", "Supplier", "Amount", "Currency", "Risk score", "Risk level", "Workflow status", "Account last 4", "Document SHA256"])
    for item in checks:
        writer.writerow([
            _csv_safe(item.created_at.isoformat() if item.created_at else ""), _csv_safe(item.invoice_number),
            _csv_safe(item.supplier.name if item.supplier else "Not matched"), item.amount if item.amount is not None else "",
            _csv_safe(item.currency), item.risk_score, _csv_safe(item.risk_level), _csv_safe(item.workflow_status),
            _csv_safe(item.submitted_account_last4), _csv_safe(item.document_sha256),
        ])
    _audit(db, user.workspace_id, user.id, "report.exported", f"Exported check report for {business.name}.", business.id)
    db.commit()
    headers = {"Content-Disposition": f'attachment; filename="vendorshield-{business.id}-report.csv"'}
    return Response(output.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)


@app.get("/team", response_class=HTMLResponse)
def team_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user.role != "owner":
        raise HTTPException(status_code=403, detail="Only workspace owners can manage team access.")
    members = db.scalars(select(User).where(User.workspace_id == user.workspace_id).order_by(User.created_at)).all()
    invitations = db.scalars(select(Invitation).where(
        Invitation.workspace_id == user.workspace_id,
        Invitation.accepted_at.is_(None),
        Invitation.expires_at > utcnow(),
    ).order_by(Invitation.created_at.desc())).all()
    seat_limit = PLAN_LIMITS.get(user.workspace.plan, PLAN_LIMITS["starter"])["users"]
    return _render(request, "team.html", {
        **_workspace_context(user), "members": members, "invitations": invitations,
        "seat_limit": seat_limit, "seat_count": len(members) + len(invitations),
        "message": request.query_params.get("message", ""), "access_active": _can_write(user.workspace),
    })


@app.post("/team/invite")
async def invite_team_member(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user.role != "owner":
        raise HTTPException(status_code=403, detail="Only workspace owners can invite team members.")
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    email = str(form.get("email", "")).strip().lower()[:254]
    if not email or "@" not in email:
        return RedirectResponse("/team?message=Enter+a+valid+email+address.", status_code=303)
    if db.scalar(select(User.id).where(User.email == email)):
        return RedirectResponse("/team?message=That+email+already+has+a+VendorShield+account.", status_code=303)
    pending = db.scalars(select(Invitation).where(
        Invitation.workspace_id == user.workspace_id,
        Invitation.email == email,
        Invitation.accepted_at.is_(None),
        Invitation.expires_at > utcnow(),
    )).first()
    if pending:
        return RedirectResponse("/team?message=An+active+invitation+already+exists+for+that+email.", status_code=303)
    members_count = db.scalar(select(func.count(User.id)).where(User.workspace_id == user.workspace_id)) or 0
    pending_count = db.scalar(select(func.count(Invitation.id)).where(
        Invitation.workspace_id == user.workspace_id,
        Invitation.accepted_at.is_(None),
        Invitation.expires_at > utcnow(),
    )) or 0
    seat_limit = PLAN_LIMITS.get(user.workspace.plan, PLAN_LIMITS["starter"])["users"]
    if members_count + pending_count >= seat_limit:
        return RedirectResponse("/billing?message=Your+plan+has+reached+its+user-seat+limit.", status_code=303)
    raw_token = secrets.token_urlsafe(32)
    invitation = Invitation(
        workspace_id=user.workspace_id,
        invited_by_user_id=user.id,
        email=email,
        role="member",
        token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        expires_at=utcnow() + timedelta(hours=48),
    )
    db.add(invitation)
    db.flush()
    _audit(db, user.workspace_id, user.id, "team.invitation_created", f"Invited {email} to join the workspace.")
    db.commit()
    members = db.scalars(select(User).where(User.workspace_id == user.workspace_id).order_by(User.created_at)).all()
    invitations = db.scalars(select(Invitation).where(
        Invitation.workspace_id == user.workspace_id,
        Invitation.accepted_at.is_(None),
        Invitation.expires_at > utcnow(),
    ).order_by(Invitation.created_at.desc())).all()
    return _render(request, "team.html", {
        **_workspace_context(user), "members": members, "invitations": invitations,
        "seat_limit": seat_limit, "seat_count": len(members) + len(invitations),
        "message": "Invitation created. Copy the one-time link and send it to the invited person.",
        "access_active": _can_write(user.workspace),
        "invite_url": f"{settings.app_base_url}/invite/{raw_token}",
    })


@app.get("/invite/{token}", response_class=HTMLResponse)
def accept_invitation_page(token: str, request: Request, db: Session = Depends(get_db)):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    invitation = db.scalar(select(Invitation).where(
        Invitation.token_hash == token_hash,
        Invitation.accepted_at.is_(None),
        Invitation.expires_at > utcnow(),
    ))
    if not invitation:
        return _render(request, "invite_accept.html", {"invitation": None, "error": "This invitation is invalid, expired or already used."}, 404)
    return _render(request, "invite_accept.html", {"invitation": invitation, "error": "", "token": token})


@app.post("/invite/{token}")
async def accept_invitation(token: str, request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    invitation = db.scalar(select(Invitation).where(
        Invitation.token_hash == token_hash,
        Invitation.accepted_at.is_(None),
        Invitation.expires_at > utcnow(),
    ))
    if not invitation:
        return _render(request, "invite_accept.html", {"invitation": None, "error": "This invitation is invalid, expired or already used."}, 404)
    full_name = str(form.get("full_name", "")).strip()[:120]
    password = str(form.get("password", ""))
    if not full_name or len(password) < 10 or len(password) > 128:
        return _render(request, "invite_accept.html", {"invitation": invitation, "error": "Enter your name and a password between 10 and 128 characters.", "token": token}, 400)
    if db.scalar(select(User.id).where(User.email == invitation.email)):
        return _render(request, "invite_accept.html", {"invitation": None, "error": "This email already has an account. Ask the workspace owner to resolve access.", "token": token}, 409)
    new_user = User(
        workspace_id=invitation.workspace_id,
        email=invitation.email,
        full_name=full_name,
        password_hash=hash_password(password),
        role="member",
    )
    invitation.accepted_at = utcnow()
    db.add(new_user)
    db.flush()
    _audit(db, invitation.workspace_id, new_user.id, "team.invitation_accepted", f"{invitation.email} joined the workspace.")
    db.commit()
    request.session.clear()
    request.session["user_id"] = new_user.id
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/billing", response_class=HTMLResponse)
def billing_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return _render(request, "billing.html", {
        **_workspace_context(user), "message": request.query_params.get("message", ""),
        "billing_configured": {p: stripe_ready(p) for p in ("starter", "business", "agency")},
        "success": request.query_params.get("success") == "1",
    })


@app.post("/billing/checkout")
async def create_checkout(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user.role != "owner":
        raise HTTPException(status_code=403, detail="Only workspace owners can manage billing.")
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    plan = str(form.get("plan", ""))
    price_id = settings.stripe_prices.get(plan, "")
    if user.workspace.stripe_subscription_id:
        return RedirectResponse("/billing?message=An+existing+subscription+is+already+linked.+Use+Manage+billing+to+change+or+cancel+it.", status_code=303)
    if plan not in {"starter", "business", "agency"} or not settings.stripe_secret_key or not settings.stripe_webhook_secret or not price_id:
        return RedirectResponse("/billing?message=Stripe+is+not+configured+for+that+plan.+Add+your+Stripe+keys,+webhook+secret+and+price+IDs.", status_code=303)
    try:
        import stripe as stripe_sdk
        stripe_sdk.api_key = settings.stripe_secret_key
        params: dict[str, Any] = {
            "mode": "subscription",
            "line_items": [{"price": price_id, "quantity": 1}],
            "success_url": f"{settings.app_base_url}/billing?success=1",
            "cancel_url": f"{settings.app_base_url}/billing?message=Checkout+cancelled.",
            "client_reference_id": str(user.workspace_id),
            "customer_email": user.email,
            "metadata": {"workspace_id": str(user.workspace_id), "plan": plan},
            "subscription_data": {"metadata": {"workspace_id": str(user.workspace_id), "plan": plan}},
        }
        if user.workspace.stripe_customer_id:
            params.pop("customer_email", None)
            params["customer"] = user.workspace.stripe_customer_id
        session = stripe_sdk.checkout.Session.create(**params)
        return RedirectResponse(session.url, status_code=303)
    except Exception:
        logger.exception("Stripe Checkout session creation failed")
        return RedirectResponse("/billing?message=Unable+to+start+Stripe+Checkout.+Check+the+server+logs+and+Stripe+configuration.", status_code=303)


@app.post("/billing/portal")
async def billing_portal(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if user.role != "owner":
        raise HTTPException(status_code=403, detail="Only workspace owners can manage billing.")
    if not settings.stripe_secret_key or not user.workspace.stripe_customer_id:
        return RedirectResponse("/billing?message=No+Stripe+customer+is+linked+yet.", status_code=303)
    try:
        import stripe as stripe_sdk
        stripe_sdk.api_key = settings.stripe_secret_key
        session = stripe_sdk.billing_portal.Session.create(
            customer=user.workspace.stripe_customer_id,
            return_url=f"{settings.app_base_url}/billing",
        )
        return RedirectResponse(session.url, status_code=303)
    except Exception:
        logger.exception("Stripe billing portal creation failed")
        return RedirectResponse("/billing?message=Unable+to+open+the+billing+portal.", status_code=303)


def _stripe_plan_from_subscription(obj: Any) -> str | None:
    items = (obj.get("items") or {}).get("data") or []
    for item in items:
        price = item.get("price") or {}
        price_id = price.get("id")
        for plan_name, configured_price_id in settings.stripe_prices.items():
            if configured_price_id and configured_price_id == price_id:
                return plan_name
    metadata_plan = (obj.get("metadata") or {}).get("plan")
    return metadata_plan if metadata_plan in PLAN_LIMITS else None


@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)):
    if not settings.stripe_webhook_secret:
        raise HTTPException(status_code=503, detail="Stripe webhook is not configured.")
    payload = await request.body()
    signature = request.headers.get("stripe-signature", "")
    try:
        import stripe as stripe_sdk
        event = stripe_sdk.Webhook.construct_event(payload, signature, settings.stripe_webhook_secret)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid Stripe webhook signature or malformed payload.")

    event_type = event["type"]
    obj = event["data"]["object"]
    if event_type == "checkout.session.completed":
        metadata = obj.get("metadata") or {}
        workspace_id = metadata.get("workspace_id") or obj.get("client_reference_id")
        if str(workspace_id or "").isdigit():
            workspace = db.get(Workspace, int(workspace_id))
            if workspace:
                workspace.stripe_customer_id = obj.get("customer") or workspace.stripe_customer_id
                workspace.stripe_subscription_id = obj.get("subscription") or workspace.stripe_subscription_id
                plan = metadata.get("plan")
                if plan in PLAN_LIMITS:
                    workspace.plan = plan
                workspace.subscription_status = "active"
                _audit(db, workspace.id, None, "billing.subscription_started", f"Stripe subscription checkout completed ({workspace.plan}).")
                db.commit()
    elif event_type in {"customer.subscription.updated", "customer.subscription.deleted"}:
        customer_id = obj.get("customer")
        workspace = db.scalar(select(Workspace).where(Workspace.stripe_customer_id == customer_id)) if customer_id else None
        if workspace:
            status = obj.get("status", "canceled")
            workspace.subscription_status = status
            plan = _stripe_plan_from_subscription(obj)
            if plan in PLAN_LIMITS:
                workspace.plan = plan
            workspace.stripe_subscription_id = obj.get("id") if status != "canceled" else None
            _audit(db, workspace.id, None, "billing.subscription_updated", f"Subscription status changed to {status}.")
            db.commit()
    return {"received": True}


# ---------------------------------------------------------------------------
# VendorShield Advanced Protection Workflows (six roadmap upgrades)
# ---------------------------------------------------------------------------

def _owned_supplier(db: Session, business_id: int, supplier_id: int, workspace_id: int) -> Supplier | None:
    return db.scalar(select(Supplier).where(
        Supplier.id == supplier_id,
        Supplier.business_id == business_id,
        Supplier.workspace_id == workspace_id,
    ))


def _owned_incident(db: Session, incident_id: int, workspace_id: int) -> FraudIncident | None:
    return db.scalar(select(FraudIncident).where(
        FraudIncident.id == incident_id,
        FraudIncident.workspace_id == workspace_id,
    ))


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_expired(value: datetime) -> bool:
    value = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return value <= datetime.now(timezone.utc)


@app.get("/portfolio", response_class=HTMLResponse)
def portfolio_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    businesses = db.scalars(select(Business).where(
        Business.workspace_id == user.workspace_id
    ).order_by(Business.name)).all()
    portfolio = []
    for business in businesses:
        profile = db.scalar(select(BusinessClientProfile).where(BusinessClientProfile.business_id == business.id))
        suppliers = db.scalar(select(func.count(Supplier.id)).where(Supplier.business_id == business.id)) or 0
        checks = db.scalar(select(func.count(DocumentCheck.id)).where(DocumentCheck.business_id == business.id)) or 0
        high = db.scalar(select(func.count(DocumentCheck.id)).where(
            DocumentCheck.business_id == business.id, DocumentCheck.risk_level == "high"
        )) or 0
        open_incidents = db.scalar(select(func.count(FraudIncident.id)).where(
            FraudIncident.business_id == business.id, FraudIncident.status != "closed"
        )) or 0
        portfolio.append({
            "business": business, "profile": profile, "suppliers": suppliers,
            "checks": checks, "high": high, "open_incidents": open_incidents,
        })
    totals = {
        "clients": len(portfolio),
        "suppliers": sum(item["suppliers"] for item in portfolio),
        "checks": sum(item["checks"] for item in portfolio),
        "high": sum(item["high"] for item in portfolio),
        "incidents": sum(item["open_incidents"] for item in portfolio),
    }
    return _render(request, "portfolio.html", {
        **_workspace_context(user, db), "portfolio": portfolio, "totals": totals,
        "message": request.query_params.get("message", ""),
    })


@app.get("/intelligence", response_class=HTMLResponse)
def intelligence_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    profile = db.scalar(select(WorkspaceProfile).where(WorkspaceProfile.workspace_id == user.workspace_id))
    enabled = bool(profile and profile.cross_client_intelligence)
    findings = workspace_supplier_findings(db, user.workspace_id) if enabled else []
    return _render(request, "intelligence.html", {
        **_workspace_context(user, db), "enabled": enabled, "findings": findings,
        "message": request.query_params.get("message", ""),
    })


@app.post("/intelligence/settings")
async def intelligence_settings(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user.role != "owner":
        raise HTTPException(status_code=403, detail="Only the workspace owner can change portfolio intelligence settings.")
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    profile = db.scalar(select(WorkspaceProfile).where(WorkspaceProfile.workspace_id == user.workspace_id))
    if not profile:
        profile = WorkspaceProfile(workspace_id=user.workspace_id, account_type="business")
        db.add(profile)
    profile.cross_client_intelligence = form.get("enabled") == "on"
    _audit(db, user.workspace_id, user.id, "intelligence.preference_changed",
           "Enabled same-workspace supplier intelligence." if profile.cross_client_intelligence else "Disabled same-workspace supplier intelligence.")
    db.commit()
    return RedirectResponse("/intelligence?message=Intelligence+preference+saved.", status_code=303)


@app.get("/businesses/{business_id}/procurement", response_class=HTMLResponse)
def procurement_page(business_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    purchase_orders = db.scalars(select(PurchaseOrder).where(
        PurchaseOrder.business_id == business.id, PurchaseOrder.workspace_id == user.workspace_id
    ).order_by(PurchaseOrder.created_at.desc())).all()
    receipts = db.scalars(select(DeliveryReceipt).where(
        DeliveryReceipt.business_id == business.id, DeliveryReceipt.workspace_id == user.workspace_id
    ).order_by(DeliveryReceipt.received_at.desc())).all()
    suppliers = db.scalars(select(Supplier).where(
        Supplier.business_id == business.id, Supplier.workspace_id == user.workspace_id
    ).order_by(Supplier.name)).all()
    return _render(request, "procurement.html", {
        **_workspace_context(user, db), "business": business,
        "purchase_orders": purchase_orders, "receipts": receipts, "suppliers": suppliers,
        "message": request.query_params.get("message", ""), "access_active": _can_write(user.workspace),
    })


@app.post("/businesses/{business_id}/purchase-orders")
async def create_purchase_order(business_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    business = _owned_business(db, business_id, user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    supplier_id_raw = str(form.get("supplier_id", ""))
    supplier = _owned_supplier(db, business_id, int(supplier_id_raw), user.workspace_id) if supplier_id_raw.isdigit() else None
    po_number = str(form.get("po_number", "")).strip()[:100]
    description = str(form.get("description", "")).strip()[:500]
    currency = str(form.get("currency", business.default_currency)).strip().upper()[:3]
    try:
        amount = float(str(form.get("amount", "")).replace(",", "").strip())
    except ValueError:
        amount = -1
    if not supplier or not po_number or not _valid_currency(currency) or not math.isfinite(amount) or amount <= 0:
        return RedirectResponse(f"/businesses/{business_id}/procurement?message=Enter+a+valid+PO+number,+supplier,+currency+and+positive+amount.", status_code=303)
    duplicate = db.scalar(select(PurchaseOrder.id).where(
        PurchaseOrder.workspace_id == user.workspace_id,
        PurchaseOrder.business_id == business_id,
        PurchaseOrder.po_number == po_number,
    ))
    if duplicate:
        return RedirectResponse(f"/businesses/{business_id}/procurement?message=That+purchase+order+number+already+exists.", status_code=303)
    po = PurchaseOrder(
        workspace_id=user.workspace_id, business_id=business_id, supplier_id=supplier.id,
        created_by_id=user.id, po_number=po_number, description=description,
        amount=amount, currency=currency,
    )
    db.add(po)
    _audit(db, user.workspace_id, user.id, "procurement.po_created", f"Created purchase order {po_number}.", business_id, {"po_number": po_number})
    db.commit()
    return RedirectResponse(f"/businesses/{business_id}/procurement?message=Purchase+order+created.", status_code=303)


@app.post("/businesses/{business_id}/purchase-orders/{purchase_order_id}/receipts")
async def create_delivery_receipt(business_id: int, purchase_order_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    business = _owned_business(db, business_id, user.workspace_id)
    po = db.scalar(select(PurchaseOrder).where(
        PurchaseOrder.id == purchase_order_id, PurchaseOrder.business_id == business_id,
        PurchaseOrder.workspace_id == user.workspace_id,
    ))
    if not business or not po:
        raise HTTPException(status_code=404, detail="Purchase order not found.")
    reference = str(form.get("receipt_reference", "")).strip()[:100]
    currency = str(form.get("currency", po.currency)).strip().upper()[:3]
    notes = str(form.get("notes", "")).strip()[:500]
    try:
        received_amount = float(str(form.get("received_amount", "")).replace(",", "").strip())
    except ValueError:
        received_amount = -1
    if not reference or not _valid_currency(currency) or not math.isfinite(received_amount) or received_amount <= 0:
        return RedirectResponse(f"/businesses/{business_id}/procurement?message=Enter+a+valid+receipt+reference,+currency+and+positive+received+amount.", status_code=303)
    receipt = DeliveryReceipt(
        workspace_id=user.workspace_id, business_id=business_id, purchase_order_id=po.id,
        created_by_id=user.id, receipt_reference=reference, received_amount=received_amount,
        currency=currency, notes=notes,
    )
    db.add(receipt)
    _audit(db, user.workspace_id, user.id, "procurement.receipt_created", f"Recorded delivery receipt {reference} for PO {po.po_number}.", business_id)
    db.commit()
    return RedirectResponse(f"/businesses/{business_id}/procurement?message=Delivery+receipt+recorded.", status_code=303)


@app.get("/businesses/{business_id}/suppliers/{supplier_id}/change-requests", response_class=HTMLResponse)
def supplier_changes_page(business_id: int, supplier_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    business = _owned_business(db, business_id, user.workspace_id)
    supplier = _owned_supplier(db, business_id, supplier_id, user.workspace_id)
    if not business or not supplier:
        raise HTTPException(status_code=404, detail="Supplier not found.")
    changes = db.scalars(select(SupplierChangeRequest).where(
        SupplierChangeRequest.workspace_id == user.workspace_id,
        SupplierChangeRequest.business_id == business_id,
        SupplierChangeRequest.supplier_id == supplier_id,
    ).order_by(SupplierChangeRequest.created_at.desc())).all()
    created_url = request.session.pop("last_supplier_change_url", "")
    return _render(request, "supplier_changes.html", {
        **_workspace_context(user, db), "business": business, "supplier": supplier,
        "changes": changes, "created_url": created_url,
        "message": request.query_params.get("message", ""), "access_active": _can_write(user.workspace),
    })


@app.post("/businesses/{business_id}/suppliers/{supplier_id}/change-requests")
async def create_supplier_change_request(business_id: int, supplier_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    supplier = _owned_supplier(db, business_id, supplier_id, user.workspace_id)
    if not supplier:
        raise HTTPException(status_code=404, detail="Supplier not found.")
    if not supplier.contact_email:
        return RedirectResponse(f"/businesses/{business_id}/suppliers/{supplier_id}/change-requests?message=Add+a+known+supplier+contact+email+before+creating+a+change+link.", status_code=303)
    token = secrets.token_urlsafe(32)
    change = SupplierChangeRequest(
        workspace_id=user.workspace_id, business_id=business_id, supplier_id=supplier_id,
        token_hash=_token_digest(token), requested_bank_name="",
        requested_bank_country="", requested_currency=supplier.currency,
        requested_account_ciphertext="", requested_account_last4="",
        requested_beneficiary_name="", requested_contact_email=supplier.contact_email,
        supplier_message=str(form.get("supplier_message", "")).strip()[:500],
        status="awaiting_supplier", expires_at=utcnow() + timedelta(hours=48),
    )
    db.add(change)
    _audit(db, user.workspace_id, user.id, "supplier.change_requested", f"Requested payment detail change confirmation for {supplier.name}.", business_id, {"supplier_id": supplier_id})
    db.commit()
    request.session["last_supplier_change_url"] = f"{settings.app_base_url}/supplier-change/{token}"
    return RedirectResponse(f"/businesses/{business_id}/suppliers/{supplier_id}/change-requests?message=One-time+supplier+link+created.", status_code=303)


@app.get("/supplier-change/{token}", response_class=HTMLResponse)
def supplier_change_public_page(token: str, request: Request, db: Session = Depends(get_db)):
    change = db.scalar(select(SupplierChangeRequest).where(SupplierChangeRequest.token_hash == _token_digest(token)))
    if not change:
        raise HTTPException(status_code=404, detail="Supplier change link not found.")
    supplier = db.get(Supplier, change.supplier_id)
    business = db.get(Business, change.business_id)
    expired = _is_expired(change.expires_at)
    if expired and change.status == "awaiting_supplier":
        change.status = "expired"
        db.commit()
    return _render(request, "supplier_change_public.html", {
        "change": change, "supplier": supplier, "business": business,
        "expired": expired, "submitted": change.status != "awaiting_supplier",
        "message": "This secure change link has expired." if expired else "",
    }, status_code=410 if expired else 200)


@app.post("/supplier-change/{token}")
async def supplier_change_public_submit(token: str, request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired. Reload the link.")
    change = db.scalar(select(SupplierChangeRequest).where(SupplierChangeRequest.token_hash == _token_digest(token)))
    if not change:
        raise HTTPException(status_code=404, detail="Supplier change link not found.")
    if _is_expired(change.expires_at):
        change.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="This supplier change link has expired.")
    if change.status != "awaiting_supplier":
        raise HTTPException(status_code=409, detail="This supplier change link has already been used.")
    supplier = db.get(Supplier, change.supplier_id)
    if not supplier:
        raise HTTPException(status_code=404, detail="Supplier record not found.")
    account = re.sub(r"[^A-Za-z0-9]", "", str(form.get("account_number", ""))).upper()
    currency = str(form.get("currency", supplier.currency)).strip().upper()[:3]
    if form.get("confirm_supplier_identity") != "on" or len(account) < 4 or not _valid_currency(currency):
        return _render(request, "supplier_change_public.html", {
            "change": change, "supplier": supplier, "business": db.get(Business, change.business_id),
            "expired": False, "submitted": False,
            "message": "Confirm supplier authority and enter a valid new account reference and three-letter currency.",
        }, status_code=400)
    change.requested_bank_name = str(form.get("bank_name", "")).strip()[:120]
    change.requested_bank_country = str(form.get("bank_country", "")).strip()[:80]
    change.requested_currency = currency
    change.requested_account_ciphertext = encrypt_text(account)
    change.requested_account_last4 = account[-4:]
    change.requested_beneficiary_name = str(form.get("beneficiary_name", "")).strip()[:160]
    change.status = "submitted"
    change.submitted_at = utcnow()
    _audit(db, change.workspace_id, None, "supplier.change_submitted", f"Supplier submitted proposed payment detail changes for {supplier.name}.", change.business_id, {"supplier_id": supplier.id})
    db.commit()
    return _render(request, "supplier_change_public.html", {
        "change": change, "supplier": supplier, "business": db.get(Business, change.business_id),
        "expired": False, "submitted": True, "message": "Your change request has been submitted. The business will independently verify it before applying any changes.",
    })


@app.post("/supplier-change-requests/{change_id}/review")
async def review_supplier_change(change_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    change = db.scalar(select(SupplierChangeRequest).where(
        SupplierChangeRequest.id == change_id, SupplierChangeRequest.workspace_id == user.workspace_id
    ))
    if not change:
        raise HTTPException(status_code=404, detail="Change request not found.")
    if user.role != "owner":
        raise HTTPException(status_code=403, detail="Only the workspace owner can approve or reject supplier bank-detail changes.")
    if change.status != "submitted":
        raise HTTPException(status_code=409, detail="Only supplier-submitted changes can be reviewed.")
    action = str(form.get("action", ""))
    supplier = _owned_supplier(db, change.business_id, change.supplier_id, user.workspace_id)
    if not supplier:
        raise HTTPException(status_code=404, detail="Supplier not found.")
    if action == "reject":
        change.status = "rejected"
        change.reviewed_by_id = user.id
        change.reviewed_at = utcnow()
        _audit(db, user.workspace_id, user.id, "supplier.change_rejected", f"Rejected proposed bank detail changes for {supplier.name}.", change.business_id)
    elif action == "approve":
        callback_method = str(form.get("callback_method", "")).strip()[:80]
        callback_evidence = str(form.get("callback_evidence", "")).strip()[:500]
        contact_is_available = (
            (callback_method == "known_phone" and bool(supplier.contact_phone))
            or (callback_method == "known_email" and bool(supplier.contact_email))
            or callback_method in {"bank_portal", "other_trusted_channel"}
        )
        if form.get("confirmed_callback") != "on" or callback_method not in {"known_phone", "known_email", "bank_portal", "other_trusted_channel"} or not contact_is_available or len(callback_evidence) < 8:
            return RedirectResponse(f"/businesses/{change.business_id}/suppliers/{supplier.id}/change-requests?message=Approval+requires+a+recorded+independent+callback+using+a+known+contact+and+an+evidence+note.", status_code=303)
        if not change.requested_account_ciphertext:
            raise HTTPException(status_code=400, detail="The submitted change has no payment account reference.")
        supplier.bank_name = change.requested_bank_name
        supplier.bank_country = change.requested_bank_country
        supplier.currency = change.requested_currency
        supplier.account_ciphertext = change.requested_account_ciphertext
        supplier.account_last4 = change.requested_account_last4
        supplier.beneficiary_name = change.requested_beneficiary_name
        # The approving user recorded independent callback verification above.
        supplier.is_verified = True
        supplier.verified_at = utcnow()
        change.status = "approved"
        change.callback_confirmed_at = utcnow()
        change.callback_confirmed_by_id = user.id
        change.callback_method = callback_method
        change.callback_evidence = callback_evidence
        change.reviewed_by_id = user.id
        change.reviewed_at = utcnow()
        _audit(db, user.workspace_id, user.id, "supplier.change_approved", f"Approved supplier payment detail changes for {supplier.name} after an independent callback.", change.business_id, {"supplier_id": supplier.id, "change_request_id": change.id})
    else:
        raise HTTPException(status_code=400, detail="Invalid review action.")
    db.commit()
    return RedirectResponse(f"/businesses/{change.business_id}/suppliers/{supplier.id}/change-requests?message=Change+request+{change.status}.", status_code=303)


@app.get("/incidents", response_class=HTMLResponse)
def incidents_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    incidents = db.scalars(select(FraudIncident).where(
        FraudIncident.workspace_id == user.workspace_id
    ).order_by(FraudIncident.created_at.desc())).all()
    for incident in incidents:
        incident.business_name = db.get(Business, incident.business_id).name if db.get(Business, incident.business_id) else "Client business"
    businesses = db.scalars(select(Business).where(Business.workspace_id == user.workspace_id).order_by(Business.name)).all()
    return _render(request, "incidents.html", {
        **_workspace_context(user, db), "incidents": incidents, "businesses": businesses,
        "message": request.query_params.get("message", ""), "access_active": _can_write(user.workspace),
    })


@app.post("/incidents")
async def create_incident(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    if not _can_write(user.workspace):
        return _access_error(request, user)
    business_raw = str(form.get("business_id", ""))
    if not business_raw.isdigit():
        return RedirectResponse("/incidents?message=Choose+a+client+business.", status_code=303)
    business = _owned_business(db, int(business_raw), user.workspace_id)
    if not business:
        raise HTTPException(status_code=404, detail="Business not found.")
    check = None
    check_raw = str(form.get("check_id", ""))
    if check_raw.isdigit():
        check = _owned_check(db, int(check_raw), user.workspace_id)
        if not check or check.business_id != business.id:
            raise HTTPException(status_code=400, detail="Linked check must belong to the selected client business.")
    title = str(form.get("title", "")).strip()[:180]
    if not title:
        return RedirectResponse("/incidents?message=Enter+an+incident+title.", status_code=303)
    try:
        amount = float(str(form.get("amount", "")).replace(",", "").strip()) if str(form.get("amount", "")).strip() else None
    except ValueError:
        amount = -1
    if amount is not None and (not math.isfinite(amount) or amount < 0 or amount > 1_000_000_000_000):
        return RedirectResponse("/incidents?message=Enter+a+valid+incident+amount.", status_code=303)
    currency = str(form.get("currency", business.default_currency)).strip().upper()[:3]
    if not _valid_currency(currency):
        return RedirectResponse("/incidents?message=Enter+a+valid+three-letter+currency.", status_code=303)
    incident = FraudIncident(
        workspace_id=user.workspace_id, business_id=business.id, check_id=check.id if check else None,
        created_by_id=user.id, title=title,
        incident_type=str(form.get("incident_type", "suspected_payment_fraud"))[:40],
        severity=str(form.get("severity", "high")) if str(form.get("severity", "high")) in {"low", "medium", "high", "critical"} else "high",
        amount=amount, currency=currency,
        transaction_reference=str(form.get("transaction_reference", "")).strip()[:120],
        payment_provider=str(form.get("payment_provider", "")).strip()[:120],
        reported_to=str(form.get("reported_to", "")).strip()[:180],
        description=str(form.get("description", "")).strip()[:2000],
    )
    db.add(incident)
    db.flush()
    db.add(IncidentAction(
        workspace_id=user.workspace_id, incident_id=incident.id, actor_user_id=user.id,
        action_type="incident_opened", note="Incident record created.",
    ))
    _audit(db, user.workspace_id, user.id, "incident.created", f"Created fraud incident: {title}.", business.id, {"incident_id": incident.id})
    db.commit()
    return RedirectResponse(f"/incidents/{incident.id}", status_code=303)


@app.get("/incidents/{incident_id}", response_class=HTMLResponse)
def incident_detail(incident_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    incident = _owned_incident(db, incident_id, user.workspace_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    business = _owned_business(db, incident.business_id, user.workspace_id)
    check = _owned_check(db, incident.check_id, user.workspace_id) if incident.check_id else None
    actions = db.scalars(select(IncidentAction).where(
        IncidentAction.incident_id == incident.id, IncidentAction.workspace_id == user.workspace_id
    ).order_by(IncidentAction.created_at.desc())).all()
    return _render(request, "incident_detail.html", {
        **_workspace_context(user, db), "incident": incident, "business": business,
        "check": check, "actions": actions, "message": request.query_params.get("message", ""),
    })


@app.post("/incidents/{incident_id}/actions")
async def add_incident_action(incident_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    form = await request.form()
    if not _form_csrf_ok(request, form):
        raise HTTPException(status_code=400, detail="Security token expired.")
    incident = _owned_incident(db, incident_id, user.workspace_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    action_type = str(form.get("action_type", "")).strip()
    allowed = {
        "bank_contacted", "payment_provider_reported", "recall_requested", "police_reported",
        "insurer_notified", "evidence_collected", "customer_notified", "status_changed",
    }
    if action_type not in allowed:
        raise HTTPException(status_code=400, detail="Unsupported incident action.")
    note = str(form.get("note", "")).strip()[:1000]
    incident_action = IncidentAction(
        workspace_id=user.workspace_id, incident_id=incident.id, actor_user_id=user.id,
        action_type=action_type, note=note,
    )
    db.add(incident_action)
    if action_type == "status_changed":
        new_status = str(form.get("status", "in_progress"))
        if new_status not in {"open", "in_progress", "closed"}:
            raise HTTPException(status_code=400, detail="Invalid incident status.")
        incident.status = new_status
    else:
        incident.status = "in_progress" if incident.status == "open" else incident.status
    _audit(db, user.workspace_id, user.id, "incident.action_added", f"Recorded incident action: {action_type.replace('_', ' ')}.", incident.business_id, {"incident_id": incident.id})
    db.commit()
    return RedirectResponse(f"/incidents/{incident.id}?message=Incident+timeline+updated.", status_code=303)


@app.get("/incidents/{incident_id}/evidence.zip")
def incident_evidence_pack(incident_id: int, request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    incident = _owned_incident(db, incident_id, user.workspace_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    business = _owned_business(db, incident.business_id, user.workspace_id)
    check = _owned_check(db, incident.check_id, user.workspace_id) if incident.check_id else None
    actions = db.scalars(select(IncidentAction).where(
        IncidentAction.incident_id == incident.id, IncidentAction.workspace_id == user.workspace_id
    ).order_by(IncidentAction.created_at.asc())).all()
    payload = {
        "incident": {
            "id": incident.id, "title": incident.title, "type": incident.incident_type,
            "severity": incident.severity, "status": incident.status,
            "amount": incident.amount, "currency": incident.currency,
            "transaction_reference": incident.transaction_reference,
            "payment_provider": incident.payment_provider, "reported_to": incident.reported_to,
            "description": incident.description, "created_at": incident.created_at.isoformat(),
            "business": business.name if business else "Client business",
        },
        "related_check": None if not check else {
            "id": check.id, "invoice_number": check.invoice_number, "amount": check.amount,
            "currency": check.currency, "risk_score": check.risk_score, "risk_level": check.risk_level,
            "risk_reasons": check.risk_reasons, "submitted_account_last4": check.submitted_account_last4,
            "document_sha256": check.document_sha256,
        },
        "timeline": [{
            "action_type": action.action_type, "note": action.note,
            "created_at": action.created_at.isoformat(), "actor_user_id": action.actor_user_id,
        } for action in actions],
        "export_note": "This evidence pack contains stored summaries and timeline metadata only. Original uploaded documents are not retained by VendorShield.",
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("incident.json", json.dumps(payload, indent=2, ensure_ascii=False))
        archive.writestr("readme.txt", "VendorShield AI incident evidence pack\n\nThis pack is a summary for use when contacting your bank, payment provider, insurer or authorities. It is not a formal forensic report and does not guarantee payment recovery. Contact your bank/payment provider immediately using official contact details.\n\nOriginal invoice uploads are not retained; the related check may include a SHA-256 hash and masked account suffix only.\n")
    buffer.seek(0)
    return Response(
        buffer.getvalue(), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="vendorshield-incident-{incident.id}-evidence.zip"'},
    )


@app.get("/country-verification", response_class=HTMLResponse)
def country_verification_page(request: Request, db: Session = Depends(get_db)):
    user = _current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    records = db.scalars(select(CountryVerificationRecord).where(
        CountryVerificationRecord.workspace_id == user.workspace_id
    ).order_by(CountryVerificationRecord.created_at.desc()).limit(30)).all()
    countries = [
        {"code": "GB", "name": "United Kingdom", "method": "IBAN length + MOD-97 checksum", "scope": "Format only; ownership requires a bank/payment-provider confirmation."},
        {"code": "IBAN", "name": "Supported IBAN-format countries", "method": "Country-specific IBAN length + MOD-97 checksum", "scope": "Format only; not bank ownership verification."},
        {"code": "US", "name": "United States", "method": "Manual / approved provider", "scope": "No universal public checksum for business account ownership."},
        {"code": "KE", "name": "Kenya", "method": "Manual bank confirmation", "scope": "Bank account formats vary; verify through a trusted bank channel."},
        {"code": "OTHER", "name": "Other countries", "method": "Provider required", "scope": "Connect an approved local verification provider before claiming ownership checks."},
    ]
    return _render(request, "country_verification.html", {
        **_workspace_context(user, db), "records": records, "countries": countries,
    })


# All advanced routes above intentionally remain within the existing workspace tenant.


@app.exception_handler(404)
async def not_found(request: Request, exc: Exception):
    return _render(request, "error.html", {"code": 404, "message": "The page you requested could not be found."}, 404)
