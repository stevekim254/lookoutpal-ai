# VendorShield AI — accountant + SME edition

VendorShield AI is a multi-tenant web application for small and medium-sized businesses, bookkeepers and accounting firms. It helps teams compare invoice payment instructions with supplier records, compare invoices with recorded purchase orders and delivery receipts, manage proposed supplier bank-detail changes, surface repeated supplier account references inside a firm's own portfolio, coordinate suspected-fraud response and retain review evidence.

> **Important:** VendorShield is decision-support and workflow software. It is not a bank, payment processor, identity-verification provider, credit bureau, insurer, law-enforcement service or guarantee against fraud. It does not independently prove that an account belongs to a supplier, confirm that goods physically arrived, recall payments, or guarantee recovery. Human checks and approved local verification services remain essential.

## Six product upgrades included

### 1. Accountant and SME client portfolio

- New workspaces can be configured for a direct business or accounting-firm use case.
- Accounting firms can create multiple client-business records, including client code, contact email and engagement reference.
- `/portfolio` provides a portfolio-level client register, supplier/check totals, high-risk check counts and open incident counts.
- Each business retains separate suppliers, invoices, procurement records and audit events inside the firm's workspace.
- Plan limits are enforced: Starter = 1 business, Business = 1 business, Accounting/Agency = 10 businesses.

### 2. Secure Supplier Change Room

- An authorized workspace user issues a random, single-use supplier submission link with a 48-hour expiry.
- The link is stored in the database as a SHA-256 token hash, not as the bearer token.
- The supplier submits its proposed new bank and beneficiary details through the public form. Proposed account details are encrypted before storage.
- The current supplier record stays unchanged until a workspace owner records an independent callback via previously stored contact details or another trusted channel and approves the request.
- Approval updates the supplier record and records the callback method, evidence note, reviewer and timestamps.
- The new link is shown for the firm to send manually. Transactional email delivery is not configured in this MVP.

### 3. Same-workspace Vendor Trust Intelligence Network

- The workspace owner can explicitly opt in under `/intelligence`.
- When enabled, VendorShield compares normalized encrypted supplier account references across the businesses in that workspace.
- Findings expose only supplier/client labels and the last four digits, never the full bank reference.
- Same-account matches are flagged for human review; they may be legitimate shared treasury or group accounts.
- No supplier information is compared across unrelated VendorShield customer workspaces. The owner should confirm the firm's contractual and privacy basis before enabling cross-client analysis.

### 4. Invoice-to-Delivery / procurement matching

- Users record purchase orders and delivery receipts for each business under `/businesses/{business_id}/procurement`.
- Invoice checks can be linked to a purchase order and delivery receipt.
- The check compares supplier links, currency, PO amount and recorded received amount.
- Amount tolerance is the greater of one currency unit or one percent.
- Material procurement mismatches and review findings contribute to the overall risk score and appear in the report.
- This compares records only; it does not confirm physical delivery, item quantity, quality or authenticity of a receiving note.

### 5. Fraud Emergency & Recovery Assistant

- Create an incident linked to a client business and optionally to an invoice check.
- Record severity, transaction reference, amount, bank/payment provider, reporting details and an incident description.
- Track response actions such as contacting the bank, reporting to the provider, requesting recall, notifying insurers or authorities and collecting evidence.
- Download a ZIP evidence pack containing an incident JSON summary, related check summary and response timeline.
- Original invoice uploads are not retained and are not included in the evidence export. Preserve originals separately and contact your bank/provider immediately using official contact details.

### 6. Country-aware bank reference assessment

- Country is detected from the supplier bank country or client business country.
- Configured IBAN countries receive country-length and MOD-97 checksum checks when the value is presented as an IBAN.
- Domestic/local references are not incorrectly rejected just because they are not an IBAN; they are marked for manual/provider confirmation.
- US business account references require manual or approved-provider confirmation; this app does not claim to verify account ownership.
- Kenya bank-account formats are marked for manual bank confirmation because formats differ by institution.
- Unsupported countries are identified as requiring an approved local provider.
- `/country-verification` shows current coverage and recent assessment records. No live bank-ownership verification provider is connected by default.

## Existing MVP features retained

- Email/password authentication and 14-day Starter trial.
- Workspace-level data isolation.
- Owner-created single-use team invitations (48-hour expiry) and plan seat limits.
- Encrypted supplier bank references with masked display.
- Supplier records can be edited and re-verified.
- Invoice/payment checks from PDF, DOCX, TXT, CSV and EML files or manual details.
- Upload processing is in memory; the original file is not stored in the database or app persistent storage.
- Rule-based risk findings for unknown/unverified suppliers, account mismatch, bank/beneficiary mismatch, sender-domain mismatch, duplicate invoices and opt-in workspace account reuse.
- Optional OpenAI-assisted field extraction through the Responses API. It is disabled by default. When enabled, extracted text is sent to the configured API; requests set `store=false`.
- Stripe Checkout, Customer Portal and signed subscription webhooks.
- CSV invoice-check export, audit event history, Railway Docker deployment and `/health` endpoint.

## Application screens

| Path | Function |
|---|---|
| `/dashboard` | Workspace overview |
| `/portfolio` | Multi-client accounting/business portfolio |
| `/businesses` | Create and manage client businesses |
| `/businesses/{id}/suppliers` | Supplier directory |
| `/businesses/{id}/suppliers/{supplier_id}/change-requests` | Supplier change room and approvals |
| `/businesses/{id}/procurement` | Purchase orders and delivery receipts |
| `/checks/new` | Create invoice/payment check |
| `/checks/{id}` | Risk report, procurement match and country assessment |
| `/intelligence` | Opt-in same-workspace supplier intelligence |
| `/incidents` | Incident register and creation |
| `/incidents/{id}` | Response timeline and evidence export |
| `/country-verification` | Country rules and assessment history |
| `/team` | Team invitations (owner only) |
| `/billing` | Subscription plan and Stripe setup |

## Technical architecture

- Python 3.12
- FastAPI + Jinja2 server-rendered templates
- SQLAlchemy 2.x
- SQLite for local development; PostgreSQL for Railway production
- Fernet encryption for supplier bank references, derived from `ENCRYPTION_KEY`
- Scrypt password hashing
- Signed session cookies and CSRF form tokens
- Stripe Checkout and webhook integration
- Optional OpenAI extraction
- Dockerfile + Railway health-check configuration

All new workflow tables are declared in SQLAlchemy metadata. `Base.metadata.create_all()` creates missing tables on startup; it does not alter existing table columns. For this release, existing models are extended by adding new tables only. Before future column changes or more complex schema evolution in production, introduce Alembic migrations.

## Run locally

Requires Python 3.12+.

```bash
# Windows PowerShell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env

# macOS/Linux
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
```

Generate two different secrets:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Run it twice and set `SECRET_KEY` and `ENCRYPTION_KEY` in `.env`. Keep `ENCRYPTION_KEY` backed up securely: losing or changing it makes already-encrypted supplier bank references unreadable.

Start the application:

```bash
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>.

## Run tests

```bash
pytest -q
python -m compileall -q app tests
```

The automated suite covers authentication/password security, encryption, invoice extraction, risk scoring, signup/business/supplier flows, supplier editing, tenant isolation, invitations, billing webhooks, portfolio setup, purchase-order and delivery matching, supplier change links and callback approval, opt-in same-workspace intelligence, incident timelines/evidence ZIP export and country-format rules.

## Deploy to GitHub and Railway

### 1. Push to a private GitHub repository

Extract the source ZIP, open a terminal in the project folder, then run:

```bash
git init
git add .
git commit -m "VendorShield AI accountant and SME release"
git branch -M main
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/vendorshield-ai.git
git push -u origin main
```

Replace `YOUR_GITHUB_USERNAME`. The `.gitignore` excludes `.env`, databases, caches and virtual environments. Never commit production secrets.

### 2. Deploy on Railway

1. Create a Railway project.
2. Add a PostgreSQL service.
3. Add a service from the GitHub repository; deploy from the repository root so Railway detects `Dockerfile`.
4. Generate a public HTTPS domain for the app service.
5. Add the environment variables below to the app service.
6. Ensure `APP_BASE_URL` exactly matches the public HTTPS domain.

Required production variables:

```env
APP_ENV=production
SECRET_KEY=<long-random-secret-1>
ENCRYPTION_KEY=<different-long-random-secret-2>
COOKIE_SECURE=true
APP_BASE_URL=https://YOUR-RAILWAY-DOMAIN
DATABASE_URL=${{Postgres.DATABASE_URL}}
```

The startup check rejects production configuration without distinct strong secrets, HTTPS, secure cookies and PostgreSQL.

### 3. Enable Stripe subscriptions

Create recurring USD prices in Stripe for Starter ($19/month), Business ($49/month) and Accounting/Agency ($99/month). Add:

```env
STRIPE_SECRET_KEY=<Stripe secret key>
STRIPE_WEBHOOK_SECRET=<webhook signing secret>
STRIPE_PRICE_STARTER=<Starter Price ID>
STRIPE_PRICE_BUSINESS=<Business Price ID>
STRIPE_PRICE_AGENCY=<Accounting/Agency Price ID>
```

Configure this Stripe webhook URL:

```text
https://YOUR-RAILWAY-DOMAIN/webhooks/stripe
```

Subscribe to `checkout.session.completed`, `customer.subscription.updated` and `customer.subscription.deleted`. Test in Stripe test mode first.

### 4. Optional OpenAI extraction

AI extraction is off by default. To enable:

```env
ENABLE_AI_ANALYSIS=true
OPENAI_API_KEY=<your API key>
OPENAI_MODEL=<model available to your API account>
```

Review privacy and data-processing requirements before sending invoice text to an external AI provider. The app processes uploads in memory but, when AI is enabled, extracted text is sent to the configured provider.

## Important production limitations and controls

- Supplier change links are displayed to the workspace user for manual sharing. Email delivery is not implemented.
- Public supplier links are bearer links: protect them, send only through known trusted channels and do not publish them in chats or tickets.
- Callback confirmation is a human-recorded control. VendorShield cannot make or prove the callback for you.
- Same-workspace supplier intelligence is opt-in and intended for client records managed under one firm's workspace. Do not enable it without the appropriate client authorization and legal basis.
- Country format checks do not establish account ownership. No bank API, Confirmation of Payee/Verification of Payee, Kenyan bank API or global bank-data provider is connected in this release.
- OCR for image-only/scanned invoices is not included.
- Uploaded original documents are not retained; users should keep originals in their own approved document system.
- There is no direct payment initiation, payment blocking, payment recall, fraud-loss insurance or guarantee of recovery.
- This release is an MVP, not independently penetration-tested or certified. Before processing real customer payment data at scale, arrange an independent security review, privacy/legal review, backup/restore test, rate limiting and production monitoring.
- Account recovery, automated email delivery, line-item quantity matching, external bank-provider integrations and direct accounting-platform integrations remain future integrations.

## Product positioning

VendorShield is designed to sit alongside existing accounting software. Its differentiation is the combined workflow for accountants and SMEs: portfolio management, controlled supplier bank changes, same-firm supplier intelligence, invoice-to-procurement comparisons, incident evidence management and transparent country-aware checks.
