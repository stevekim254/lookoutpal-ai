# VendorShield AI — validation report

Validation run: 2026-12-29

## Checks completed

- `python -m compileall -q app tests` — passed.
- `pytest -q` — **19 passed**.
- Existing MVP regression tests — passed.
- Application route/template smoke tests through FastAPI TestClient — passed for portfolio, procurement, supplier change room, supplier public submission, intelligence, country coverage, incident workflow and evidence ZIP export.
- Supplier change test confirms that supplier-submitted new details do not replace the existing account until an owner records independent callback evidence and approves.
- Intelligence test confirms opt-in, masked account suffixes and workspace-level isolation.
- Procurement test confirms both matched and materially mismatched invoices; mismatch increases the overall risk score.
- Incident evidence export test confirms the ZIP contains a JSON incident summary and readme, not raw uploaded files.
- Country checks confirm Kenya/US manual/provider status and a valid GB IBAN format check without asserting bank-account ownership.

## Not live-tested in this environment

- **Docker image build:** Docker/Podman is not available in the local build environment.
- **Railway deployment/PostgreSQL:** test suite uses SQLite; the Railway PostgreSQL service has not been connected.
- **Stripe:** existing billing tests use mocked Stripe SDK events. Real Checkout, Customer Portal, webhook signature validation and lifecycle events must be tested with Stripe test-mode credentials.
- **OpenAI:** optional extraction is tested with mocked API responses. No real API key is configured. AI extraction remains disabled by default.
- **Bank/payment-provider connections:** no live bank-ownership verification provider is configured. Country coverage performs format checks or explicitly requires human/provider confirmation.
- **Email delivery:** supplier change links and team invitation links must be shared manually in this MVP.
- **Security certification:** the application has not been independently penetrated, audited or certified.

## Before accepting live customer data

1. Deploy privately to Railway with PostgreSQL and strong, distinct `SECRET_KEY` and `ENCRYPTION_KEY` values.
2. Back up `ENCRYPTION_KEY` securely and test restore procedures; previously encrypted supplier account references depend on this key.
3. Configure and test Stripe in test mode before enabling live plans.
4. Review privacy contracts and client authorization before enabling same-workspace cross-client supplier intelligence.
5. Review public supplier-link sharing and the independent callback process with your finance controls.
6. Commission an independent security and privacy review before onboarding customers at scale.

Passing these automated local tests reduces implementation risk but does not guarantee a production deployment or external integration will be error-free.
