# VendorShield AI — Complete Upgrade Notes

This release upgrades the original VendorShield MVP for both direct SMEs and accounting firms. Accounting firms receive a multi-client portfolio; direct SMEs use the same workspace model with one business.

## Six product upgrades

1. **Accountant + SME portfolio** — client business profiles, per-business supplier/check/incident totals, workspace isolation, client engagement metadata and plan limits.
2. **Secure Supplier Change Room** — single-use, expiring supplier links; supplier-submitted proposed bank details; no change to the active supplier record until an owner records an independent callback and approves. Proposed bank references are encrypted at rest.
3. **Supplier Trust Intelligence Network** — opt-in, same-workspace cross-client matching of supplier account references. The display is masked and it never queries or shares with other workspaces. It is a signal for human review, not proof of fraud.
4. **Invoice-to-Procurement Matching** — invoice amount/currency/supplier checks against purchase orders and delivery receipts; discrepancies feed into the check risk score and audit record.
5. **Fraud Emergency & Recovery Assistant** — incident register, response-action timeline and downloadable ZIP evidence summary. It does not contact banks, submit recalls or guarantee recovery; original uploaded documents are not retained by the current app.
6. **Country-aware payment-detail assessment** — IBAN syntax/length/checksum where supported; explicit manual/provider-required status for local formats such as US and Kenya. Format validation never proves bank-account ownership.

## Important capability boundaries

- Supplier links and team invitations are displayed for manual sharing; no outbound email provider is integrated.
- Country-aware checks are not live bank-ownership verification. A verified local bank/payment provider integration must be contracted, configured and tested before claiming ownership validation.
- Cross-client intelligence is limited to one accounting workspace and is disabled until an owner opts in.
- Matching cannot establish that goods physically arrived, were the correct quality, or were accepted; the user must verify delivery evidence.
- Incident evidence exports are summaries and audit metadata, not formal forensic reports.
- Treat all risk outputs as decision support. Maintain human verification and payment approval controls.

## Validation

See `QA_REPORT.md` for the exact local checks, test count and integrations that were not tested against live external accounts.
