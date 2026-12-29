from __future__ import annotations

import re

IBAN_COUNTRIES = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BE": 16, "BA": 20,
    "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18,
    "DO": 28, "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22, "DE": 22,
    "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26, "IE": 22,
    "IL": 23, "IT": 27, "JO": 30, "KZ": 20, "KW": 30, "LV": 21, "LB": 28,
    "LI": 21, "LT": 20, "LU": 20, "MK": 19, "MT": 31, "MR": 27, "MU": 30,
    "MD": 24, "MC": 27, "ME": 22, "NL": 18, "NO": 15, "PK": 24, "PS": 29,
    "PL": 28, "PT": 25, "QA": 29, "RO": 24, "SM": 27, "SA": 24, "RS": 22,
    "SK": 24, "SI": 19, "ES": 24, "SE": 24, "CH": 21, "TN": 24, "TR": 26,
    "AE": 23, "GB": 22, "VG": 24,
}


def _iban_valid(value: str, country: str) -> tuple[bool, str]:
    compact = re.sub(r"\s+", "", (value or "")).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]+", compact):
        return False, "IBAN must start with two letters, two check digits and the country-specific account string."
    if compact[:2] != country:
        return False, "IBAN country prefix does not match the selected country."
    expected = IBAN_COUNTRIES.get(country)
    if expected and len(compact) != expected:
        return False, f"IBAN length for {country} should be {expected} characters."
    rearranged = compact[4:] + compact[:4]
    expanded = "".join(str(int(ch, 36)) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for char in expanded:
        remainder = (remainder * 10 + int(char)) % 97
    if remainder != 1:
        return False, "IBAN checksum is invalid. This checks format only, not account ownership."
    return True, "IBAN structure and checksum are valid. The account holder and payment status have not been verified."


def _aba_valid(value: str) -> bool:
    digits = re.sub(r"\D", "", value or "")
    if not re.fullmatch(r"\d{9}", digits):
        return False
    weights = (3, 7, 1) * 3
    return sum(int(digit) * weight for digit, weight in zip(digits, weights)) % 10 == 0


COUNTRY_NAMES = {
    "UNITED KINGDOM": "GB", "UK": "GB", "GREAT BRITAIN": "GB", "UNITED STATES": "US",
    "UNITED STATES OF AMERICA": "US", "USA": "US", "KENYA": "KE", "GERMANY": "DE",
    "FRANCE": "FR", "NETHERLANDS": "NL", "IRELAND": "IE", "SPAIN": "ES",
    "ITALY": "IT", "BELGIUM": "BE", "AUSTRALIA": "AU", "CANADA": "CA",
    "SOUTH AFRICA": "ZA", "NIGERIA": "NG", "GHANA": "GH", "UGANDA": "UG",
    "TANZANIA": "TZ", "UNITED ARAB EMIRATES": "AE", "UAE": "AE",
}


def country_code(country: str) -> str:
    raw = (country or "").strip().upper()
    if len(raw) == 2 and raw.isalpha():
        return raw
    return COUNTRY_NAMES.get(raw, "")


def assess_account_format(country: str, account: str) -> dict[str, str]:
    """Country-specific syntactic checks only; never represents bank ownership verification."""
    country = country_code(country)
    value = (account or "").strip()
    if not value:
        return {
            "format_status": "missing", "method": "no_account_supplied",
            "message": "No payment account was supplied, so no format check was possible.",
            "provider_status": "not_connected",
        }
    if country in IBAN_COUNTRIES:
        compact = re.sub(r"\s+", "", value).upper()
        # These countries also commonly use domestic account/routing formats.
        # Do not reject a domestic local reference merely because it is not an IBAN.
        if not compact.startswith(country):
            return {
                "format_status": "manual_required", "method": "local_account_or_iban_manual",
                "message": f"{country} may use IBAN and/or domestic bank details. This reference is not presented as an IBAN; confirm the appropriate local account format and ownership through the bank or an approved provider.",
                "provider_status": "not_connected",
            }
        valid, message = _iban_valid(value, country)
        return {
            "format_status": "format_valid" if valid else "format_invalid",
            "method": "iban_mod97", "message": message,
            "provider_status": "not_connected",
        }
    if country == "US":
        # A US business deposit account number has no universal public checksum.
        # Do not mislabel an arbitrary account number as a verified ABA routing number.
        compact = re.sub(r"\D", "", value)
        return {
            "format_status": "manual_required" if 4 <= len(compact) <= 17 else "format_invalid",
            "method": "us_bank_provider_or_callback",
            "message": "US business account ownership and account-number validity require confirmation through the bank, an eligible verification provider, or a trusted callback. This format check does not validate account ownership." if 4 <= len(compact) <= 17 else "Enter a plausible 4–17 digit US account reference, then verify it independently through the bank or an approved provider.",
            "provider_status": "not_connected",
        }
    if country == "KE":
        compact = re.sub(r"[^A-Za-z0-9]", "", value)
        return {
            "format_status": "manual_required" if len(compact) >= 4 else "format_invalid",
            "method": "kenya_manual_bank_confirmation",
            "message": "Kenyan bank account formats vary by institution. Confirm ownership with the bank or through an approved provider; this app cannot validate the account from its number alone." if len(compact) >= 4 else "Enter at least four account characters.",
            "provider_status": "not_connected",
        }
    return {
        "format_status": "provider_required", "method": "country_provider_required",
        "message": "No country-specific format rule is configured. Use an approved local bank or payment-provider verification service.",
        "provider_status": "not_connected",
    }
