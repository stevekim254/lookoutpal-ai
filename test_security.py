import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-long-enough-for-unit-tests")
os.environ.setdefault("ENCRYPTION_KEY", "test-encryption-key-long-enough-for-unit-tests")

from app.security import decrypt_text, encrypt_text, hash_password, verify_password


def test_password_hash_round_trip():
    stored = hash_password("CorrectHorseBattery1")
    assert stored.startswith("scrypt$")
    assert verify_password("CorrectHorseBattery1", stored)
    assert not verify_password("wrong-password", stored)


def test_encryption_round_trip():
    encrypted = encrypt_text("GB29NWBK60161331926819")
    assert encrypted != "GB29NWBK60161331926819"
    assert decrypt_text(encrypted) == "GB29NWBK60161331926819"


def test_empty_values_are_supported():
    assert encrypt_text("") == ""
    assert decrypt_text("") == ""



def test_password_length_is_bounded():
    import pytest

    with pytest.raises(ValueError):
        hash_password("x" * 129)
    stored = hash_password("A-valid-password-123")
    assert not verify_password("x" * 129, stored)
