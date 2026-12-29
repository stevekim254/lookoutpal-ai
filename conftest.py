import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-long-enough-for-unit-tests")
os.environ.setdefault("ENCRYPTION_KEY", "test-encryption-key-long-enough-for-unit-tests")
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("COOKIE_SECURE", "false")

import tempfile

_test_db = os.path.join(tempfile.gettempdir(), f"vendorshield-tests-{os.getpid()}.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_test_db}")
