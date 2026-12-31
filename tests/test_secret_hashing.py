import hashlib
import hmac

from app.main import CONFIG, oauth_secret_hash, recovery_hash, secret_hash, token_hash


def expected(value: str) -> str:
    key = str(CONFIG["password_pepper"]).encode("utf-8")
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def test_secret_hashes_use_hmac_sha256():
    assert secret_hash("fixture-secret") == expected("fixture-secret")
    assert oauth_secret_hash("fixture-secret") == expected("fixture-secret")
    assert token_hash("fixture-token") == expected("fixture-token")
    assert recovery_hash("ab-cd") == expected("ABCD")
