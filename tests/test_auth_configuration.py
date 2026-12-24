import pytest

from minisoc.auth import ApiKeyAuthenticator


def test_environment_rejects_duplicate_api_key_entries(monkeypatch):
    key = "a" * 40
    monkeypatch.setenv(
        "MINISOC_API_TOKENS",
        f"{key}=admin:first,{key}=viewer:second",
    )
    with pytest.raises(ValueError, match="duplicate"):
        ApiKeyAuthenticator()


def test_environment_rejects_malformed_api_key_entries(monkeypatch):
    monkeypatch.setenv("MINISOC_API_TOKENS", "not-a-valid-entry")
    with pytest.raises(ValueError, match="key=role"):
        ApiKeyAuthenticator()
