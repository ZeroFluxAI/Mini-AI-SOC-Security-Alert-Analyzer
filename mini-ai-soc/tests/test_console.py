import importlib.util
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest


CONSOLE_PATH = Path(__file__).resolve().parents[1] / "console.py"
SPEC = importlib.util.spec_from_file_location("minisoc_console", CONSOLE_PATH)
CONSOLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONSOLE)
validate_api_url = CONSOLE.validate_api_url


def test_console_accepts_loopback_http_and_remote_https():
    assert validate_api_url("http://127.0.0.1:8765/") == "http://127.0.0.1:8765"
    assert validate_api_url("https://soc.example.org") == "https://soc.example.org"


def test_console_rejects_remote_plain_http_and_embedded_credentials():
    with pytest.raises(ValueError, match="HTTPS"):
        validate_api_url("http://soc.example.org:8765")
    with pytest.raises(ValueError, match="without credentials"):
        validate_api_url("https://analyst:secret@soc.example.org")


def test_api_console_starts_without_connecting_or_exceptions():
    app = AppTest.from_file(str(CONSOLE_PATH), default_timeout=10).run()
    assert not app.exception
    assert any("Start the Mini SOC API" in item.value for item in app.info)
