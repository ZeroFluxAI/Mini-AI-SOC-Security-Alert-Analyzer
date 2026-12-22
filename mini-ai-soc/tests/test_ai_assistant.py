from src.ai_assistant import _local_ollama_url, check_ollama_availability, query_ollama_advisory


def test_ollama_endpoint_accepts_loopback_only():
    assert _local_ollama_url("http://localhost:11434/") == "http://localhost:11434"
    assert _local_ollama_url("http://127.0.0.1:11434") == "http://127.0.0.1:11434"


def test_ollama_endpoint_rejects_remote_host():
    try:
        _local_ollama_url("http://example.com:11434")
    except ValueError as exc:
        assert "loopback" in str(exc)
    else:
        raise AssertionError("remote Ollama endpoint was accepted")


def test_availability_check_does_not_contact_remote_host():
    assert check_ollama_availability("http://example.com:11434") is False


def test_advisory_disables_non_loopback_endpoint():
    result = query_ollama_advisory({}, None, base_url="http://example.com:11434")
    assert "disabled" in result
