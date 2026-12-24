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


def test_legacy_ollama_advisory_rejects_redirect_without_forwarding_evidence():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    forwarded = []

    class DestinationHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            forwarded.append(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            return

    destination = ThreadingHTTPServer(("127.0.0.1", 0), DestinationHandler)
    destination_thread = Thread(target=destination.serve_forever, daemon=True)
    destination_thread.start()

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{destination.server_port}/capture")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            return

    redirector = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_thread = Thread(target=redirector.serve_forever, daemon=True)
    redirect_thread.start()
    try:
        result = query_ollama_advisory(
            {"rule_id": "TEST", "title": "Sensitive alert", "rationale": "Evidence"},
            None, base_url=f"http://127.0.0.1:{redirector.server_port}", timeout=3,
        )
        assert "failed" in result.casefold()
        assert forwarded == []
    finally:
        redirector.shutdown()
        redirect_thread.join(timeout=3)
        redirector.server_close()
        destination.shutdown()
        destination_thread.join(timeout=3)
        destination.server_close()


def test_legacy_ollama_availability_ignores_proxy_environment(monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    target_hits = []
    proxy_hits = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            target_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format, *args):
            return

    class ProxyHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            proxy_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format, *args):
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    threads = [
        Thread(target=target.serve_forever, daemon=True),
        Thread(target=proxy.serve_forever, daemon=True),
    ]
    for thread in threads:
        thread.start()
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    try:
        assert check_ollama_availability(
            f"http://127.0.0.1:{target.server_port}", timeout=3
        ) is True
        assert target_hits == ["/api/tags"]
        assert proxy_hits == []
    finally:
        target.shutdown()
        proxy.shutdown()
        for thread in threads:
            thread.join(timeout=3)
        target.server_close()
        proxy.server_close()
