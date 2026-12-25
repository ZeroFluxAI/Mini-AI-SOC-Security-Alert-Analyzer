from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_systemd_api_unit_is_loopback_only_and_hardened():
    unit = (ROOT / "deploy" / "minisoc.service").read_text(encoding="utf-8")
    assert "--host 127.0.0.1" in unit
    assert "NoNewPrivileges=true" in unit
    assert "ProtectSystem=strict" in unit
    assert "ProtectHome=true" in unit
    assert "ReadWritePaths=/var/lib/minisoc" in unit
    assert "CapabilityBoundingSet=" in unit


def test_environment_template_contains_placeholder_not_a_working_secret():
    env = (ROOT / "deploy" / "minisoc.env.example").read_text(encoding="utf-8")
    assert "REPLACE_WITH_A_UNIQUE_RANDOM_TOKEN" in env
    assert "MINISOC_AI_ENABLED=0" in env
    assert "MINISOC_OLLAMA_URL=http://127.0.0.1:11434" in env
    assert "MINISOC_OLLAMA_INCIDENT_MODEL=minisoc-ai" in env
    assert "MINISOC_OLLAMA_QUERY_MODEL=minisoc-ai" in env
    assert "MINISOC_DB_PATH=/var/lib/minisoc/minisoc.db" in env


def test_nginx_proxy_example_requires_tls_and_applies_edge_limits():
    config = (ROOT / "deploy" / "nginx-minisoc.conf.example").read_text(encoding="utf-8")
    assert "listen 443 ssl" in config
    assert "ssl_protocols TLSv1.2 TLSv1.3" in config
    assert "client_max_body_size 8m" in config
    assert "limit_req zone=minisoc_api" in config
    assert "limit_conn minisoc_conn" in config
    assert "limit_req_status 429" in config
    assert "limit_conn_status 429" in config
    assert "proxy_pass http://127.0.0.1:8765" in config
    assert "proxy_set_header X-Forwarded-For $remote_addr" in config
    assert "proxy_set_header X-Forwarded-For $http_x_forwarded_for" not in config
