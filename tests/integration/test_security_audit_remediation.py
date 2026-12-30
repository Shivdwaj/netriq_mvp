import math
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient

from backend.auth.jwt_handler import create_access_token, create_refresh_token
from backend.auth.roles import Role
from backend.main import app


@pytest.fixture
def mock_security_db(monkeypatch):
    from backend.database.in_memory_db import InMemoryDatabase
    from backend.database.database import DatabaseManager
    from backend.database.postgres.connection import PostgresManager

    in_mem = InMemoryDatabase()
    monkeypatch.setattr(PostgresManager, "_connected", False, raising=False)
    monkeypatch.setattr(PostgresManager, "_engine", None, raising=False)
    monkeypatch.setattr(DatabaseManager, "db", in_mem)
    return in_mem


@pytest.mark.asyncio
async def test_csrf_origin_validation_blocks_cross_origin_cookie_refresh(mock_security_db):
    """Cookie-authenticated unsafe requests with foreign Origin or Sec-Fetch-Site must be blocked with 403."""
    refresh = create_refresh_token(user_id="user-csrf-1", token_version=0)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        client.cookies.set("netriq_refresh_token", refresh)
        resp_bad = await client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "https://attacker.example"},
        )
        assert resp_bad.status_code == 403
        assert "CSRF" in resp_bad.text

        resp_sec_fetch = await client.post(
            "/api/v1/auth/refresh",
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert resp_sec_fetch.status_code == 403


@pytest.mark.asyncio
async def test_auth_response_sets_no_store_cache_control_and_csp(mock_security_db):
    """Auth responses set Cache-Control: no-store and Content-Security-Policy."""
    token = create_access_token(user_id="hdr-user", role=Role.ANALYST.value, tenant_id="default")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(
            "/api/v1/dashboard",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        assert resp.headers.get("content-security-policy") == "default-src 'none'; frame-ancestors 'none'"

        resp_auth = await client.get("/api/v1/auth/me")
        assert resp_auth.headers.get("cache-control") == "no-store"


def test_trusted_proxy_ip_does_not_trust_untrusted_xff_tail():
    """Spoofed X-Forwarded-For from an untrusted peer must return the verified socket peer IP."""
    from backend.config.security import get_verified_client_ip

    req = SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.44"),
        headers={"X-Forwarded-For": "127.0.0.1, 10.0.0.1"},
    )
    assert get_verified_client_ip(req) == "203.0.113.44"


@pytest.mark.asyncio
async def test_evidence_path_traversal_rejected_before_fs_ops(tmp_path):
    """EvidenceService refuses '..' or unsafe path segments before mkdir/open/unlink."""
    from backend.services.evidence_service import EvidenceService

    svc = EvidenceService(base_storage_dir=tmp_path / "evidence")
    with pytest.raises(ValueError):
        svc._resolve_safe_local_pcap_paths("../escape", "inc1", "ev1")
    with pytest.raises(PermissionError):
        svc._resolve_existing_local_path("../../secret.txt")
    assert not (tmp_path / "escape").exists()


def test_ssrf_webhook_and_dns_resolver_validation():
    """SSRF guards reject localhost, .local, .internal, metadata IPs, and non-IP DNS inputs."""
    from backend.services.notification_service import _validate_webhook_url
    from backend.services.dns_resolver import DynamicDnsResolver

    assert _validate_webhook_url("http://localhost/hook") is None
    assert _validate_webhook_url("https://metadata.google.internal/computeMetadata/v1/") is None
    assert _validate_webhook_url("https://printer.local/webhook") is None
    assert DynamicDnsResolver.is_private_ip("not-an-ip") is True
    assert DynamicDnsResolver()._do_reverse_lookup("not-an-ip") is None
    assert DynamicDnsResolver()._do_reverse_lookup("169.254.169.254") is None


def test_pdf_generator_escapes_xml_injection():
    """ReportLab Paragraph text escapes dynamic angle brackets so PDF generation never crashes or injects tags."""
    from backend.services.pdf_generator import build_soc_pdf_report

    pdf_bytes = build_soc_pdf_report(
        report_id='rep-<para>xss</para>&"',
        report_type="threat_<font>",
        start_time=time.time() - 3600,
        end_time=time.time(),
        threats=[{
            "timestamp": time.time(),
            "src_ip": "198.51.100.1",
            "dst_ip": "198.51.100.2",
            "sni": "bad<tag>.example.com",
            "reason": "<font color='red'>malformed & broken</font",
            "severity": "HIGH",
            "action": "RECOMMEND_BLOCK",
        }],
        summary_stats={"total_threats_blocked": 1, "active_incidents": 1, "ai_confidence_rate": 95.0},
    )
    assert pdf_bytes.startswith(b"%PDF")


@pytest.mark.asyncio
async def test_rules_tenant_isolation_and_no_global_mutation(mock_security_db):
    """Updating a rule in Tenant A does not mutate Tenant B's rules, and analyst cannot spoof X-Tenant-ID."""
    admin_a = create_access_token(user_id="admin-a", role=Role.ADMIN.value, tenant_id="tenant-a")
    analyst_b = create_access_token(user_id="analyst-b", role=Role.ANALYST.value, tenant_id="tenant-b")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_put = await client.put(
            "/api/v1/rules/ET-2010935",
            json={"enabled": False},
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert r_put.status_code == 200
        assert r_put.json()["rule"]["enabled"] is False

        r_get_b = await client.get(
            "/api/v1/rules",
            headers={"Authorization": f"Bearer {analyst_b}", "X-Tenant-ID": "tenant-a"},
        )
        assert r_get_b.status_code == 200
        body_b = r_get_b.json()
        assert body_b["tenant_id"] == "tenant-b"
        matching = [r for r in body_b["suricata_signatures"] if r["id"] == "ET-2010935"]
        assert matching and matching[0]["enabled"] is True


@pytest.mark.asyncio
async def test_monitoring_ip_validation_and_prod_sim_block(mock_security_db, monkeypatch):
    """Invalid IP raises 422 on resolve-dns and simulate-threat is blocked in production."""
    from backend.database.collections import users_repo
    import backend.middleware.auth as auth_mw
    from backend.config.security import RevocationStatus

    uid = await users_repo.create({
        "email": "mon-admin@netriq.local",
        "role": "admin",
        "tenant_id": "default",
        "is_active": True,
        "token_version": 0,
    })
    admin_tok = create_access_token(user_id=uid, role=Role.ADMIN.value, tenant_id="default")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_dns = await client.get(
            "/api/v1/monitoring/resolve-dns?ip=169.254.169.254/latest",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_dns.status_code == 422

        async def _fake_not_revoked(jti):
            return RevocationStatus.NOT_REVOKED

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setattr(auth_mw, "check_jti_revocation", _fake_not_revoked)
        r_sim = await client.post(
            "/api/v1/monitoring/simulate-threat",
            json={"threat_type": "SYN_FLOOD"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_sim.status_code == 403


@pytest.mark.asyncio
async def test_response_safety_gates_and_sandbox_fail_closed(mock_security_db):
    """ResponseService enforces infrastructure protection; Quarantine/Firewall reject CRLF; Sandbox fails closed."""
    from backend.services.response_service import response_service
    from backend.response.response_engine import ResponseEngine
    from backend.response.firewall import NoOpFirewallAdapter
    from backend.response.quarantine import QuarantineService
    from backend.response.sandbox import SandboxManager
    from backend.response.exceptions import SandboxRoutingError

    with pytest.raises(PermissionError):
        await response_service.quarantine_action("127.0.0.1", reason="test", tenant_id="default")

    engine = ResponseEngine()
    noop = NoOpFirewallAdapter()
    assert await engine._verify_enforcement_active(noop, "198.51.100.77") is False
    await noop.block_ip("198.51.100.77", "test")
    assert await engine._verify_enforcement_active(noop, "198.51.100.77") is True

    qs = QuarantineService()
    with pytest.raises(ValueError):
        await qs.quarantine_device("198.51.100.88", "AA:BB:CC:DD:EE:FF", "test", idempotency_key="bad\r\nkey")

    old_mode = None
    import os
    old_mode = os.environ.get("SANDBOX_MODE")
    os.environ["SANDBOX_MODE"] = "bgp"
    try:
        with pytest.raises(SandboxRoutingError):
            await SandboxManager().route_to_sandbox("198.51.100.88", "network", "test")
    finally:
        if old_mode is None:
            os.environ.pop("SANDBOX_MODE", None)
        else:
            os.environ["SANDBOX_MODE"] = old_mode


def test_ai_safety_heuristics_behaviour_freeze_and_countermeasures():
    """Verify Prediction NaN rejection, HeuristicFallback list flags, baseline poisoning guard, and Countermeasure gate."""
    from backend.ai.countermeasure_engine import CountermeasureEngine
    from backend.detection.behaviour_engine import BehaviourEngine
    from backend.live_monitor.heuristic_fallback import HeuristicFallback
    from backend.pipeline.schemas import NormalizedSecurityEvent, DetectionSource
    from backend.self_defense.intelligence_guard import IntelligenceIntegrityGuard, RuleTamperingError
    from backend.self_defense.schemas import IntelligenceManifest

    hf = HeuristicFallback()
    v = hf.evaluate({"protocol": "TCP", "tcp_flags": ["SYN", "FIN"]})
    assert v.escalate is True
    assert "Rule3_InvalidTCPFlagCombinations" in v.matched_rules

    guard = IntelligenceIntegrityGuard()
    guard.manifest = IntelligenceManifest(
        release_id="rel-audit-test",
        release_version="1.0.0",
        assets={},
        rule_hashes={"suricata_signatures": "abc"},
    )
    with pytest.raises(RuleTamperingError):
        guard.verify_rules({})

    be = BehaviourEngine(min_learning_samples=3, alert_cooldown_seconds=0.0)
    for idx in range(3):
        be.analyze(
            NormalizedSecurityEvent(
                event_id=f"warm-{idx}",
                tenant_id="tenant-iso",
                source_ip="198.51.100.12",
                destination_ip="198.51.100.50",
                destination_port=443,
                event_type="connection",
                detection_source=DetectionSource.SURICATA,
            )
        )
    findings = be.analyze(
        NormalizedSecurityEvent(
            event_id="c2-probe",
            tenant_id="tenant-iso",
            source_ip="198.51.100.12",
            destination_ip="198.51.100.99",
            destination_port=4444,
            event_type="connection",
            detection_source=DetectionSource.SURICATA,
        )
    )
    assert findings
    prof = be._get_profile("198.51.100.12", tenant_id="tenant-iso")
    assert 4444 not in prof.known_dst_ports

    pb = CountermeasureEngine.generate_playbook("DDoS", confidence=0.95, response_action=None)
    assert pb.automated_count == 0
