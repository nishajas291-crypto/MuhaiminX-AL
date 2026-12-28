"""Tests for Part 2 Web Dashboard, Part 5 Mobile CFO App, and Part 6 Cloud Deployment configs."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import yaml

from backend.server import create_app


ROOT = Path(__file__).resolve().parent.parent


def test_part2_web_dashboard_served(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "web.db", uploads_dir=tmp_path / "u", seed_demo_data=False))
    res = client.get("/")
    assert res.status_code == 200
    html = res.text
    for required in (
        "Invoice Upload",
        "Anomaly Viewer",
        "Approval Workflow",
        "Vendor Risk Profile",
        "Analytics Dashboard",
        "CFO",
        "Finance",
        "Compliance",
        "Admin",
        "theme-toggle",
    ):
        assert required in html
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200


def test_part5_mobile_cfo_pwa_served(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "mob.db", uploads_dir=tmp_path / "u", seed_demo_data=False))
    res = client.get("/mobile/")
    assert res.status_code == 200
    html = res.text
    for screen_title in (
        "Login (MFA)",
        "Pending Approvals",
        "Invoice Details",
        "Anomaly Signals",
        "Approve / Reject",
        "Digital Signature",
        "Audit Trail Viewer",
    ):
        assert screen_title in html
    assert client.get("/mobile/manifest.json").status_code == 200
    assert client.get("/mobile/sw.js").status_code == 200
    assert client.get("/mobile/mobile.css").status_code == 200
    assert client.get("/mobile/mobile.js").status_code == 200


def test_part6_cloud_configs_valid() -> None:
    compose = yaml.safe_load((ROOT / "deploy/docker-compose.yml").read_text(encoding="utf-8"))
    services = set(compose["services"].keys())
    assert {"gateway", "backend-api", "ai-agent", "postgres-primary", "postgres-replica", "prometheus", "grafana"}.issubset(services)

    prom = yaml.safe_load((ROOT / "deploy/monitoring/prometheus.yml").read_text(encoding="utf-8"))
    assert prom["scrape_configs"][0]["metrics_path"] == "/metrics"

    alerts = yaml.safe_load((ROOT / "deploy/monitoring/alerts.yml").read_text(encoding="utf-8"))
    alert_names = {r["alert"] for r in alerts["groups"][0]["rules"]}
    assert "MuhaiminXHashChainBroken" in alert_names
    assert "MuhaiminXTamperEventsDetected" in alert_names

    net_policies = list(yaml.safe_load_all((ROOT / "deploy/k8s/network-policies.yaml").read_text(encoding="utf-8")))
    assert any(p["metadata"]["name"] == "default-deny-all" for p in net_policies)

    k8s_objs = list(yaml.safe_load_all((ROOT / "deploy/k8s/deployments.yaml").read_text(encoding="utf-8")))
    kinds = {obj["kind"] for obj in k8s_objs}
    assert {"Namespace", "Deployment", "Service", "HorizontalPodAutoscaler"}.issubset(kinds)

    pg_sql = (ROOT / "deploy/postgres_schema.sql").read_text(encoding="utf-8")
    for token in ("invoices", "anomaly_logs", "approvals", "users", "receipts", "WIPED_0x000000", "enforce_immutable_log"):
        assert token in pg_sql
