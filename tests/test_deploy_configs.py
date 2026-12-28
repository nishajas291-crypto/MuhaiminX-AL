"""Tests validating push-ready deployment configs for Render, Railway, and Vercel."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
import yaml


ROOT = Path(__file__).resolve().parent.parent


def test_render_yaml_valid() -> None:
    cfg = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    svc = cfg["services"][0]
    assert svc["type"] == "web"
    assert svc["runtime"] == "docker"
    assert svc["plan"] == "free"
    assert svc["dockerfilePath"] == "./Dockerfile"
    assert svc["healthCheckPath"] == "/health"
    env_keys = {e["key"] for e in svc["envVars"]}
    assert {"MUHAIMINX_SIGNING_SECRET", "MUHAIMINX_CFO_SECRET", "MUHAIMINX_JWT_SECRET"}.issubset(env_keys)


def test_railway_and_vercel_json_valid() -> None:
    railway = json.loads((ROOT / "railway.json").read_text(encoding="utf-8"))
    assert railway["build"]["builder"] == "DOCKERFILE"
    assert railway["build"]["dockerfilePath"] == "Dockerfile"
    assert railway["deploy"]["healthcheckPath"] == "/health"

    vercel = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    assert vercel["builds"][0]["src"] == "api/index.py"
    assert vercel["routes"][0]["dest"] == "api/index.py"


def test_root_dockerfile_uses_single_worker_and_port() -> None:
    df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER muhaiminx" in df
    assert "--workers 1" in df
    assert "${PORT:-8000}" in df
    assert "/health" in df


def test_vercel_entrypoint_serves_backend_and_ui() -> None:
    from api.index import app

    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/mobile/").status_code == 200
    assert client.get("/analytics").status_code == 200
