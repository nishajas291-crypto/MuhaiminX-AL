"""Vercel Serverless ASGI entrypoint for MuhaiminX (uses writable /tmp paths)."""

from __future__ import annotations

import os

os.environ.setdefault("MUHAIMINX_DB_PATH", "/tmp/muhaiminx.db")
os.environ.setdefault("MUHAIMINX_UPLOADS_DIR", "/tmp/uploads")

from backend.server import create_app

app = create_app(
    db_path=os.environ["MUHAIMINX_DB_PATH"],
    uploads_dir=os.environ["MUHAIMINX_UPLOADS_DIR"],
    seed_demo_data=True,
)
