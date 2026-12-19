"""Vercel Python Serverless Function WSGI entrypoint for Cyber Black LogX Flask API."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"

for path_entry in (str(ROOT_DIR), str(BACKEND_DIR)):
    if path_entry not in sys.path:
        sys.path.insert(0, path_entry)

from app import create_app

app = create_app()
