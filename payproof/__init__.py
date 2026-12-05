"""Shared release metadata for the API and settlement worker."""

import os
import subprocess
from pathlib import Path


def _git_sha() -> str:
    configured = os.getenv("PAYPROOF_GIT_SHA", "").strip()
    if configured and configured != "dev":
        return configured
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


GIT_SHA = _git_sha()
POLICY_VERSION = "2026.12.three-way-v1"
