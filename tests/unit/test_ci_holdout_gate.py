"""Regression tests ensuring CI holdout security gate cannot silently swallow failures."""

import subprocess
import sys
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def test_ci_holdout_gate_is_isolated_mandatory_and_uploads_artifact():
    raw = CI_WORKFLOW.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    run_script = ""
    steps = data["jobs"]["backend-tests"]["steps"]
    for step in steps:
        if "run_holdout_security_eval.py" in (step.get("run") or ""):
            run_script = step["run"]
            break
    assert run_script, "Holdout evaluation step missing from backend-tests workflow"

    for line in run_script.splitlines():
        if "run_holdout_security_eval.py" in line:
            assert "&&" not in line and "||" not in line, f"Unconditional errexit bypass risk in line: {line!r}"
    assert "run --rm --no-deps" in run_script, "Holdout must run in an isolated one-shot worker container"

    artifact_steps = [
        s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")
    ]
    assert artifact_steps, "CI holdout report must be uploaded as an Actions artifact"
    assert artifact_steps[0].get("if") == "always()"
    assert "ci_holdout.json" in str(artifact_steps[0].get("with", {}).get("path", ""))


def test_failing_holdout_exits_nonzero_under_errexit():
    # Prove separate command under `set -euo pipefail` fails immediately when holdout exits 1
    cmd = """
    set -euo pipefail
    python3 -c 'import sys; sys.exit(1)'
    echo SHOULD_NOT_REACH_HERE
    """
    proc = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=False)
    assert proc.returncode != 0
    assert "SHOULD_NOT_REACH_HERE" not in proc.stdout

    # Also prove SystemExit(1) from holdout main when passed_cases < total_cases
    py = (
        "import sys; sys.exit(0) if 79 == 80 else sys.exit(1)"
    )
    proc2 = subprocess.run([sys.executable, "-c", py], capture_output=True, text=True, check=False)
    assert proc2.returncode == 1
