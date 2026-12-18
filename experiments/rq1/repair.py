
import json
import re
import subprocess
import sys
import urllib.request
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "app" / "routes.py"
RULE = ROOT / "semgrep-rules" / "sql-injection.yml"
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5-coder:7b"

RQ1 = ROOT / "experiments" / "rq1"
OUTPUTS = RQ1 / "outputs"
BACKUPS = RQ1 / "backups"


def run_semgrep():
    volume = f"{ROOT.as_posix()}:/src"

    command = [
        "docker", "run", "--rm",
        "-v", volume,
        "semgrep/semgrep",
        "semgrep", "scan",
        "--json",
        "--config", "/src/semgrep-rules/sql-injection.yml",
        "/src/app/routes.py"
    ]

    result = subprocess.run(
        command, capture_output=True, text=True
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr or result.stdout)

    return json.loads(result.stdout)


def call_ollama(prompt):
    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0}
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=900) as response:
        return json.loads(response.read().decode("utf-8"))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "feedback"

    if mode not in ("direct", "feedback"):
        raise ValueError("Mode must be direct or feedback.")

    OUTPUTS.mkdir(parents=True, exist_ok=True)
    BACKUPS.mkdir(parents=True, exist_ok=True)

    # Avoid overwriting manually changed source code.
    check = subprocess.run(
        ["git", "diff", "--quiet", "--", "app/routes.py"],
        cwd=ROOT
    )
    staged = subprocess.run(
        ["git", "diff", "--cached", "--quiet", "--", "app/routes.py"],
        cwd=ROOT
    )

    if check.returncode != 0 or staged.returncode != 0:
        raise RuntimeError(
            "app/routes.py has uncommitted changes. "
            "Commit or review them before running the repair."
        )

    original = SOURCE.read_text(encoding="utf-8")
    findings = []

    if mode == "feedback":
        print("Running Semgrep...")
        scan = run_semgrep()
        findings = scan.get("results", [])
        print(f"Semgrep findings: {len(findings)}")

    feedback = [
        {
            "rule": item.get("check_id"),
            "message": item.get("extra", {}).get("message"),
            "line": item.get("start", {}).get("line")
        }
        for item in findings
    ]

    prompt = f"""
You are a senior Python application security engineer.

Repair the SQL injection vulnerabilities in this Flask source code.

Requirements:
1. Use parameterized SQL queries everywhere user input reaches SQL.
2. Preserve all existing routes, function names and application behavior.
3. Preserve password hashing and password verification.
4. Do not remove authentication or weaken access controls.
5. Do not make unrelated changes.
6. Return the complete corrected Python source code only.

Static analysis mode: {mode}

Semgrep findings:
{json.dumps(feedback, indent=2)}

Original source code:
{original}
"""

    print(f"Sending source code to {MODEL} ({mode} mode)...")
    result = call_ollama(prompt)

    generated = result.get("response", "").strip()
    generated = re.sub(r"^```(?:python)?\s*", "", generated)
    generated = re.sub(r"\s*```$", "", generated)

    if not generated or "def " not in generated:
        raise RuntimeError("The LLM did not return valid-looking Python source.")

    # Check syntax before modifying the application.
    compile(generated, str(SOURCE), "exec")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = BACKUPS / f"routes_{timestamp}.py"
    candidate = OUTPUTS / f"{mode}_repair.py"
    prompt_file = OUTPUTS / f"{mode}_prompt.txt"
    metadata_file = OUTPUTS / f"{mode}_metadata.json"

    backup.write_text(original, encoding="utf-8")
    candidate.write_text(generated + "\n", encoding="utf-8")
    prompt_file.write_text(prompt, encoding="utf-8")

    metadata = {
        "model": MODEL,
        "mode": mode,
        "timestamp": timestamp,
        "semgrep_findings": feedback,
        "total_duration_ns": result.get("total_duration"),
        "prompt_eval_count": result.get("prompt_eval_count"),
        "eval_count": result.get("eval_count")
    }

    metadata_file.write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    # Apply the generated repair to the real Flask application.
    SOURCE.write_text(generated + "\n", encoding="utf-8")

    print("\nRepair applied successfully.")
    print(f"Updated source: {SOURCE}")
    print(f"Original backup: {backup}")
    print(f"Generated code: {candidate}")
    print(f"Experiment metadata: {metadata_file}")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\nRepair failed: {error}")
        sys.exit(1)
