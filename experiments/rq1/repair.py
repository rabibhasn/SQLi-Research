
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[2]

SOURCE_APP = ROOT / "app"
FIXED_APP = ROOT / "app_fixed"

SEMGREP_RULE = ROOT / "semgrep-rules" / "sql-injection.yml"

OUTPUT_ROOT = ROOT / "experiments" / "rq1" / "outputs"

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5-coder:7b"

OLLAMA_TIMEOUT = 1800

# Smaller context to reduce local model workload.
NUM_CONTEXT = 4096
MAX_TOKENS = 4000


# ============================================================
# TERMINAL OUTPUT
# ============================================================

def separator(char="=", width=75):
    print(char * width)


def section(title):
    print()
    separator()
    print(title)
    separator()


# ============================================================
# CONFIGURATION CHECK
# ============================================================

def check_configuration():
    if not SOURCE_APP.is_dir():
        raise FileNotFoundError(
            f"Application folder not found: {SOURCE_APP}"
        )

    if not SEMGREP_RULE.is_file():
        raise FileNotFoundError(
            f"Semgrep rule not found: {SEMGREP_RULE}"
        )

    if not shutil.which("docker"):
        raise RuntimeError("Docker was not found.")

    subprocess.run(
        ["docker", "info"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    subprocess.run(
        [
            sys.executable,
            "-m",
            "bandit",
            "--version"
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    with urllib.request.urlopen(
        "http://localhost:11434/api/tags",
        timeout=10
    ) as response:
        models = json.loads(response.read().decode("utf-8"))

    available_models = [
        item.get("name", "")
        for item in models.get("models", [])
    ]

    if MODEL not in available_models:
        raise RuntimeError(
            f"{MODEL} is not available in Ollama. "
            f"Available models: {available_models}"
        )

    print("[OK] Docker is available.")
    print("[OK] Bandit is installed.")
    print("[OK] Ollama is running.")
    print(f"[OK] Model available: {MODEL}")


def get_python_files(app_dir):
    return sorted(
        path for path in app_dir.rglob("*.py")
        if path.is_file()
    )


# ============================================================
# FILE PATH NORMALIZATION
# ============================================================

def relative_file(path, scan_root):
    path = str(path).replace("\\", "/")
    scan_root = Path(scan_root).resolve()

    try:
        candidate = Path(path).resolve()
        return candidate.relative_to(scan_root).as_posix()
    except (ValueError, OSError):
        pass

    if path.startswith("/src/"):
        docker_path = Path(path[len("/src/"):])

        root_relative = scan_root.relative_to(ROOT).as_posix()

        try:
            return docker_path.relative_to(
                root_relative
            ).as_posix()
        except ValueError:
            return docker_path.name

    return Path(path).name


# ============================================================
# SEMGREP SCAN
# ============================================================

def run_semgrep(app_dir, work_relative, stage):
    print(f"\n[SEMGREP] {stage}")
    print("[SEMGREP] Scanning all Python files...")

    command = [
        "docker", "run", "--rm",
        "-v", f"{ROOT.as_posix()}:/src",
        "semgrep/semgrep",
        "semgrep", "scan",
        "--config", "/src/semgrep-rules/sql-injection.yml",
        "--json",
        "--no-git-ignore",
        "--include", "*.py",
        f"/src/{work_relative.as_posix()}"
    ]

    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(
            "Semgrep execution failed:\n" + result.stderr
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Could not parse Semgrep output: {error}\n"
            f"{result.stdout[:2000]}"
        )

    findings = []

    for item in data.get("results", []):
        findings.append({
            "scanner": "Semgrep",
            "file": relative_file(
                item.get("path", ""),
                app_dir
            ),
            "line": item.get("start", {}).get("line", 0),
            "rule": item.get("check_id", "unknown"),
            "severity": item.get("extra", {}).get(
                "severity", "UNKNOWN"
            ),
            "confidence": "N/A",
            "message": item.get("extra", {}).get(
                "message", "No message"
            ),
            "code": item.get("extra", {}).get(
                "lines", ""
            )
        })

    print(f"[SEMGREP] Total findings: {len(findings)}")

    return findings


# ============================================================
# BANDIT SCAN
# ============================================================

def run_bandit(app_dir, stage):
    print(f"\n[BANDIT] {stage}")
    print("[BANDIT] Scanning all Python files...")

    command = [
        sys.executable,
        "-m", "bandit",
        "-r", str(app_dir),
        "-f", "json",
        "-q"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(
            "Bandit execution failed:\n" + result.stderr
        )

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Could not parse Bandit output: {error}\n"
            f"{result.stdout[:2000]}"
        )

    findings = []

    for item in data.get("results", []):
        findings.append({
            "scanner": "Bandit",
            "file": relative_file(
                item.get("filename", ""),
                app_dir
            ),
            "line": item.get("line_number", 0),
            "rule": item.get("test_id", "unknown"),
            "severity": item.get(
                "issue_severity", "UNKNOWN"
            ),
            "confidence": item.get(
                "issue_confidence", "UNKNOWN"
            ),
            "message": item.get(
                "issue_text", "No message"
            ),
            "code": item.get("code", "")
        })

    print(f"[BANDIT] Total findings: {len(findings)}")

    return findings


# ============================================================
# FINDINGS DISPLAY
# ============================================================

def group_findings(findings):
    grouped = defaultdict(list)

    for finding in findings:
        grouped[finding["file"]].append(finding)

    return grouped


def display_findings(scanner, findings):
    section(f"{scanner.upper()} SCAN RESULTS")

    print(f"Total findings: {len(findings)}")

    if not findings:
        print("No findings reported.")
        return

    grouped = group_findings(findings)

    for filename in sorted(grouped):
        print(f"\nFILE: {filename}")

        for index, finding in enumerate(
            grouped[filename], start=1
        ):
            print(f"\nFinding {index}")
            print(f"Line       : {finding['line']}")
            print(f"Rule       : {finding['rule']}")
            print(f"Severity   : {finding['severity']}")
            print(f"Confidence : {finding['confidence']}")
            print(f"Message    : {finding['message']}")
            print(f"Code       : {finding['code'].strip()}")


# ============================================================
# REPORT GENERATION
# ============================================================

def save_report(
    output_dir,
    filename,
    scanner,
    stage,
    findings
):
    report_path = output_dir / filename

    lines = [
        f"# {scanner} Security Report",
        "",
        f"Stage: {stage}",
        f"Date: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "## Summary",
        "",
        f"- Scanner: {scanner}",
        f"- Stage: {stage}",
        f"- Total findings: {len(findings)}",
        "",
        "## Findings",
        ""
    ]

    if not findings:
        lines.append("No findings were reported.")
    else:
        grouped = group_findings(findings)

        for filepath in sorted(grouped):
            lines.extend([
                f"### {filepath}",
                ""
            ])

            for finding in grouped[filepath]:
                lines.extend([
                    f"**Rule:** {finding['rule']}",
                    f"**Line:** {finding['line']}",
                    f"**Severity:** {finding['severity']}",
                    f"**Confidence:** {finding['confidence']}",
                    f"**Message:** {finding['message']}",
                    "",
                    "```python",
                    finding["code"].rstrip(),
                    "```",
                    ""
                ])

    lines.extend([
        "## Limitations",
        "",
        "Scanner findings are indicators and require review.",
        "A zero-finding result does not prove that the application "
        "is free from vulnerabilities.",
        ""
    ])

    report_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    print(f"[REPORT] Saved: {report_path.name}")

    return report_path


# ============================================================
# OLLAMA STREAMING CODE GENERATION
# ============================================================

def remove_code_fence(response):
    response = response.strip()

    response = re.sub(
        r"^```(?:python)?\s*",
        "",
        response,
        flags=re.IGNORECASE
    )

    response = re.sub(
        r"\s*```$",
        "",
        response
    )

    return response.strip()


def repair_file(filename, source_code, findings, scanner):
    findings_text = []

    for finding in findings:
        findings_text.append(
            f"""
Rule: {finding['rule']}
Line: {finding['line']}
Severity: {finding['severity']}
Confidence: {finding['confidence']}
Message: {finding['message']}
Code: {finding['code']}
"""
        )

    if scanner == "Semgrep":
        instructions = """
- Focus on the SQL injection findings identified by Semgrep.
- Use parameterized SQL queries.
- Never interpolate user input directly into SQL.
"""
    else:
        instructions = """
- Focus on the security findings identified by Bandit.
- Examine each finding before modifying the code.
- For B608, remove unnecessary f-string prefixes or unsafe
  string construction where appropriate.
- Preserve queries that already use placeholders and pass
  parameters separately if they are genuinely safe.
- Do not suppress findings using # nosec.
"""

    prompt = f"""
You are a Python application security engineer.

Repair the findings reported by {scanner}.

FILE: {filename}

FINDINGS:
{"".join(findings_text)}

COMPLETE SOURCE CODE:
{source_code}

REQUIREMENTS:
{instructions}

Additional requirements:
1. Preserve all existing routes and functionality.
2. Do not remove database operations or application features.
3. Keep the existing imports unless changes are necessary.
4. Do not add security suppression comments.
5. Return the complete corrected Python source code.
6. Do not include explanations or Markdown code fences.

Return only the corrected source code.
"""

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": True,
        "keep_alive": "10m",
        "options": {
            "temperature": 0,
            "num_predict": MAX_TOKENS,
            "num_ctx": NUM_CONTEXT
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    print(f"\n[LLM] Scanner: {scanner}")
    print(f"[LLM] File: {filename}")
    print(f"[LLM] Model: {MODEL}")
    print("[LLM] Waiting for generated code...")
    print("[LLM] Streaming response:\n")

    generated_parts = []
    done_reason = None

    try:
        with urllib.request.urlopen(
            request,
            timeout=OLLAMA_TIMEOUT
        ) as response:

            for raw_line in response:
                if not raw_line.strip():
                    continue

                chunk = json.loads(
                    raw_line.decode("utf-8")
                )

                if chunk.get("error"):
                    raise RuntimeError(
                        f"Ollama error: {chunk['error']}"
                    )

                token = chunk.get("response", "")

                if token:
                    generated_parts.append(token)
                    print(token, end="", flush=True)

                if chunk.get("done"):
                    done_reason = chunk.get("done_reason")
                    break

    except urllib.error.URLError as error:
        raise RuntimeError(
            f"Ollama request failed: {error}"
        )

    print("\n\n[LLM] Generation finished.")

    generated = remove_code_fence(
        "".join(generated_parts)
    )

    if not generated:
        raise RuntimeError(
            f"LLM returned an empty response for {filename}"
        )

    if done_reason == "length":
        raise RuntimeError(
            f"LLM reached its output token limit for {filename}. "
            "Increase MAX_TOKENS before retrying."
        )

    try:
        compile(generated, filename, "exec")
    except SyntaxError as error:
        raise RuntimeError(
            f"Generated code has a syntax error: {error}"
        )

    print("[LLM] Generated code passed Python syntax validation.")

    return generated


# ============================================================
# REPAIR AFFECTED FILES
# ============================================================

def repair_application(app_dir, findings, scanner):
    grouped = group_findings(findings)

    if not grouped:
        print(f"\n[{scanner}] No findings to repair.")
        return []

    modified_files = []

    for filename in sorted(grouped):
        source_path = app_dir / Path(filename)

        if not source_path.is_file():
            print(f"[WARNING] File not found: {filename}")
            continue

        section(f"{scanner.upper()} REPAIR: {filename}")

        source_code = source_path.read_text(
            encoding="utf-8"
        )

        repaired_code = repair_file(
            filename,
            source_code,
            grouped[filename],
            scanner
        )

        if repaired_code != source_code:
            source_path.write_text(
                repaired_code,
                encoding="utf-8"
            )

            modified_files.append(filename)

            print(f"\n[SAVED] Corrected file: {filename}")
        else:
            print(f"\n[INFO] No changes generated for {filename}")

    return modified_files


# ============================================================
# ONE SCAN-REPAIR-RESCAN STAGE
# ============================================================

def run_stage(
    scanner,
    app_dir,
    work_relative,
    output_dir
):
    section(f"{scanner.upper()} STAGE: INITIAL SCAN")

    if scanner == "Semgrep":
        initial = run_semgrep(
            app_dir,
            work_relative,
            "Initial scan"
        )
    else:
        initial = run_bandit(
            app_dir,
            "Initial scan"
        )

    display_findings(scanner, initial)

    save_report(
        output_dir,
        f"{scanner.lower()}_before_repair.md",
        scanner,
        "Initial scan",
        initial
    )

    if not initial:
        print(f"\n[{scanner}] No repair required.")
        return initial, initial

    section(f"{scanner.upper()} STAGE: LLM REPAIR")

    repair_application(
        app_dir,
        initial,
        scanner
    )

    section(f"{scanner.upper()} STAGE: ONE RESCAN")

    if scanner == "Semgrep":
        final = run_semgrep(
            app_dir,
            work_relative,
            "After LLM repair - one rescan"
        )
    else:
        final = run_bandit(
            app_dir,
            "After LLM repair - one rescan"
        )

    display_findings(
        f"{scanner} - AFTER REPAIR",
        final
    )

    save_report(
        output_dir,
        f"{scanner.lower()}_after_repair.md",
        scanner,
        "After LLM repair",
        final
    )

    return initial, final


# ============================================================
# SAVE CORRECTED APPLICATION
# ============================================================

def save_corrected_application(work_app, output_dir):
    if FIXED_APP.exists():
        backup = output_dir / "previous_app_fixed"

        if backup.exists():
            shutil.rmtree(backup)

        FIXED_APP.rename(backup)

        print(
            f"\n[BACKUP] Previous app_fixed saved to: {backup}"
        )

    shutil.copytree(
        work_app,
        FIXED_APP
    )

    print(f"\n[OUTPUT] Corrected application: {FIXED_APP}")


# ============================================================
# FINAL REPORT
# ============================================================

def save_summary(
    output_dir,
    semgrep_initial,
    semgrep_final,
    bandit_initial,
    bandit_final
):
    report_path = output_dir / "report.md"

    lines = [
        "# SQL Injection Prevention Experiment",
        "",
        f"Date: {datetime.now().isoformat(timespec='seconds')}",
        f"Model: {MODEL}",
        "",
        "## Experimental Workflow",
        "",
        "1. Initial Semgrep scan.",
        "2. LLM repair using Semgrep findings.",
        "3. One Semgrep rescan.",
        "4. Initial Bandit scan on the Semgrep-repaired application.",
        "5. LLM repair using Bandit findings.",
        "6. One Bandit rescan.",
        "",
        "## Results",
        "",
        "| Scanner | Initial findings | After repair |",
        "|---|---:|---:|",
        f"| Semgrep | {len(semgrep_initial)} | {len(semgrep_final)} |",
        f"| Bandit | {len(bandit_initial)} | {len(bandit_final)} |",
        "",
        "## Interpretation",
        "",
        "The Semgrep repair stage was performed before the Bandit stage.",
        "Bandit therefore assessed the application after Semgrep-guided repair.",
        "",
        "Semgrep and Bandit findings are not necessarily unique vulnerabilities. "
        "Different scanners may report the same underlying issue.",
        "",
        "Bandit B608 is heuristic and may produce false positives. "
        "Its findings must be reviewed against the actual SQL query "
        "and parameter handling.",
        "",
        "A zero-finding result does not prove that the application is "
        "free of SQL injection or other security vulnerabilities.",
        "Functional testing and SQL injection testing are also required.",
        "",
        "## Corrected Application",
        "",
        str(FIXED_APP),
        ""
    ]

    report_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    print(f"\n[REPORT] Final report: {report_path}")


# ============================================================
# MAIN
# ============================================================

def main():
    section("SEQUENTIAL SQL INJECTION REPAIR")

    print(f"Project : {ROOT}")
    print(f"Source  : {SOURCE_APP}")
    print(f"Model   : {MODEL}")
    print(f"Output  : {OUTPUT_ROOT}")

    check_configuration()

    original_files = get_python_files(SOURCE_APP)

    if not original_files:
        raise RuntimeError("No Python files found in app/.")

    print(f"\nPython files: {len(original_files)}")

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    output_dir = (
        OUTPUT_ROOT / f"feedback_run_{timestamp}"
    )

    output_dir.mkdir(
        parents=True,
        exist_ok=False
    )

    with tempfile.TemporaryDirectory(
        prefix=".rq1_work_",
        dir=ROOT
    ) as temporary_directory:

        work_root = Path(temporary_directory)
        work_app = work_root / "app"

        shutil.copytree(
            SOURCE_APP,
            work_app
        )

        work_relative = work_app.relative_to(ROOT)

        # ----------------------------------------------------
        # STAGE 1: SEMGREP
        # ----------------------------------------------------

        semgrep_initial, semgrep_final = run_stage(
            "Semgrep",
            work_app,
            work_relative,
            output_dir
        )

        # ----------------------------------------------------
        # STAGE 2: BANDIT
        # Bandit scans the Semgrep-repaired application.
        # ----------------------------------------------------

        bandit_initial, bandit_final = run_stage(
            "Bandit",
            work_app,
            work_relative,
            output_dir
        )

        # ----------------------------------------------------
        # SAVE FINAL APPLICATION
        # ----------------------------------------------------

        save_corrected_application(
            work_app,
            output_dir
        )

    # --------------------------------------------------------
    # FINAL REPORT
    # --------------------------------------------------------

    save_summary(
        output_dir,
        semgrep_initial,
        semgrep_final,
        bandit_initial,
        bandit_final
    )

    section("EXPERIMENT FINISHED")

    print(f"Semgrep initial findings: {len(semgrep_initial)}")
    print(f"Semgrep after repair    : {len(semgrep_final)}")

    print(f"Bandit initial findings : {len(bandit_initial)}")
    print(f"Bandit after repair     : {len(bandit_final)}")

    print(f"\nCorrected application: {FIXED_APP}")
    print(f"Reports directory    : {output_dir}")

    print("\nOriginal app/ folder was not modified.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        section("ERROR")
        print(error)
        sys.exit(1)
