
import json
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[2]

SOURCE_APP = ROOT / "app"
DIRECT_APP = ROOT / "app_direct"

SEMGREP_RULE = ROOT / "semgrep-rules" / "sql-injection.yml"

OUTPUT_ROOT = ROOT / "experiments" / "rq1" / "outputs"

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "qwen2.5-coder:7b"

OLLAMA_TIMEOUT = 1800
MODEL_CONTEXT = 8192
MAX_OUTPUT_TOKENS = 6000

# ============================================================
# GENERAL HELPERS
# ============================================================


def print_section(title):
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


def check_configuration():

    print_section("CHECKING CONFIGURATION")

    if not SOURCE_APP.exists():
        raise FileNotFoundError(
            f"Original application not found: {SOURCE_APP}"
        )

    if not SEMGREP_RULE.exists():
        raise FileNotFoundError(
            f"Semgrep rule not found: {SEMGREP_RULE}"
        )

    if shutil.which("docker") is None:
        raise RuntimeError("Docker is not available in PATH.")

    bandit_check = subprocess.run(
        [
            sys.executable,
            "-m",
            "bandit",
            "--version"
        ],
        capture_output=True,
        text=True
    )

    if bandit_check.returncode != 0:
        raise RuntimeError(
            "Bandit is not installed in the current Python environment."
        )

    print("[OK] Original application found.")
    print("[OK] Custom Semgrep rule found.")
    print("[OK] Docker available.")
    print("[OK] Bandit available.")

    print(f"[MODEL] {MODEL}")

    # Check that the model is available in Ollama.
    request = urllib.request.Request(
        "http://localhost:11434/api/tags",
        method="GET"
    )

    with urllib.request.urlopen(
        request,
        timeout=15
    ) as response:

        model_data = json.loads(response.read().decode("utf-8"))

    available_models = [
        item["name"]
        for item in model_data.get("models", [])
    ]

    if MODEL not in available_models:
        raise RuntimeError(
            f"Ollama model not found: {MODEL}"
        )

    print("[OK] Ollama model available.")


def get_python_files(app_dir):

    return sorted(
        file
        for file in app_dir.rglob("*.py")
        if file.is_file()
    )


def relative_file(file_path, app_dir):

    return file_path.relative_to(app_dir).as_posix()


# ============================================================
# SEMGREP SCAN
# ============================================================


def run_semgrep(app_dir, report_path):

    print_section("SEMGREP SCAN")

    print("[SEMGREP] Scanning Python application...")

    relative_path = app_dir.relative_to(ROOT).as_posix()

    command = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{ROOT}:/src",
        "semgrep/semgrep",
        "semgrep",
        "scan",
        "--config",
        "/src/semgrep-rules/sql-injection.yml",
        "--json",
        "--no-git-ignore",
        "--include",
        "*.py",
        f"/src/{relative_path}"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    # Semgrep may return 1 when findings are present.
    if result.returncode not in (0, 1):
        raise RuntimeError(
            "Semgrep execution failed:\n" + result.stderr
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(
            "Could not parse Semgrep JSON output:\n"
            + result.stdout
            + "\n"
            + result.stderr
        )

    findings = data.get("results", [])

    report_path.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8"
    )

    print(f"[SEMGREP] Findings: {len(findings)}")

    for finding in findings:

        path = finding.get("path", "unknown")
        line = finding.get("start", {}).get("line", "?")
        rule = finding.get("check_id", "unknown")
        message = finding.get("extra", {}).get("message", "")

        print(f"\n  File: {path}")
        print(f"  Line: {line}")
        print(f"  Rule: {rule}")
        print(f"  Message: {message}")

    print(f"\n[SEMGREP] JSON report saved: {report_path}")

    return findings


# ============================================================
# BANDIT SCAN
# ============================================================


def run_bandit(app_dir, report_path):

    print_section("BANDIT SCAN")

    print("[BANDIT] Scanning Python application...")

    command = [
        sys.executable,
        "-m",
        "bandit",
        "-r",
        str(app_dir),
        "-f",
        "json",
        "-q"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    # Bandit may return 1 when findings are present.
    if result.returncode not in (0, 1):
        raise RuntimeError(
            "Bandit execution failed:\n" + result.stderr
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(
            "Could not parse Bandit JSON output:\n"
            + result.stdout
            + "\n"
            + result.stderr
        )

    findings = data.get("results", [])

    report_path.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8"
    )

    print(f"[BANDIT] Findings: {len(findings)}")

    for finding in findings:

        path = finding.get("filename", "unknown")
        line = finding.get("line_number", "?")
        test_id = finding.get("test_id", "unknown")
        severity = finding.get("issue_severity", "unknown")
        confidence = finding.get("issue_confidence", "unknown")
        message = finding.get("issue_text", "")

        print(f"\n  File: {path}")
        print(f"  Line: {line}")
        print(f"  Test: {test_id}")
        print(f"  Severity: {severity}")
        print(f"  Confidence: {confidence}")
        print(f"  Message: {message}")

    print(f"\n[BANDIT] JSON report saved: {report_path}")

    return findings


# ============================================================
# LLM PROMPT
# IMPORTANT: NO SEMGREP OR BANDIT FINDINGS ARE INCLUDED.
# ============================================================


def create_direct_prompt(file_path, source_code):

    return f"""
You are a senior Python application security engineer.

Review the following Python source file and independently
identify and fix any SQL injection vulnerabilities.

The objective is to produce secure and functional Python code.

Requirements:

1. Inspect the source code for SQL injection vulnerabilities.
2. Replace unsafe SQL query construction with parameterized queries.
3. Keep user-controlled values separate from SQL statements.
4. Preserve existing application functionality and route names.
5. Preserve existing database schema and application interfaces.
6. Do not remove functionality unnecessarily.
7. Do not introduce unrelated modifications.
8. Keep existing secure coding practices.
9. Return the complete corrected Python source file.

Do not provide explanations, summaries, or Markdown code fences.
Return only the complete Python source code.

File: {file_path}

SOURCE CODE:

{source_code}
"""


def remove_code_fence(response):

    response = response.strip()

    if response.startswith("```"):

        lines = response.splitlines()

        if lines:
            lines = lines[1:]

        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]

        response = "\n".join(lines)

    return response.strip()


# ============================================================
# OLLAMA GENERATION
# ============================================================


def repair_with_llm(file_path, output_path):

    source_code = file_path.read_text(
        encoding="utf-8"
    )

    relative_path = relative_file(
        file_path,
        SOURCE_APP
    )

    print_section(f"LLM DIRECT REPAIR: {relative_path}")

    # The prompt contains only the source code and repair task.
    # No Semgrep or Bandit results are passed to the model.
    prompt = create_direct_prompt(
        relative_path,
        source_code
    )

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": True,
        "keep_alive": "10m",
        "options": {
            "temperature": 0,
            "num_ctx": MODEL_CONTEXT,
            "num_predict": MAX_OUTPUT_TOKENS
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

    generated = []

    print("[LLM] Sending source code without scanner feedback...")
    print("[LLM] Generating modified code:\n")

    try:

        with urllib.request.urlopen(
            request,
            timeout=OLLAMA_TIMEOUT
        ) as response:

            for line in response:

                if not line.strip():
                    continue

                chunk = json.loads(
                    line.decode("utf-8")
                )

                token = chunk.get("response", "")

                if token:
                    generated.append(token)
                    print(token, end="", flush=True)

                if chunk.get("error"):
                    raise RuntimeError(chunk["error"])

                if chunk.get("done"):

                    reason = chunk.get("done_reason")

                    if reason == "length":
                        raise RuntimeError(
                            "LLM output reached the token limit. "
                            "The generated file may be incomplete."
                        )

    except urllib.error.URLError as error:

        raise RuntimeError(
            f"Ollama request failed: {error}"
        )

    print("\n")

    repaired_code = remove_code_fence(
        "".join(generated)
    )

    if not repaired_code:
        raise RuntimeError(
            "The LLM returned an empty response."
        )

    # Validate Python syntax before saving.
    try:
        compile(
            repaired_code,
            str(output_path),
            "exec"
        )

    except SyntaxError as error:

        print(
            f"[ERROR] Generated code has invalid Python syntax: {error}"
        )

        print("[WARNING] Original file will be preserved.")

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        shutil.copy2(
            file_path,
            output_path
        )

        return False

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path.write_text(
        repaired_code,
        encoding="utf-8"
    )

    print(f"[SAVED] {output_path}")

    return True


# ============================================================
# REPORT SUMMARY
# ============================================================


def save_summary(
    report_path,
    initial_semgrep,
    final_semgrep,
    initial_bandit,
    final_bandit,
    repaired_files,
    failed_files
):

    content = f"""# RQ1.1 - Direct LLM Repair Report

Date: {datetime.now().isoformat(timespec="seconds")}
Model: {MODEL}

## Experimental condition

The LLM received the original Python source files and a repair
instruction.

No Semgrep findings, Bandit findings, or scanner reports were
provided to the LLM.

## Static analysis results

| Scanner | Before repair | After repair |
|---|---:|---:|
| Semgrep | {len(initial_semgrep)} | {len(final_semgrep)} |
| Bandit | {len(initial_bandit)} | {len(final_bandit)} |

## LLM generation

Successfully repaired files: {repaired_files}
Files preserved after generation errors: {failed_files}

## Interpretation

The scanner findings indicate whether the configured analysis
tools identified potentially unsafe patterns.

A reduction in findings does not prove that the application
is completely free of SQL injection vulnerabilities.

Functional testing, controlled SQL injection testing, and
manual source-code review are also required.

Bandit and Semgrep findings are tool-specific and should not
automatically be treated as unique vulnerabilities.
"""

    report_path.write_text(
        content,
        encoding="utf-8"
    )

    print(f"\n[REPORT] Saved: {report_path}")


# ============================================================
# MAIN EXPERIMENT
# ============================================================


def main():

    start_time = time.time()

    print_section(
        "RQ1.1 - DIRECT LLM SQL INJECTION REPAIR"
    )

    print(f"Project: {ROOT}")
    print(f"Original application: {SOURCE_APP}")
    print(f"Output application: {DIRECT_APP}")
    print(f"Model: {MODEL}")

    check_configuration()

    # Create one experiment output directory.
    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    run_dir = OUTPUT_ROOT / f"direct_run_{timestamp}"
    reports_dir = run_dir / "reports"
    working_app = run_dir / "working_app"

    reports_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    # --------------------------------------------------------
    # STEP 1: INITIAL SCANS
    # --------------------------------------------------------

    print_section(
        "STEP 1 - INITIAL SCANS OF ORIGINAL APPLICATION"
    )

    initial_semgrep = run_semgrep(
        SOURCE_APP,
        reports_dir / "semgrep_before.json"
    )

    initial_bandit = run_bandit(
        SOURCE_APP,
        reports_dir / "bandit_before.json"
    )

    print_section("INITIAL SCAN SUMMARY")

    print(f"Semgrep findings: {len(initial_semgrep)}")
    print(f"Bandit findings: {len(initial_bandit)}")

    # --------------------------------------------------------
    # STEP 2: COPY ORIGINAL APPLICATION
    # --------------------------------------------------------

    print_section(
        "STEP 2 - PREPARING SEPARATE APPLICATION COPY"
    )

    shutil.copytree(
        SOURCE_APP,
        working_app
    )

    print(f"[SAVED] Working copy: {working_app}")

    # --------------------------------------------------------
    # STEP 3: DIRECT LLM REPAIR
    # --------------------------------------------------------

    print_section(
        "STEP 3 - LLM REPAIR WITHOUT STATIC ANALYSIS FEEDBACK"
    )

    source_files = get_python_files(SOURCE_APP)

    print(f"Python files to process: {len(source_files)}")

    repaired_files = 0
    failed_files = 0

    for source_file in source_files:

        relative_path = source_file.relative_to(
            SOURCE_APP
        )

        output_file = working_app / relative_path

        try:

            success = repair_with_llm(
                source_file,
                output_file
            )

            if success:
                repaired_files += 1
            else:
                failed_files += 1

        except Exception as error:

            print(
                f"\n[ERROR] Could not repair {relative_path}: {error}"
            )

            print("[WARNING] Original file will be preserved.")

            output_file.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            shutil.copy2(
                source_file,
                output_file
            )

            failed_files += 1

    # --------------------------------------------------------
    # STEP 4: RESCAN MODIFIED APPLICATION
    # --------------------------------------------------------

    print_section(
        "STEP 4 - SEMGREP RESCAN OF DIRECT LLM REPAIR"
    )

    final_semgrep = run_semgrep(
        working_app,
        reports_dir / "semgrep_after.json"
    )

    print_section(
        "STEP 5 - BANDIT RESCAN OF DIRECT LLM REPAIR"
    )

    final_bandit = run_bandit(
        working_app,
        reports_dir / "bandit_after.json"
    )

    # --------------------------------------------------------
    # STEP 6: SAVE FINAL APPLICATION
    # --------------------------------------------------------

    print_section(
        "STEP 6 - SAVING DIRECT LLM APPLICATION"
    )

    # Preserve an existing app_direct instead of overwriting it.
    if DIRECT_APP.exists():

        backup = run_dir / "previous_app_direct"

        shutil.move(
            str(DIRECT_APP),
            str(backup)
        )

        print(f"[BACKUP] Previous app_direct saved: {backup}")

    shutil.copytree(
        working_app,
        DIRECT_APP
    )

    print(f"[SAVED] Corrected application: {DIRECT_APP}")

    # --------------------------------------------------------
    # STEP 7: SAVE FINAL REPORT
    # --------------------------------------------------------

    summary_path = run_dir / "report.md"

    save_summary(
        summary_path,
        initial_semgrep,
        final_semgrep,
        initial_bandit,
        final_bandit,
        repaired_files,
        failed_files
    )

    elapsed = time.time() - start_time

    # --------------------------------------------------------
    # FINAL SUMMARY
    # --------------------------------------------------------

    print_section(
        "RQ1.1 EXPERIMENT SUMMARY"
    )

    print("INITIAL SCANS")
    print(f"Semgrep findings: {len(initial_semgrep)}")
    print(f"Bandit findings: {len(initial_bandit)}")

    print("\nAFTER DIRECT LLM REPAIR")
    print(f"Semgrep findings: {len(final_semgrep)}")
    print(f"Bandit findings: {len(final_bandit)}")

    print("\nLLM GENERATION")
    print(f"Successfully generated files: {repaired_files}")
    print(f"Files preserved after errors: {failed_files}")

    print(f"\nExecution time: {elapsed:.2f} seconds")

    print(f"\nApplication: {DIRECT_APP}")
    print(f"Reports: {reports_dir}")
    print(f"Summary: {summary_path}")

    print("\nOriginal app/ folder was not modified.")


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:

        print("\n[STOPPED] Experiment interrupted by user.")

    except Exception as error:

        print(f"\n[FAILED] {error}")
        raise
