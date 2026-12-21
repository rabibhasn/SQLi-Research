# SQL Injection Prevention Experiment

Date: 2026-12-20T01:52:58
Model: qwen2.5-coder:7b

## Experimental Workflow

1. Initial Semgrep scan.
2. LLM repair using Semgrep findings.
3. One Semgrep rescan.
4. Initial Bandit scan on the Semgrep-repaired application.
5. LLM repair using Bandit findings.
6. One Bandit rescan.

## Results

| Scanner | Initial findings | After repair |
|---|---:|---:|
| Semgrep | 3 | 0 |
| Bandit | 0 | 0 |

## Interpretation

The Semgrep repair stage was performed before the Bandit stage.
Bandit therefore assessed the application after Semgrep-guided repair.

Semgrep and Bandit findings are not necessarily unique vulnerabilities. Different scanners may report the same underlying issue.

Bandit B608 is heuristic and may produce false positives. Its findings must be reviewed against the actual SQL query and parameter handling.

A zero-finding result does not prove that the application is free of SQL injection or other security vulnerabilities.
Functional testing and SQL injection testing are also required.

## Corrected Application

C:\Users\rabib\Documents\SQLi-Research\app_fixed
