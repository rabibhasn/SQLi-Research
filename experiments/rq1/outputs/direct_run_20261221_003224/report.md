# RQ1.1 - Direct LLM Repair Report

Date: 2026-12-21T00:46:46
Model: qwen2.5-coder:7b

## Experimental condition

The LLM received the original Python source files and a repair
instruction.

No Semgrep findings, Bandit findings, or scanner reports were
provided to the LLM.

## Static analysis results

| Scanner | Before repair | After repair |
|---|---:|---:|
| Semgrep | 3 | 0 |
| Bandit | 3 | 0 |

## LLM generation

Successfully repaired files: 3
Files preserved after generation errors: 0

## Interpretation

The scanner findings indicate whether the configured analysis
tools identified potentially unsafe patterns.

A reduction in findings does not prove that the application
is completely free of SQL injection vulnerabilities.

Functional testing, controlled SQL injection testing, and
manual source-code review are also required.

Bandit and Semgrep findings are tool-specific and should not
automatically be treated as unique vulnerabilities.
