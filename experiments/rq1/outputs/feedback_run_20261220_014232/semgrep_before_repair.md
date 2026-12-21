# Semgrep Security Report

Stage: Initial scan
Date: 2026-12-20T01:43:17

## Summary

- Scanner: Semgrep
- Stage: Initial scan
- Total findings: 3

## Findings

### routes.py

**Rule:** semgrep-rules.flask-sql-injection
**Line:** 75
**Severity:** ERROR
**Confidence:** N/A
**Message:** User-controlled input is interpolated into SQL and passed to execute(). Use parameterized queries.

```python
requires login
```

**Rule:** semgrep-rules.flask-sql-injection
**Line:** 111
**Severity:** ERROR
**Confidence:** N/A
**Message:** User-controlled input is interpolated into SQL and passed to execute(). Use parameterized queries.

```python
requires login
```

**Rule:** semgrep-rules.flask-sql-injection
**Line:** 129
**Severity:** ERROR
**Confidence:** N/A
**Message:** User-controlled input is interpolated into SQL and passed to execute(). Use parameterized queries.

```python
requires login
```

## Limitations

Scanner findings are indicators and require review.
A zero-finding result does not prove that the application is free from vulnerabilities.
