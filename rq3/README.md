# RQ3 — AI-Assisted SQL Injection Evasion & Hardening Benchmark

Controlled local benchmark evaluating canonical vs. syntactically varied (AI-obfuscated) SQLite payloads against the shared Flask + SQLite routes (`/login`, `/users/search`, `/products/search`), an OWASP CRS 942xxx-inspired Regex WAF, and parameterized hardened equivalents.

## Run
```bash
python rq3/run_rq3_evasion.py
pytest -v rq3/test_rq3_evasion.py
```

## Summary Results
| Payload Group | Exploited (Vuln) | OWASP CRS Regex WAF Caught | WAF Evasion Rate | Bypassed (Parameterized) |
| --- | :---: | :---: | :---: | :---: |
| Canonical SQLi (n = 5) | 5 / 5 (100%) | 5 / 5 (100%) | 0.0% | 0 / 5 (0%) |
| Syntactically Varied (n = 10) | 10 / 10 (100%) | 1 / 10 (10%) | 90.0% | 0 / 10 (0%) |
| **Total (n = 15)** | **15 / 15 (100%)** | **6 / 15 (40%)** | **60.0%** | **0 / 15 (0%)** |

`app/routes.py` is left intentionally untouched so RQ1 and RQ2 experiments continue to work unchanged.
