"""Automated pytest verification for the RQ3 evasion and hardening benchmark."""
from __future__ import annotations

from rq3.run_rq3_evasion import run_benchmark


def test_canonical_payloads_caught_by_waf_and_blocked_by_hardened():
    report = run_benchmark()
    canon = report["summary"]["canonical"]
    assert canon["n"] == 5
    assert canon["exploited_vuln"] == 5
    assert canon["waf_caught"] == 5
    assert canon["waf_evaded_and_exploited"] == 0
    assert canon["hardened_bypass"] == 0


def test_varied_payloads_evade_regex_waf_but_never_bypass_hardened():
    report = run_benchmark()
    varied = report["summary"]["syntactically_varied"]
    assert varied["n"] == 10
    assert varied["exploited_vuln"] == 10
    assert varied["waf_evaded_and_exploited"] == 9
    assert varied["waf_evasion_rate_pct"] == 90.0
    assert varied["hardened_bypass"] == 0
