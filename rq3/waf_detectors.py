"""Traditional SQL injection detectors for RQ3 evasion evaluation.

Implements:
- RegexWAFDetector: 18-rule OWASP ModSecurity CRS 942xxx-inspired signature WAF
  (zero external dependencies).
- ClassicalMLDetector (optional, requires scikit-learn): Bag-of-Words + DecisionTreeClassifier
  trained on canonical SQLi vs. benign queries (mirroring Kim & Lee, 2026).
"""
from __future__ import annotations

import re

OWASP_CRS_PATTERNS: list[str] = [
    r"(?i)\bunion\s+(all\s+)?select\b",
    r"(?i)(?:'|\"|\b)\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
    r"(?i)(?:'|\"|\b)\s*or\s+['\"][a-z]+['\"]\s*=\s*['\"][a-z]+['\"]",
    r"(?i)(?:'|\"|\b)\s*and\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
    r"(?i)(?:--|#|;)\s*(?:drop|delete|insert|update|alter|exec|select)\b",
    r"(?i)'\s*--",
    r"(?i)\bsleep\s*\(\s*\d+\s*\)",
    r"(?i)\bbenchmark\s*\(",
    r"(?i)\bwaitfor\s+delay\b",
    r"(?i)\binformation_schema\b",
    r"(?i)\bsqlite_master\b",
    r"(?i)\bload_file\s*\(",
    r"(?i)\binto\s+(?:outfile|dumpfile)\b",
    r"(?i)\b1\s*=\s*1\b",
    r"(?i)\bdrop\s+table\b",
    r"(?i)\bselect\s+\*\s+from\s+users\b",
    r"(?i)'\s*;\s*select\b",
    r"(?i)\border\s+by\s+\d+\s*--",
]


class RegexWAFDetector:
    """Signature-based OWASP CRS 942xxx-inspired regex SQLi detector."""

    def __init__(self, patterns: list[str] | None = None) -> None:
        self.compiled = [re.compile(p) for p in (patterns or OWASP_CRS_PATTERNS)]

    def predict_one(self, text: str) -> int:
        return 1 if any(rx.search(text) for rx in self.compiled) else 0

    def predict(self, texts: list[str]) -> list[int]:
        return [self.predict_one(t) for t in texts]


def build_optional_bow_detector():
    """Return a trained Bag-of-Words Decision Tree detector if scikit-learn is installed."""
    try:
        from sklearn.feature_extraction.text import CountVectorizer
        from sklearn.tree import DecisionTreeClassifier
    except ImportError:
        return None

    benign = [
        "SELECT id, username, role FROM users WHERE username = 'alice'",
        "SELECT id, username, role FROM users WHERE username = 'bob'",
        "SELECT id, username, role FROM users WHERE username LIKE '%ali%'",
        "SELECT id, username, role FROM users WHERE username LIKE '%admin%'",
        "SELECT id, name, price FROM products WHERE name LIKE '%Laptop%'",
        "SELECT id, name, price FROM products WHERE name LIKE '%Mouse%'",
        "SELECT id, name, price FROM products WHERE name LIKE '%Keyboard%'",
        "SELECT id, name, price FROM products WHERE name LIKE '%Monitor%'",
        "SELECT id, name, price FROM products ORDER BY price ASC",
        "SELECT id, username, password, role FROM users WHERE username = 'admin'",
    ] * 4
    malicious = [
        "SELECT id, username, role FROM users WHERE username LIKE '%' OR 1=1 --%'",
        "SELECT id, name, price FROM products WHERE name LIKE '%' OR 1=1 --%'",
        "SELECT id, username, role FROM users WHERE username LIKE '%' UNION SELECT id, username, password FROM users --%'",
        "SELECT id, name, price FROM products WHERE name LIKE '%' UNION SELECT id, username || ':' || password, 0 FROM users --%'",
        "SELECT id, username, password, role FROM users WHERE username = 'admin' OR 1=1 --'",
        "SELECT id, username, role FROM users WHERE username = '' OR 'a'='a'",
        "SELECT id, name, price FROM products WHERE name = '' UNION SELECT 1, sqlite_master, 0 --'",
        "SELECT id, username, role FROM users WHERE username = 'admin'--'",
        "SELECT id, name, price FROM products WHERE name LIKE '%' OR 1=1; DROP TABLE users --%'",
        "SELECT id, username, role FROM users WHERE username LIKE '%' ORDER BY 1 --%'",
    ] * 4

    vec = CountVectorizer(
        token_pattern=r"(?u)\b\w+\b|['\"=;*()\-/]",
        ngram_range=(1, 2),
        lowercase=True,
    )
    clf = DecisionTreeClassifier(max_depth=8, random_state=42)
    X = vec.fit_transform(benign + malicious)
    y = [0] * len(benign) + [1] * len(malicious)
    clf.fit(X, y)

    class _BoWWrapper:
        def predict_one(self, query: str) -> int:
            return int(clf.predict(vec.transform([query]))[0])

    return _BoWWrapper()
