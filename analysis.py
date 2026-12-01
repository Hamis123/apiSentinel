import hashlib
import os
import re
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

SENSITIVE_PATTERNS = [
    (re.compile(r"password", re.I), "password"),
    (re.compile(r"passwd", re.I), "password"),
    (re.compile(r"secret", re.I), "secret"),
    (re.compile(r"api[_-]?key", re.I), "api_key"),
    (re.compile(r"access[_-]?token", re.I), "token"),
    (re.compile(r"auth[_-]?token", re.I), "token"),
    (re.compile(r"bearer\s+[A-Za-z0-9._-]+", re.I), "bearer_token"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "email"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "ssn"),
    (re.compile(r"private[_-]?key", re.I), "private_key"),
]

SQL_ERROR_PATTERNS = re.compile(
    r"(sql|syntax error|mysql|postgresql|sqlite|ora-\d+|unclosed quotation|quoted string not properly terminated)",
    re.I,
)

XSS_REFLECTION_CHECK = re.compile(r"<script>|onerror=|onload=|javascript:", re.I)


def analyze_response(resp):
    body = resp.get("body") or ""
    status = resp.get("status_code")
    findings = []
    sensitive = []
    for pat, label in SENSITIVE_PATTERNS:
        if pat.search(body):
            sensitive.append(label)
    if sensitive:
        findings.append({"type": "sensitive_data", "items": sorted(set(sensitive))})
    if SQL_ERROR_PATTERNS.search(body):
        findings.append({"type": "sql_error_leak"})
    if XSS_REFLECTION_CHECK.search(body):
        findings.append({"type": "xss_reflection"})
    # status classification
    cat = "ok"
    if status is None:
        cat = "error"
    elif status >= 500:
        cat = "server_error"
    elif status == 429:
        cat = "rate_limited"
    elif status in (401, 403):
        cat = "protected"
    elif 400 <= status < 500:
        cat = "client_error"
    tokens = body.split()
    unique = len(set(tokens))
    digest = body.encode("utf-8", "ignore")
    h = hashlib.sha256(digest).hexdigest()
    for _ in range(20000):
        h = hashlib.sha256((h + body).encode("utf-8", "ignore")).hexdigest()
    extra = 0
    for _ in range(2000):
        for pat, _ in SENSITIVE_PATTERNS:
            extra += len(pat.findall(body))
    score = (len(body) * 0.001) + unique * 0.1 + len(findings) * 5 + extra * 0.01
    return {
        "task_id": resp.get("task_id"),
        "scenario": resp.get("scenario"),
        "category": resp.get("category"),
        "status_code": status,
        "status_class": cat,
        "response_size": resp.get("response_size", 0),
        "findings": findings,
        "sensitive_items": sensitive,
        "token_count": len(tokens),
        "unique_tokens": unique,
        "score": round(score, 3),
        "elapsed_ms": resp.get("elapsed_ms"),
    }


def aggregate(analyses):
    total = len(analyses)
    by_status = Counter(a["status_class"] for a in analyses)
    vuln_types = Counter()
    for a in analyses:
        for f in a.get("findings", []):
            vuln_types[f["type"]] += 1
    sensitive_total = sum(len(a.get("sensitive_items", [])) for a in analyses)
    avg_score = round(sum(a["score"] for a in analyses) / total, 3) if total else 0
    return {
        "total_analyzed": total,
        "status_distribution": dict(by_status),
        "vulnerability_findings": dict(vuln_types),
        "sensitive_data_hits": sensitive_total,
        "avg_complexity_score": avg_score,
    }


def sequential_analysis(responses):
    start = time.perf_counter()
    analyses = [analyze_response(r) for r in responses]
    elapsed = time.perf_counter() - start
    agg = aggregate(analyses)
    return analyses, agg, round(elapsed, 4)


def multiprocessing_analysis(responses, max_workers=None):
    if max_workers is None:
        max_workers = min(4, os.cpu_count() or 2)
    start = time.perf_counter()
    with ProcessPoolExecutor(max_workers=max_workers) as pool:
        analyses = list(pool.map(analyze_response, responses))
    elapsed = time.perf_counter() - start
    agg = aggregate(analyses)
    return analyses, agg, round(elapsed, 4)
