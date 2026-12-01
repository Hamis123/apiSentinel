import time
from concurrent.futures import ThreadPoolExecutor
import httpx


def _execute_one(task):
    method = task.get("method", "GET").upper()
    url = task["url"]
    headers = task.get("headers") or {}
    params = task.get("params")
    json_body = task.get("json")
    timeout = task.get("timeout", 15.0)
    start = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.request(method, url, headers=headers, params=params, json=json_body)
        elapsed = time.perf_counter() - start
        body_text = resp.text
        return {
            "task_id": task.get("id"),
            "scenario": task.get("scenario"),
            "category": task.get("category"),
            "method": method,
            "url": url,
            "status_code": resp.status_code,
            "elapsed_ms": round(elapsed * 1000, 2),
            "response_size": len(resp.content),
            "headers": dict(resp.headers),
            "body": body_text[:4000],
            "error": None,
        }
    except Exception as e:
        elapsed = time.perf_counter() - start
        return {
            "task_id": task.get("id"),
            "scenario": task.get("scenario"),
            "category": task.get("category"),
            "method": method,
            "url": url,
            "status_code": None,
            "elapsed_ms": round(elapsed * 1000, 2),
            "response_size": 0,
            "headers": {},
            "body": "",
            "error": str(e),
        }


def sequential_run(tasks):
    results = []
    start = time.perf_counter()
    for t in tasks:
        results.append(_execute_one(t))
    elapsed = time.perf_counter() - start
    return results, round(elapsed, 4)


def threaded_run(tasks, max_workers=10):
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(_execute_one, tasks))
    elapsed = time.perf_counter() - start
    return results, round(elapsed, 4)


async def _async_run(tasks):
    import asyncio
    import httpx

    async def one(task, client):
        method = task.get("method", "GET").upper()
        url = task["url"]
        headers = task.get("headers") or {}
        params = task.get("params")
        json_body = task.get("json")
        timeout = task.get("timeout", 15.0)
        start = time.perf_counter()
        try:
            resp = await client.request(method, url, headers=headers, params=params, json=json_body)
            elapsed = time.perf_counter() - start
            return {
                "task_id": task.get("id"),
                "scenario": task.get("scenario"),
                "category": task.get("category"),
                "method": method,
                "url": url,
                "status_code": resp.status_code,
                "elapsed_ms": round(elapsed * 1000, 2),
                "response_size": len(resp.content),
                "headers": dict(resp.headers),
                "body": resp.text[:4000],
                "error": None,
            }
        except Exception as e:
            elapsed = time.perf_counter() - start
            return {
                "task_id": task.get("id"),
                "scenario": task.get("scenario"),
                "category": task.get("category"),
                "method": method,
                "url": url,
                "status_code": None,
                "elapsed_ms": round(elapsed * 1000, 2),
                "response_size": 0,
                "headers": {},
                "body": "",
                "error": str(e),
            }

    timeout = 15.0
    start = time.perf_counter()
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        results = await asyncio.gather(*[one(t, client) for t in tasks])
    elapsed = time.perf_counter() - start
    return list(results), round(elapsed, 4)


def async_run(tasks):
    import asyncio
    return asyncio.run(_async_run(tasks))


def metrics_for(results, elapsed):
    n = len(results)
    ok = sum(1 for r in results if r.get("status_code") is not None and 200 <= r["status_code"] < 400)
    errs = sum(1 for r in results if r.get("error"))
    latencies = [r["elapsed_ms"] for r in results]
    avg = round(sum(latencies) / len(latencies), 2) if latencies else 0
    rps = round(n / elapsed, 2) if elapsed > 0 else 0
    return {
        "total_requests": n,
        "successful": ok,
        "errors": errs,
        "elapsed_s": elapsed,
        "requests_per_sec": rps,
        "avg_latency_ms": avg,
        "min_latency_ms": round(min(latencies), 2) if latencies else 0,
        "max_latency_ms": round(max(latencies), 2) if latencies else 0,
    }
