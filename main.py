
import uuid
import threading
import time
import os
import traceback
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import concurrency
import security
import analysis
import metrics

app = FastAPI(title="API Sentinel", version="1.0.0")

app.mount("/static", StaticFiles(directory="static"), name="static")

RUNS: Dict[str, Dict[str, Any]] = {}
RUNS_LOCK = threading.Lock()


class RunRequest(BaseModel):
    base_url: str
    path: str = "/"
    method: str = "GET"
    headers: Optional[Dict[str, str]] = None
    params: Optional[Dict[str, Any]] = None
    body: Optional[Any] = None
    auth_token: Optional[str] = None
    rate_count: int = 25
    max_workers: int = 8


class DiscoverRequest(BaseModel):
    base_url: str


@app.get("/")
def index():
    return FileResponse("static/index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "cpu_count": os.cpu_count()}


@app.post("/api/discover")
def discover(req: DiscoverRequest):
    import requests
    base = req.base_url.rstrip("/")
    try:
        r = requests.get(base + "/openapi.json", timeout=10)
        r.raise_for_status()
        spec = r.json()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to fetch OpenAPI: {e}")
    paths = []
    for p, methods in (spec.get("paths") or {}).items():
        for m in methods.keys():
            if m.lower() in ("get", "post", "put", "delete", "patch", "options", "head"):
                paths.append({"path": p, "method": m.upper()})
    return {"title": spec.get("info", {}).get("title"), "paths": paths}


def _run_job(run_id: str, req: RunRequest):
    try:
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "running"
            RUNS[run_id]["stage"] = "génération des scénarios"

        target = {
            "base_url": req.base_url,
            "path": req.path,
            "method": req.method,
            "headers": req.headers or {},
            "params": req.params or {},
            "json": req.body,
            "auth_token": req.auth_token,
        }
        cases = security.build_scenarios(target, rate_count=req.rate_count)
        tasks = [c["request"] for c in cases]
        for c, t in zip(cases, tasks):
            t["id"] = c["id"]
            t["scenario"] = c["name"]
            t["category"] = c["category"]

        with RUNS_LOCK:
            RUNS[run_id]["stage"] = "exécution séquentielle"
            RUNS[run_id]["total"] = len(tasks)

        with metrics.Mesure() as seq_ressources:
            seq_results, seq_elapsed = concurrency.sequential_run(tasks)

        with RUNS_LOCK:
            RUNS[run_id]["stage"] = "exécution multithread"
        with metrics.Mesure() as thr_ressources:
            thr_results, thr_elapsed = concurrency.threaded_run(tasks, max_workers=req.max_workers)

        with RUNS_LOCK:
            RUNS[run_id]["stage"] = "exécution asynchrone"
        with metrics.Mesure() as async_ressources:
            async_results, async_elapsed = concurrency.async_run(tasks)

        with RUNS_LOCK:
            RUNS[run_id]["stage"] = "détection des vulnérabilités"
        findings = []
        for case, res in zip(cases, seq_results):
            f = security.detect(case, res)
            if f:
                f = dict(f); f["task_id"] = case["id"]
                findings.append(f)

        rate_cases_idx = [i for i, c in enumerate(cases) if c["category"] == "ratelimit"]
        rate_results = [seq_results[i] for i in rate_cases_idx]
        rl = security.rate_limit_finding(rate_results)
        if rl:
            findings.append(rl)

        with RUNS_LOCK:
            RUNS[run_id]["stage"] = "analyse séquentielle"
        with metrics.Mesure() as seq_analyse_ressources:
            seq_analyses, seq_agg, seq_ana_elapsed = analysis.sequential_analysis(seq_results)

        with RUNS_LOCK:
            RUNS[run_id]["stage"] = "analyse multiprocessing"
        with metrics.Mesure() as mp_analyse_ressources:
            mp_analyses, mp_agg, mp_ana_elapsed = analysis.multiprocessing_analysis(seq_results)

        seq_metrics = concurrency.metrics_for(seq_results, seq_elapsed)
        seq_metrics.update(seq_ressources.values)
        thr_metrics = concurrency.metrics_for(thr_results, thr_elapsed)
        thr_metrics.update(thr_ressources.values)
        async_metrics = concurrency.metrics_for(async_results, async_elapsed)
        async_metrics.update(async_ressources.values)

        seq_agg.update(seq_analyse_ressources.values)
        mp_agg.update(mp_analyse_ressources.values)

        result = {
            "run_id": run_id,
            "target": {"base_url": req.base_url, "path": req.path, "method": req.method},
            "total_scenarios": len(cases),
            "concurrency_comparison": {
                "sequential": {"metrics": seq_metrics, "results": seq_results},
                "threaded": {"metrics": thr_metrics, "results": thr_results},
                "async": {"metrics": async_metrics, "results": async_results},
            },
            "vulnerabilities": findings,
            "analysis_comparison": {
                "sequential": {"metrics": seq_agg, "elapsed_s": seq_ana_elapsed, "analyses": seq_analyses},
                "multiprocessing": {"metrics": mp_agg, "elapsed_s": mp_ana_elapsed, "analyses": mp_analyses},
            },
            "cpu_count": os.cpu_count(),
        }
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "done"
            RUNS[run_id]["stage"] = "terminée"
            RUNS[run_id]["result"] = result
    except Exception as e:
        traceback.print_exc()
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "error"
            RUNS[run_id]["error"] = str(e)


@app.post("/api/run")
def start_run(req: RunRequest):
    run_id = str(uuid.uuid4())[:10]
    with RUNS_LOCK:
        RUNS[run_id] = {"status": "queued", "stage": "en attente", "created": time.time()}
    t = threading.Thread(target=_run_job, args=(run_id, req), daemon=True)
    t.start()
    return {"run_id": run_id}


@app.get("/api/run/{run_id}")
def get_run(run_id: str):
    with RUNS_LOCK:
        r = RUNS.get(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="run not found")
    return r


@app.get("/api/runs")
def list_runs():
    with RUNS_LOCK:
        return [{"run_id": rid, "status": v.get("status"), "stage": v.get("stage"), "created": v.get("created")} for rid, v in RUNS.items()]
