const $ = (id) => document.getElementById(id);
let currentRun = null;
let concChart = null, anaChart = null;
let concData = null, anaData = null;

const APPROCHE = {
  sequential: "Séquentiel",
  threaded: "Multithread",
  async: "Asynchrone",
  multiprocessing: "Multiprocessing",
};

const GRAVITE = {
  Critical: "Critique",
  High: "Élevée",
  Medium: "Moyenne",
  Low: "Faible",
};

const STATUT = {
  queued: "En file d'attente",
  running: "En cours",
  done: "Terminé",
  error: "Erreur",
};

const COULEURS = {
  sequential: "#b68400",
  threaded: "#a20003",
  async: "#426c00",
  multiprocessing: "#008db6",
};


const RESSOURCES = [
  { source: "concurrency_comparison", key: "sequential", label: "Séquentiel", group: "es", color: COULEURS.sequential },
  { source: "concurrency_comparison", key: "threaded", label: "Multithread", group: "es", color: COULEURS.threaded },
  { source: "concurrency_comparison", key: "async", label: "Asynchrone", group: "es", color: COULEURS.async },
  { source: "analysis_comparison", key: "sequential", label: "Séquentiel", group: "cpu", color: COULEURS.sequential },
  { source: "analysis_comparison", key: "multiprocessing", label: "Multiprocessing", group: "cpu", color: COULEURS.multiprocessing },
];

const GROUPES = [
  { id: "es", titre: "Charge d'entrée/sortie (réseau)" },
  { id: "cpu", titre: "Charge de calcul (analyse)" },
];

function num(v, digits) {
  const n = Number(v);
  return Number.isFinite(n) ? n.toFixed(digits).replace(".", ",") : "—";
}

function parseJson(text) {
  try { return text.trim() ? JSON.parse(text) : null; } catch { return null; }
}

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function setStatus(text, kind) {
  const el = $("statusText");
  el.className = "status" + (kind ? " " + kind : "");
  el.textContent = text;
}

/* ---------------- Découverte des endpoints ---------------- */
$("discoverBtn").addEventListener("click", async () => {
  const base = $("baseUrl").value.trim();
  setStatus("Découverte des endpoints…", "running");
  try {
    const r = await fetch("/api/discover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_url: base }),
    });
    const data = await r.json();
    if (!r.ok) { setStatus("Échec de la découverte : " + (data.detail || ""), "error"); return; }
    const sel = $("pathSelect");
    sel.innerHTML = "";
    data.paths.forEach(p => {
      const opt = document.createElement("option");
      opt.value = p.path;
      opt.textContent = `${p.method} ${p.path}`;
      opt.dataset.method = p.method;
      sel.appendChild(opt);
    });
    if (data.paths.length) {
      $("pathInput").value = data.paths[0].path;
      $("method").value = data.paths[0].method;
    }
    setStatus(`${data.paths.length} endpoint(s) découvert(s) sur ${data.title || base}.`, "done");
  } catch (e) {
    setStatus("Échec de la découverte : " + e.message, "error");
  }
});

$("pathSelect").addEventListener("change", (e) => {
  const opt = e.target.selectedOptions[0];
  if (opt) { $("pathInput").value = opt.value; $("method").value = opt.dataset.method; }
});

/* ---------------- Lancement ---------------- */
$("runBtn").addEventListener("click", async () => {
  const body = {
    base_url: $("baseUrl").value.trim(),
    path: $("pathInput").value.trim(),
    method: $("method").value,
    headers: parseJson($("headers").value),
    params: parseJson($("params").value),
    body: parseJson($("body").value),
    auth_token: $("token").value.trim() || null,
    rate_count: parseInt($("rateCount").value) || 25,
    max_workers: parseInt($("maxWorkers").value) || 8,
  };
  setStatus("Démarrage de la campagne…", "running");
  $("results").classList.add("hidden");
  $("runBtn").disabled = true;
  try {
    const r = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await r.json();
    if (!r.ok) { setStatus("Erreur : " + (data.detail || ""), "error"); $("runBtn").disabled = false; return; }
    currentRun = data.run_id;
    poll();
  } catch (e) {
    setStatus("Erreur : " + e.message, "error");
    $("runBtn").disabled = false;
  }
});

async function poll() {
  if (!currentRun) return;
  try {
    const r = await fetch("/api/run/" + currentRun);
    const data = await r.json();
    if (data.status === "done") {
      renderResults(data.result);
      setStatus("Campagne terminée", "done");
      $("runBtn").disabled = false;
      return;
    }
    if (data.status === "error") {
      setStatus("Erreur : " + (data.error || "inconnue"), "error");
      $("runBtn").disabled = false;
      return;
    }
    setStatus(`${STATUT[data.status] || data.status} — ${data.stage || ""}`, "running");
    setTimeout(poll, 1500);
  } catch (e) {
    setTimeout(poll, 2500);
  }
}

/* ---------------- Rendu des résultats ---------------- */
function renderResults(res) {
  $("results").classList.remove("hidden");
  renderVulnerabilities(res.vulnerabilities || []);
  renderConcurrency(res.concurrency_comparison);
  renderAnalysis(res.analysis_comparison);
  renderRessources(res);
}

function renderVulnerabilities(vulns) {
  const sevCount = {};
  vulns.forEach(v => { sevCount[v.severity] = (sevCount[v.severity] || 0) + 1; });

  if (!vulns.length) {
    $("vulnSummary").textContent = "Aucune vulnérabilité détectée sur cette campagne.";
  } else {
    const detail = Object.entries(sevCount)
      .map(([k, v]) => `${GRAVITE[k] || k} : ${v}`)
      .join(" · ");
    $("vulnSummary").textContent = `${vulns.length} vulnérabilité(s) potentielle(s) détectée(s) — ${detail}`;
  }

  const tbody = $("vulnTable").querySelector("tbody");
  if (!vulns.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty">Aucun résultat à afficher.</td></tr>`;
    return;
  }
  tbody.innerHTML = vulns.map(v => `
    <tr>
      <td>${esc(v.scenario)}</td>
      <td>${esc(v.category)}</td>
      <td><span class="pill sev-${esc(v.severity)}">${esc(GRAVITE[v.severity] || v.severity)}</span></td>
      <td>${esc(v.evidence)}</td>
      <td>${esc(v.recommendation)}</td>
    </tr>`).join("");
}

function renderConcurrency(cc) {
  const tbody = $("concTable").querySelector("tbody");
  const labels = [], rps = [], colors = [];

  tbody.innerHTML = ["sequential", "threaded", "async"].map(key => {
    const m = cc[key].metrics;
    labels.push(APPROCHE[key]);
    rps.push(m.requests_per_sec);
    colors.push(COULEURS[key]);
    return `<tr>
      <td>${APPROCHE[key]}</td>
      <td>${m.total_requests}</td>
      <td>${m.successful}</td>
      <td>${m.errors}</td>
      <td>${m.elapsed_s}</td>
      <td>${m.requests_per_sec}</td>
      <td>${m.avg_latency_ms}</td>
    </tr>`;
  }).join("");

  concData = { labels, values: rps, colors, titre: "Débit (requêtes/s)" };
 
  concChart = destroyChart(concChart);
  if (isVisible("tab-concurrency")) drawConc();
}

function drawConc() {
  if (!concData) return;
  concChart = destroyChart(concChart);
  concChart = new Chart($("concChart"), barConfig(concData));
}

function drawAna() {
  if (!anaData) return;
  anaChart = destroyChart(anaChart);
  anaChart = new Chart($("anaChart"), barConfig(anaData));
}

function destroyChart(chart) {
  if (chart) chart.destroy();
  return null;
}

function isVisible(id) {
  return !$(id).classList.contains("hidden");
}

function barConfig(d) {
  return {
    type: "bar",
    data: {
      labels: d.labels,
      datasets: [{
        label: d.titre,
        data: d.values,
        backgroundColor: d.colors,
        borderRadius: 6,
        maxBarThickness: 90,
      }],
    },
    options: chartOptions(),
  };
}

function renderAnalysis(ac) {
  const tbody = $("anaTable").querySelector("tbody");
  const labels = [], elapsed = [], colors = [];

  tbody.innerHTML = ["sequential", "multiprocessing"].map(key => {
    const m = ac[key].metrics;
    labels.push(APPROCHE[key]);
    elapsed.push(ac[key].elapsed_s);
    colors.push(COULEURS[key]);
    return `<tr>
      <td>${APPROCHE[key]}</td>
      <td>${m.total_analyzed}</td>
      <td>${ac[key].elapsed_s}</td>
    </tr>`;
  }).join("");

  anaData = { labels, values: elapsed, colors, titre: "Durée (s)" };
  anaChart = destroyChart(anaChart);
  if (isVisible("tab-analysis")) drawAna();
}

/* Onglet Ressources : deux graphiques en barres, une ligne par technique et
   une échelle commune, pour comparer les techniques d'un coup d'œil. */
function renderRessources(res) {
  const boite = $("resCharts");
  const lignes = RESSOURCES.map(s => {
    const bloc = (res[s.source] || {})[s.key];
    if (!bloc) return null;
    const m = bloc.metrics;
    return {
      label: s.label,
      group: s.group,
      color: s.color,
      elapsed: bloc.elapsed_s != null ? bloc.elapsed_s : m.elapsed_s,
      coeurs: m.cpu_percent / 100,
      mem: m.peak_mem_mb,
    };
  }).filter(Boolean);

  if (!lignes.length) {
    boite.innerHTML = '<p class="empty">Aucune mesure disponible.</p>';
    return;
  }

  boite.innerHTML =
    graphiqueRessources("Cœurs utilisés", ".",
      lignes, l => l.coeurs, v => `${num(v, 2)} ${v >= 2 ? "cœurs" : "cœur"}`,
      "Technique la plus gourmande en processeur :") +
    graphiqueRessources("Mémoire pic", "Mémoire résidente maximale, processus et processus enfants compris.",
      lignes, l => l.mem, v => `${num(v, 1)} Mo`,
      "Technique la plus gourmande en mémoire :");
}

function graphiqueRessources(titre, sous, lignes, valeur, format, phrase) {
  const max = Math.max(...lignes.map(valeur), 0.001);
  const top = lignes.reduce((a, b) => (valeur(b) > valeur(a) ? b : a));

  const groupes = GROUPES.map(g => {
    const items = lignes.filter(l => l.group === g.id);
    if (!items.length) return "";
    const rows = items.map(l => {
      const v = valeur(l);
      const width = Math.max(2, v / max * 100).toFixed(1);
      return `<div class="res-row">
        <span class="res-name">${l.label}<em>${num(l.elapsed, 2)} s</em></span>
        <span class="res-bar"><i style="width:${width}%;background:${l.color}"></i></span>
        <span class="res-val">${format(v)}</span>
      </div>`;
    }).join("");
    return `<div class="res-group"><p class="res-group-label">${g.titre}</p>${rows}</div>`;
  }).join("");

  return `<section class="res-chart">
    <h3>${titre}</h3>
    <p class="res-sub">${sous}</p>
    ${groupes}
    <p class="res-foot">${phrase} <strong>${top.label} (${top.group === "es" ? "E/S" : "CPU"})</strong>, ${format(valeur(top))}.</p>
  </section>`;
}

function chartOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      title: { display: false },
      tooltip: { mode: "index", intersect: false },
    },
    scales: {
      x: { grid: { display: false }, ticks: { color: "#64748b" } },
      y: { beginAtZero: true, grid: { color: "#e6ecf5" }, ticks: { color: "#64748b" } },
    },
  };
}

/* ---------------- Onglets ---------------- */
document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    document.querySelectorAll(".tabcontent").forEach(tc => tc.classList.add("hidden"));
    document.getElementById("tab-" + tab).classList.remove("hidden");
    if (tab === "concurrency") drawConc();
    if (tab === "analysis") drawAna();
  });
});
