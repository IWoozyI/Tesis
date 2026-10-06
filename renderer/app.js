const RISKS = [
  ["M1", "Improper Credential Usage", "Credenciales, tokens y secretos."],
  ["M2", "Inadequate Supply Chain Security", "Dependencias y componentes."],
  ["M3", "Insecure Authentication / Authorization", "Autenticación y autorización."],
  ["M4", "Insufficient Input / Output Validation", "Validación de entradas y salidas."],
  ["M5", "Insecure Communication", "TLS, HTTP y comunicación."],
  ["M6", "Inadequate Privacy Controls", "Privacidad y datos personales."],
  ["M7", "Insufficient Binary Protections", "Ingeniería inversa y binarios."],
  ["M8", "Security Misconfiguration", "Configuraciones inseguras."],
  ["M9", "Insecure Data Storage", "Almacenamiento local."],
  ["M10", "Insufficient Cryptography", "Criptografía."]
];

const TOOL_MAP = {
  M1: ["Gitleaks", "Semgrep"],
  M2: ["Trivy"],
  M3: ["Semgrep", "MobSF"],
  M4: ["Semgrep"],
  M5: ["MobSF", "Semgrep"],
  M6: ["MobSF", "Semgrep"],
  M7: ["MobSF"],
  M8: ["MobSF", "Trivy"],
  M9: ["MobSF", "Semgrep"],
  M10: ["MobSF", "Semgrep"]
};

const TOOL_DESC = {
  MobSF: "Análisis móvil",
  Semgrep: "SAST",
  Gitleaks: "Secretos",
  Trivy: "SCA"
};

let selected = new Set();
let folder = null;
let lastResult = null;

const $ = id => document.getElementById(id);

$("risks").innerHTML = RISKS.map(([id, name, desc]) =>
  `<button class="risk" data-id="${id}">
    <div class="check">✓</div>
    <div><b>${id} · ${name}</b><p>${desc}</p></div>
  </button>`
).join("");

document.querySelectorAll(".risk").forEach(btn => {
  btn.onclick = () => {
    selected.has(btn.dataset.id) ? selected.delete(btn.dataset.id) : selected.add(btn.dataset.id);
    btn.classList.toggle("sel");
    refreshTools();
  };
});

function refreshTools() {
  $("sum").textContent = `${selected.size} riesgos seleccionados`;
  const active = new Set([...selected].flatMap(r => TOOL_MAP[r]));
  $("tool-cards").innerHTML = Object.entries(TOOL_DESC).map(([name, desc]) =>
    `<div class="tool ${active.has(name) ? "active" : ""}">
      <b>${name}</b>
      <small>${desc}</small>
      <i>${active.has(name) ? "ACTIVA" : "NO NECESARIA"}</i>
    </div>`
  ).join("");
}

refreshTools();

$("all").onclick = () => {
  const selectAll = selected.size < RISKS.length;
  RISKS.forEach(([id]) => selectAll ? selected.add(id) : selected.delete(id));
  document.querySelectorAll(".risk").forEach(btn => btn.classList.toggle("sel", selectAll));
  refreshTools();
};

$("choose").onclick = async () => {
  folder = await window.msa.folder();
  if (folder) {
    $("name").textContent = folder.split(/[\\/]/).pop();
    $("path").textContent = folder;
  }
};

async function loadConfig() {
  const cfg = await window.msa.getConfig();
  $("mobsf-url").value = cfg.mobsfUrl || "http://127.0.0.1:8000";
  $("mobsf-key").value = cfg.mobsfApiKey || "";
}

$("save-config").onclick = async () => {
  await window.msa.setConfig({
    mobsfUrl: $("mobsf-url").value.trim(),
    mobsfApiKey: $("mobsf-key").value.trim()
  });
  $("config-msg").textContent = "✓ Configuración guardada";
  setTimeout(() => { $("config-msg").textContent = ""; }, 3000);
};

const INSTALLABLE = [
  { id: "semgrep", name: "Semgrep", desc: "Requiere Python 3" },
  { id: "gitleaks", name: "Gitleaks", desc: "Descarga directa" },
  { id: "trivy", name: "Trivy", desc: "Descarga directa" },
  { id: "mobsf", name: "MobSF", desc: "Requiere Docker" }
];

let installing = false;

function renderInstallGrid(status) {
  $("install-grid").innerHTML = INSTALLABLE.map(t => {
    const st = t.id === "mobsf" ? status?.mobsf : status?.[t.id];
    const ok = st?.installed;
    return `<div class="install-item ${ok ? "ok" : ""}">
      <div><b>${t.name}</b><small>${t.desc}</small></div>
      <button class="install-btn" data-tool="${t.id}" ${installing ? "disabled" : ""}>
        ${ok ? "Reinstalar" : "Instalar"}
      </button>
    </div>`;
  }).join("");

  document.querySelectorAll(".install-btn").forEach(btn => {
    btn.onclick = () => runInstall(btn.dataset.tool);
  });
}

async function showToolStatus() {
  const r = await window.msa.check();
  if (r.toolsDir) $("tools-dir").textContent = r.toolsDir;
  $("tool-status").innerHTML = `
    <div class="status-grid">
      ${["semgrep", "gitleaks", "trivy"].map(t => `
        <div class="status-item ${r[t].installed ? "ok" : "fail"}">
          <b>${t}</b>
          <small>${r[t].installed ? r[t].version : "No instalado"}
            ${r[t].local ? " · local" : ""}</small>
        </div>`).join("")}
      <div class="status-item ${r.mobsf.installed ? "ok" : "fail"}">
        <b>MobSF</b>
        <small>${r.mobsf.installed ? r.mobsf.version : r.mobsf.version || "Servidor no disponible"}</small>
      </div>
    </div>`;
  renderInstallGrid(r);
}

function setProgress(visible, pct, text) {
  $("install-progress").style.display = visible ? "block" : "none";
  $("progress-fill").style.width = `${pct}%`;
  $("progress-text").textContent = text;
}

function appendLog(msg, ok = true) {
  const el = $("install-log");
  el.innerHTML += `<div class="log-line ${ok ? "ok" : "fail"}">${esc(msg)}</div>`;
  el.scrollTop = el.scrollHeight;
}

async function runInstall(tool) {
  if (installing) return;
  installing = true;
  $("install-log").innerHTML = "";
  setProgress(true, 0, `Instalando ${tool}...`);
  renderInstallGrid(await window.msa.check());

  const result = await window.msa.installTool(tool);
  if (result.ok) {
    appendLog(`✓ ${tool}: ${result.version || "instalado"}${result.pathAdded ? " — agregado al PATH" : ""}`);
    if (tool === "mobsf") {
      $("mobsf-url").value = "http://127.0.0.1:8000";
      $("mobsf-key").value = "msa-demo-key-2024";
      await window.msa.setConfig({ mobsfUrl: "http://127.0.0.1:8000", mobsfApiKey: "msa-demo-key-2024" });
    }
  } else {
    appendLog(`✗ ${tool}: ${result.error}`, false);
  }

  setProgress(false, 100, "");
  installing = false;
  showToolStatus();
}

$("install-all").onclick = async () => {
  if (installing) return;
  if (!confirm("Se instalarán Semgrep, Gitleaks y Trivy. Semgrep requiere Python 3 instalado. ¿Continuar?")) return;

  installing = true;
  $("install-log").innerHTML = "";
  setProgress(true, 0, "Iniciando instalación...");
  renderInstallGrid(await window.msa.check());

  const result = await window.msa.installAll();
  for (const [tool, info] of Object.entries(result.results || {})) {
    if (info.ok !== false) {
      appendLog(`✓ ${tool}: ${info.version || "instalado"}`);
    } else {
      appendLog(`✗ ${tool}: ${info.error}`, false);
    }
  }

  setProgress(false, 100, "");
  installing = false;
  showToolStatus();
};

window.msa.onInstallProgress(data => {
  setProgress(true, data.percent || 0, `${data.tool}: ${data.step}`);
});

$("verify").onclick = async () => {
  const r = await window.msa.check();
  const lines = ["semgrep", "gitleaks", "trivy"].map(t =>
    `${t}: ${r[t].installed ? "✓ " + r[t].version : "✗ No en PATH"}`
  );
  lines.push(`MobSF: ${r.mobsf.installed ? "✓ " + r.mobsf.version : "✗ " + r.mobsf.version}`);
  alert(lines.join("\n"));
};

function page(name) {
  document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
  $(name).classList.add("active");
  document.querySelectorAll("nav button").forEach(b => b.classList.toggle("on", b.dataset.p === name));
  const titles = {
    analysis: "Análisis de seguridad",
    results: "Resultados",
    "tools-page": "Herramientas",
    reports: "Reporte"
  };
  $("title").textContent = titles[name] || name;
  if (name === "tools-page") showToolStatus();
  if (name === "reports") renderReportPreview();
}

document.querySelectorAll("nav button").forEach(btn => {
  btn.onclick = () => page(btn.dataset.p);
});

$("start").onclick = async () => {
  if (!folder) return alert("Selecciona una carpeta de proyecto.");
  if (!selected.size) return alert("Selecciona al menos un riesgo OWASP.");

  $("status").textContent = "● Analizando...";
  $("findings").innerHTML = "<div class='empty'>Analizando proyecto, esto puede tardar varios minutos...</div>";
  $("exec-log").innerHTML = "";
  page("results");

  const tools = [...new Set([...selected].flatMap(r => TOOL_MAP[r]))];
  lastResult = await window.msa.analyze({ folder, risks: [...selected], tools });

  if (!lastResult.ok) {
    alert(lastResult.error || "Error en el análisis");
    $("status").textContent = "● Error";
    return;
  }

  $("status").textContent = "● Análisis completado";
  renderResults();
  renderReportPreview();
};

function renderExecLog() {
  if (!lastResult?.exec?.length) {
    $("exec-log").innerHTML = "";
    return;
  }
  $("exec-log").innerHTML = `
    <div class="exec-title">Ejecución de herramientas</div>
    ${lastResult.exec.map(e => `
      <div class="exec-item ${e.ok ? "ok" : "fail"}">
        <b>${esc(e.tool)}</b>
        <span>${e.ok ? "✓" : "✗"}</span>
        <small>${esc(e.message || e.error || (e.ok ? "Completado" : "Falló"))}</small>
      </div>`).join("")}`;
}

function renderResults() {
  renderExecLog();
  const c = lastResult.counts;
  $("stats").innerHTML = ["Critical", "High", "Medium", "Low", "Unclassified"].map(s =>
    `<div class="stat"><b>${c[s] || 0}</b><small>${s}</small></div>`
  ).join("");

  $("findings").innerHTML = lastResult.findings.length
    ? lastResult.findings.map(f => `
      <div class="finding">
        <div class="ow">${esc(f.owasp.join(" · "))}</div>
        <div>
          <b>${esc(f.title)}</b>
          <small>${esc(f.source)} · ${esc(f.file)}${f.line ? ":" + f.line : ""}<br>${esc(f.evidence)}</small>
        </div>
        <span class="sev ${f.severity}">${f.severity}</span>
      </div>`).join("")
    : "<div class='empty'>No se encontraron hallazgos para los riesgos seleccionados.</div>";
}

function renderReportPreview() {
  const el = $("report-preview");
  const btn = $("export-report");
  if (!lastResult) {
    el.className = "empty";
    el.textContent = "Ejecuta un análisis para generar el reporte HTML.";
    btn.style.display = "none";
    return;
  }
  el.className = "report-summary";
  el.innerHTML = `
    <p><b>Proyecto:</b> ${esc(lastResult.folder || folder || "N/A")}</p>
    <p><b>Fecha:</b> ${esc(new Date(lastResult.scannedAt).toLocaleString("es"))}</p>
    <p><b>Riesgos analizados:</b> ${esc((lastResult.risks || []).join(", "))}</p>
    <p><b>Total hallazgos:</b> ${lastResult.findings.length}</p>
    <div class="stats" style="margin-top:12px">
      ${["Critical", "High", "Medium", "Low"].map(s =>
        `<div class="stat"><b>${lastResult.counts[s] || 0}</b><small>${s}</small></div>`
      ).join("")}
    </div>`;
  btn.style.display = "inline-block";
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c])
  );
}

$("export").onclick = async () => {
  if (!lastResult) return alert("No hay resultados para exportar.");
  const path = await window.msa.export(lastResult);
  if (path) alert("Reporte guardado en:\n" + path);
};

$("export-report").onclick = () => $("export").click();

loadConfig();
