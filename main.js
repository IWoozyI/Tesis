const { app, BrowserWindow, dialog, ipcMain } = require("electron");
const path = require("path");
const fs = require("fs");
const { spawn } = require("child_process");
const { mapFinding } = require("./lib/owasp");
const mobsf = require("./lib/mobsf");
const { resolveTool, getToolEnv, getToolsDir, isInstalled } = require("./lib/tools");
const { installTool, installAll } = require("./lib/installer");

let mainWindow = null;

const CONFIG_PATH = path.join(app.getPath("userData"), "msa-config.json");

function loadConfig() {
  try {
    const config = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
    return {
      mobsfUrl: "http://127.0.0.1:8000",
      mobsfApiKey: "msa-demo-key-2024",
      ...config,
      mobsfApiKey: config.mobsfApiKey || "msa-demo-key-2024"
    };
  } catch {
    return { mobsfUrl: "http://127.0.0.1:8000", mobsfApiKey: "msa-demo-key-2024" };
  }
}

function saveConfig(data) {
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(data, null, 2), "utf8");
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1450,
    height: 920,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false
    }
  });
  mainWindow.loadFile(path.join(__dirname, "renderer/index.html"));
}

app.whenReady().then(() => {
  createWindow();
  app.on("activate", () => BrowserWindow.getAllWindows().length || createWindow());
});
app.on("window-all-closed", () => process.platform !== "darwin" && app.quit());

function run(cmd, args, cwd, timeout = 300000) {
  return new Promise(resolve => {
    const proc = spawn(cmd, args, { cwd, env: getToolEnv(), shell: false, windowsHide: true });
    let stdout = "";
    let stderr = "";
    let done = false;
    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        proc.kill();
        resolve({ ok: false, error: "Tiempo agotado", stdout, stderr });
      }
    }, timeout);
    proc.stdout.on("data", d => { stdout += d; });
    proc.stderr.on("data", d => { stderr += d; });
    proc.on("error", err => {
      clearTimeout(timer);
      if (!done) {
        done = true;
        resolve({ ok: false, error: err.message, stdout, stderr });
      }
    });
    proc.on("close", code => {
      clearTimeout(timer);
      if (!done) {
        done = true;
        resolve({ ok: true, code, stdout, stderr });
      }
    });
  });
}

function parseJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

function parseSemgrep(data) {
  return (data.results || []).map(r => ({
    source: "Semgrep",
    title: r.check_id || "Hallazgo SAST",
    severity: String(r.extra?.severity || "WARNING").includes("ERROR") ? "High"
      : String(r.extra?.severity || "").includes("WARNING") ? "Medium" : "Low",
    file: r.path || "",
    line: r.start?.line || null,
    evidence: String(r.extra?.message || r.extra?.lines || "").slice(0, 700),
    rule: r.check_id || ""
  }));
}

function parseGitleaks(data) {
  return (Array.isArray(data) ? data : []).map(r => ({
    source: "Gitleaks",
    title: r.Description || r.RuleID || "Secreto detectado",
    severity: "High",
    file: r.File || "",
    line: r.StartLine || r.LineNumber || null,
    evidence: "Regla: " + (r.RuleID || "secret"),
    rule: r.RuleID || ""
  }));
}

function parseTrivy(data) {
  const findings = [];
  (data.Results || []).forEach(r => {
    (r.Vulnerabilities || []).forEach(v => {
      findings.push({
        source: "Trivy",
        title: v.Title || v.VulnerabilityID || "Vulnerabilidad",
        severity: v.Severity === "CRITICAL" ? "Critical"
          : v.Severity === "HIGH" ? "High"
          : v.Severity === "MEDIUM" ? "Medium" : "Low",
        file: r.Target || "",
        line: null,
        evidence: `${v.VulnerabilityID || ""} · ${v.PkgName || ""} ${v.InstalledVersion || ""} → ${v.FixedVersion || "sin corrección"}`,
        rule: v.VulnerabilityID || ""
      });
    });
    (r.Misconfigurations || []).forEach(v => {
      findings.push({
        source: "Trivy",
        title: v.Title || v.ID || "Misconfiguración",
        severity: v.Severity === "HIGH" ? "High" : v.Severity === "MEDIUM" ? "Medium" : "Low",
        file: r.Target || "",
        line: null,
        evidence: v.Message || v.ID || "",
        rule: v.ID || ""
      });
    });
    (r.Secrets || []).forEach(v => {
      findings.push({
        source: "Trivy",
        title: v.Title || "Secreto detectado",
        severity: "High",
        file: r.Target || "",
        line: null,
        evidence: v.Match || v.RuleID || "",
        rule: v.RuleID || "secret"
      });
    });
  });
  return findings;
}

ipcMain.handle("folder", async () => {
  const result = await dialog.showOpenDialog({ properties: ["openDirectory"] });
  return result.canceled ? null : result.filePaths[0];
});

ipcMain.handle("config-get", () => loadConfig());

ipcMain.handle("config-set", (_, data) => {
  const cfg = { ...loadConfig(), ...data };
  saveConfig(cfg);
  return cfg;
});

ipcMain.handle("check", async () => {
  const cfg = loadConfig();
  const result = { toolsDir: getToolsDir() };
  for (const tool of ["semgrep", "gitleaks", "trivy"]) {
    const bin = resolveTool(tool);
    const r = await run(bin, ["--version"], process.cwd(), 15000);
    result[tool] = {
      installed: r.ok && r.code === 0,
      version: (r.stdout || r.stderr || "").split(/\r?\n/)[0].trim(),
      local: isInstalled(tool),
      path: bin
    };
  }
  result.mobsf = await mobsf.checkHealth(cfg.mobsfUrl, cfg.mobsfApiKey);
  result.mobsfBinaries = cfg.mobsfApiKey ? "Configurado" : "Falta API key";
  return result;
});

function sendProgress(data) {
  mainWindow?.webContents?.send("install-progress", data);
}

ipcMain.handle("install-tool", async (_, tool) => {
  try {
    const result = await installTool(tool, sendProgress);
    return { ok: true, ...result };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle("install-all", async () => {
  const results = await installAll(sendProgress);
  const allOk = Object.values(results).every(r => r.ok !== false);
  return { ok: allOk, results };
});

ipcMain.handle("analyze", async (_, data) => {
  if (!fs.existsSync(data.folder)) return { ok: false, error: "Carpeta inválida" };

  const cfg = loadConfig();
  const findings = [];
  const exec = [];
  const semgrepConfig = path.join(__dirname, "config", "semgrep-mobile.yml");
  const semgrepArgs = ["scan", "--json", "--quiet"];
  if (fs.existsSync(semgrepConfig)) {
    semgrepArgs.push("--config", semgrepConfig);
  }
  semgrepArgs.push("--config", "p/react", "--config", "p/secrets", "--config", "p/owasp-top-ten");

  const specs = {
    semgrep: [resolveTool("semgrep"), semgrepArgs],
    gitleaks: [resolveTool("gitleaks"), ["dir", ".", "--report-format", "json", "--report-path", ".msa-gitleaks.json", "--no-banner"]],
    trivy: [resolveTool("trivy"), ["fs", "--format", "json", "--scanners", "vuln,misconfig,secret", "."]]
  };

  for (const tool of data.tools) {
    if (tool === "MobSF" || tool === "mobsf") {
      if (!cfg.mobsfApiKey) {
        exec.push({ tool: "MobSF", ok: false, error: "Configura la URL y API key de MobSF en Herramientas." });
        continue;
      }
      try {
        const scan = await mobsf.scanProject(cfg.mobsfUrl, cfg.mobsfApiKey, data.folder);
        if (scan.ok) {
          findings.push(...scan.findings);
          exec.push({
            tool: "MobSF",
            ok: true,
            message: `Analizado: ${scan.scanned}${scan.binaries.length > 1 ? ` (+${scan.binaries.length - 1} más encontrados)` : ""}`
          });
        } else {
          exec.push({ tool: "MobSF", ok: false, error: scan.error, binaries: scan.binaries });
        }
      } catch (e) {
        exec.push({ tool: "MobSF", ok: false, error: e.message });
      }
      continue;
    }

    const key = tool.toLowerCase();
    const spec = specs[key];
    if (!spec) continue;

    const r = await run(spec[0], spec[1], data.folder);
    const success = r.ok && r.code === 0;
    exec.push({
      tool: tool.charAt(0).toUpperCase() + tool.slice(1).toLowerCase(),
      ok: success || key === "semgrep",
      code: r.code,
      error: r.error || "",
      stderr: (r.stderr || "").slice(-800)
    });

    let json = parseJson(r.stdout);
    if (key === "gitleaks") {
      const reportPath = path.join(data.folder, ".msa-gitleaks.json");
      if (fs.existsSync(reportPath)) {
        try {
          json = JSON.parse(fs.readFileSync(reportPath, "utf8"));
        } catch { /* ignore */ }
        try { fs.unlinkSync(reportPath); } catch { /* ignore */ }
      }
    }

    if (key === "semgrep" && json) findings.push(...parseSemgrep(json));
    if (key === "gitleaks" && json) findings.push(...parseGitleaks(json));
    if (key === "trivy" && json) findings.push(...parseTrivy(json));
  }

  const mapped = findings
    .map(f => ({ ...f, owasp: mapFinding(f) }))
    .filter(f => f.owasp.includes("Unclassified") || f.owasp.some(x => data.risks.includes(x)));

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Unclassified: 0 };
  mapped.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });

  return {
    ok: true,
    findings: mapped,
    counts,
    exec,
    folder: data.folder,
    risks: data.risks,
    scannedAt: new Date().toISOString()
  };
});

ipcMain.handle("export", async (_, data) => {
  const result = await dialog.showSaveDialog({
    defaultPath: "mobile-security-report.html",
    filters: [{ name: "HTML", extensions: ["html"] }]
  });
  if (result.canceled) return null;

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c])
  );

  const execRows = (data.exec || []).map(e =>
    `<tr><td>${esc(e.tool)}</td><td>${e.ok ? "OK" : "Error"}</td><td>${esc(e.message || e.error || e.stderr || "")}</td></tr>`
  ).join("");

  const rows = data.findings.map(f =>
    `<tr><td>${esc(f.owasp.join(", "))}</td><td>${esc(f.severity)}</td><td>${esc(f.source)}</td><td>${esc(f.title)}</td><td>${esc(f.file)}${f.line ? ":" + f.line : ""}</td><td>${esc(f.evidence)}</td></tr>`
  ).join("");

  const html = `<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>Mobile Security Report</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:35px;color:#1a1a2e}
h1{margin-bottom:4px} .meta{color:#666;font-size:13px}
table{border-collapse:collapse;width:100%;margin-top:20px}
td,th{border:1px solid #ddd;padding:8px;font-size:12px;text-align:left}
th{background:#eef2ff}
.sev-Critical,.sev-High{color:#dc2626}.sev-Medium{color:#d97706}.sev-Low{color:#059669}
</style></head><body>
<h1>Mobile Security Analyzer</h1>
<p class="meta">OWASP Mobile Top 10 2024 · ${esc(data.scannedAt || new Date().toISOString())}</p>
<p class="meta">Proyecto: ${esc(data.folder || "N/A")}</p>
<p>Critical ${data.counts.Critical || 0} · High ${data.counts.High || 0} · Medium ${data.counts.Medium || 0} · Low ${data.counts.Low || 0}</p>
<h2>Herramientas ejecutadas</h2>
<table><tr><th>Herramienta</th><th>Estado</th><th>Detalle</th></tr>${execRows}</table>
<h2>Hallazgos</h2>
<table><tr><th>OWASP</th><th>Severidad</th><th>Herramienta</th><th>Hallazgo</th><th>Ubicación</th><th>Evidencia</th></tr>${rows}</table>
</body></html>`;

  fs.writeFileSync(result.filePath, html, "utf8");
  return result.filePath;
});
