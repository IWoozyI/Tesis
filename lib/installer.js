const fs = require("fs");
const path = require("path");
const https = require("https");
const http = require("http");
const { spawn } = require("child_process");
const { getToolsDir, exeName } = require("./tools");

const RELEASES = {
  gitleaks: {
    repo: "gitleaks/gitleaks",
    asset: /windows_x64\.zip$/i,
    binary: "gitleaks.exe"
  },
  trivy: {
    repo: "aquasecurity/trivy",
    asset: /windows-64bit\.zip$/i,
    binary: "trivy.exe"
  }
};

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    const lib = url.startsWith("https") ? https : http;
    lib.get(url, { headers: { "User-Agent": "MobileSecurityAnalyzer/1.0" } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return fetchJson(res.headers.location).then(resolve).catch(reject);
      }
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); }
        catch (e) { reject(e); }
      });
    }).on("error", reject);
  });
}

function downloadFile(url, dest, onProgress) {
  return new Promise((resolve, reject) => {
    const file = fs.createWriteStream(dest);
    const lib = url.startsWith("https") ? https : http;
    const req = lib.get(url, { headers: { "User-Agent": "MobileSecurityAnalyzer/1.0" } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        file.close();
        fs.unlinkSync(dest);
        return downloadFile(res.headers.location, dest, onProgress).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        file.close();
        fs.unlinkSync(dest);
        return reject(new Error(`Descarga falló: HTTP ${res.statusCode}`));
      }
      const total = parseInt(res.headers["content-length"] || "0", 10);
      let received = 0;
      res.on("data", chunk => {
        received += chunk.length;
        if (total && onProgress) onProgress(Math.round((received / total) * 100));
      });
      res.pipe(file);
      file.on("finish", () => file.close(() => resolve(dest)));
    });
    req.on("error", err => {
      file.close();
      try { fs.unlinkSync(dest); } catch { /* ignore */ }
      reject(err);
    });
  });
}

function runCmd(cmd, args, env, timeout = 300000) {
  return new Promise(resolve => {
    const proc = spawn(cmd, args, { env, shell: false, windowsHide: true });
    let stdout = "";
    let stderr = "";
    let done = false;
    const timer = setTimeout(() => {
      if (!done) { done = true; proc.kill(); resolve({ ok: false, error: "Tiempo agotado", stdout, stderr }); }
    }, timeout);
    proc.stdout?.on("data", d => { stdout += d; });
    proc.stderr?.on("data", d => { stderr += d; });
    proc.on("error", err => {
      clearTimeout(timer);
      if (!done) { done = true; resolve({ ok: false, error: err.message, stdout, stderr }); }
    });
    proc.on("close", code => {
      clearTimeout(timer);
      if (!done) { done = true; resolve({ ok: code === 0, code, stdout, stderr }); }
    });
  });
}

function extractZip(zipPath, destDir) {
  if (process.platform === "win32") {
    return runCmd("powershell", [
      "-NoProfile", "-Command",
      `Expand-Archive -Path '${zipPath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`
    ], process.env, 120000);
  }
  return runCmd("unzip", ["-o", zipPath, "-d", destDir], process.env, 120000);
}

function findFile(dir, name) {
  if (!fs.existsSync(dir)) return null;
  const direct = path.join(dir, name);
  if (fs.existsSync(direct)) return direct;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const found = findFile(full, name);
      if (found) return found;
    } else if (entry.name.toLowerCase() === name.toLowerCase()) {
      return full;
    }
  }
  return null;
}

async function getLatestAsset(repo, pattern) {
  const data = await fetchJson(`https://api.github.com/repos/${repo}/releases/latest`);
  const asset = (data.assets || []).find(a => pattern.test(a.name));
  if (!asset) throw new Error(`No se encontró asset compatible en ${repo}`);
  return { url: asset.browser_download_url, version: data.tag_name, name: asset.name };
}

async function installBinaryTool(toolName, onProgress) {
  const spec = RELEASES[toolName];
  if (!spec) throw new Error(`Herramienta desconocida: ${toolName}`);

  onProgress?.({ tool: toolName, step: "Buscando última versión...", percent: 5 });
  const asset = await getLatestAsset(spec.repo, spec.asset);

  const toolsDir = getToolsDir();
  const tmpDir = path.join(toolsDir, ".tmp");
  fs.mkdirSync(tmpDir, { recursive: true });

  const zipPath = path.join(tmpDir, asset.name);
  onProgress?.({ tool: toolName, step: `Descargando ${asset.version}...`, percent: 10 });
  await downloadFile(asset.url, zipPath, pct =>
    onProgress?.({ tool: toolName, step: `Descargando ${asset.version}...`, percent: 10 + Math.round(pct * 0.6) })
  );

  const extractDir = path.join(tmpDir, toolName);
  fs.mkdirSync(extractDir, { recursive: true });
  onProgress?.({ tool: toolName, step: "Extrayendo...", percent: 75 });
  const ext = await extractZip(zipPath, extractDir);
  if (!ext.ok) throw new Error(`Extracción falló: ${ext.stderr || ext.error}`);

  const found = findFile(extractDir, spec.binary);
  if (!found) throw new Error(`No se encontró ${spec.binary} en el archivo descargado`);

  fs.mkdirSync(toolsDir, { recursive: true });
  const dest = path.join(toolsDir, spec.binary);
  fs.copyFileSync(found, dest);
  if (process.platform !== "win32") fs.chmodSync(dest, 0o755);

  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }

  onProgress?.({ tool: toolName, step: "Instalado", percent: 90 });
  return { ok: true, version: asset.version, path: dest };
}

async function findPython() {
  const candidates = process.platform === "win32"
    ? [["py", ["-3", "--version"]], ["python", ["--version"]], ["python3", ["--version"]]]
    : [["python3", ["--version"]], ["python", ["--version"]]];
  for (const [cmd, args] of candidates) {
    const r = await runCmd(cmd, args, process.env, 10000);
    if (r.ok) return cmd;
  }
  return null;
}

async function installSemgrep(onProgress) {
  onProgress?.({ tool: "semgrep", step: "Buscando Python...", percent: 5 });
  const python = await findPython();
  if (!python) {
    throw new Error("Python no encontrado. Instala Python 3 desde python.org e inténtalo de nuevo.");
  }

  onProgress?.({ tool: "semgrep", step: "Instalando Semgrep vía pip...", percent: 20 });
  const pipArgs = process.platform === "win32" && python === "py"
    ? ["-3", "-m", "pip", "install", "--upgrade", "semgrep"]
    : ["-m", "pip", "install", "--upgrade", "semgrep"];
  const pipCmd = python === "py" ? "py" : python;
  const install = await runCmd(pipCmd, pipArgs, process.env, 600000);
  if (!install.ok) {
    throw new Error(`pip install falló: ${(install.stderr || install.stdout || install.error).slice(0, 300)}`);
  }

  onProgress?.({ tool: "semgrep", step: "Localizando ejecutable...", percent: 70 });
  const whereCmd = process.platform === "win32" ? "where" : "which";
  const where = await runCmd(whereCmd, ["semgrep"], process.env, 15000);
  let semgrepPath = (where.stdout || "").split(/\r?\n/).find(l => l.trim())?.trim();

  if (!semgrepPath) {
    const scripts = await runCmd(pipCmd, process.platform === "win32" && python === "py"
      ? ["-3", "-m", "pip", "show", "semgrep"]
      : ["-m", "pip", "show", "semgrep"], process.env, 15000);
    const loc = /Location:\s*(.+)/i.exec(scripts.stdout || "");
    if (loc) {
      const candidate = path.join(loc[1].trim(), "..", "Scripts", "semgrep.exe");
      if (fs.existsSync(candidate)) semgrepPath = path.resolve(candidate);
    }
  }

  if (!semgrepPath || !fs.existsSync(semgrepPath)) {
    throw new Error("Semgrep instalado pero no se encontró el ejecutable.");
  }

  const toolsDir = getToolsDir();
  fs.mkdirSync(toolsDir, { recursive: true });
  const dest = path.join(toolsDir, exeName("semgrep"));
  fs.copyFileSync(semgrepPath, dest);

  onProgress?.({ tool: "semgrep", step: "Instalado", percent: 90 });
  const ver = await runCmd(dest, ["--version"], process.env, 15000);
  return { ok: true, version: (ver.stdout || ver.stderr || "").split(/\r?\n/)[0].trim(), path: dest };
}

function addToUserPath(toolsDir) {
  if (process.platform === "win32") {
    const script = `
$dir = '${toolsDir.replace(/'/g, "''")}'
$current = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $current) { $current = '' }
if ($current.Split(';') -notcontains $dir) {
  $newPath = if ($current) { "$current;$dir" } else { $dir }
  [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
  'added'
} else { 'exists' }
`.trim();
    return runCmd("powershell", ["-NoProfile", "-Command", script], process.env, 30000);
  }
  if (process.platform === "darwin" || process.platform === "linux") {
    const shellRc = process.env.SHELL?.includes("zsh")
      ? path.join(process.env.HOME, ".zshrc")
      : path.join(process.env.HOME, ".bashrc");
    const exportLine = `export PATH="$PATH:${toolsDir}"`;
    try {
      const content = fs.existsSync(shellRc) ? fs.readFileSync(shellRc, "utf8") : "";
      if (!content.includes(toolsDir)) {
        fs.appendFileSync(shellRc, `\n# Mobile Security Analyzer\n${exportLine}\n`, "utf8");
      }
      return Promise.resolve({ ok: true, stdout: "added" });
    } catch (e) {
      return Promise.resolve({ ok: false, error: e.message });
    }
  }
  return Promise.resolve({ ok: true });
}

async function installDockerMobsf(onProgress) {
  onProgress?.({ tool: "mobsf", step: "Verificando Docker...", percent: 10 });
  const docker = await runCmd("docker", ["--version"], process.env, 15000);
  if (!docker.ok) throw new Error("Docker no está instalado o no está en el PATH.");

  const composeFile = path.join(__dirname, "..", "docker-compose.yml");
  if (!fs.existsSync(composeFile)) throw new Error("docker-compose.yml no encontrado.");

  onProgress?.({ tool: "mobsf", step: "Descargando imagen MobSF (puede tardar)...", percent: 30 });
  const up = await runCmd("docker", ["compose", "-f", composeFile, "up", "-d"], process.env, 600000);
  if (!up.ok) {
    const legacy = await runCmd("docker-compose", ["-f", composeFile, "up", "-d"], process.env, 600000);
    if (!legacy.ok) throw new Error(`Docker compose falló: ${(up.stderr || legacy.stderr || "").slice(0, 300)}`);
  }

  onProgress?.({ tool: "mobsf", step: "MobSF iniciado en http://127.0.0.1:8000", percent: 90 });
  return { ok: true, version: "Docker", path: "http://127.0.0.1:8000" };
}

async function installTool(toolName, onProgress) {
  let result;
  if (toolName === "semgrep") {
    result = await installSemgrep(onProgress);
  } else if (toolName === "mobsf") {
    result = await installDockerMobsf(onProgress);
  } else if (RELEASES[toolName]) {
    result = await installBinaryTool(toolName, onProgress);
  } else {
    throw new Error(`Herramienta no soportada: ${toolName}`);
  }

  if (toolName !== "mobsf") {
    onProgress?.({ tool: toolName, step: "Agregando al PATH del usuario...", percent: 95 });
    const pathResult = await addToUserPath(getToolsDir());
    const sep = process.platform === "win32" ? ";" : ":";
    process.env.PATH = `${getToolsDir()}${sep}${process.env.PATH || ""}`;
    result.pathAdded = pathResult.ok;
  }

  onProgress?.({ tool: toolName, step: "Completado", percent: 100 });
  return result;
}

async function installAll(onProgress) {
  const tools = ["gitleaks", "trivy", "semgrep"];
  const results = {};
  for (const tool of tools) {
    try {
      results[tool] = await installTool(tool, evt => onProgress?.({ ...evt, overall: tool }));
    } catch (e) {
      results[tool] = { ok: false, error: e.message };
    }
  }
  return results;
}

module.exports = { installTool, installAll, addToUserPath, getToolsDir };
