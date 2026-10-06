const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");

const BINARY_EXT = [".apk", ".ipa", ".aab", ".xapk"];

function apiHeaders(apiKey) {
  // MobSF documents X-Mobsf-Api-Key; Authorization is retained for older releases.
  return { "X-Mobsf-Api-Key": apiKey, Authorization: apiKey };
}

function request(url, options = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const lib = parsed.protocol === "https:" ? https : http;
    const req = lib.request(parsed, options, res => {
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, body, headers: res.headers });
      });
    });
    req.on("error", reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

async function checkHealth(baseUrl, apiKey) {
  try {
    const res = await request(`${baseUrl.replace(/\/$/, "")}/api/v1/scans`, {
      method: "GET",
      headers: apiHeaders(apiKey)
    });
    if (res.status === 200) {
      return { installed: true, version: "MobSF activo" };
    }
    return { installed: false, version: `HTTP ${res.status}` };
  } catch (e) {
    return { installed: false, version: e.message };
  }
}

function findBinaries(folder) {
  const found = [];
  function walk(dir, depth = 0) {
    if (depth > 6) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full, depth + 1);
      else if (BINARY_EXT.includes(path.extname(entry.name).toLowerCase())) found.push(full);
    }
  }
  walk(folder);
  return found;
}

function buildMultipart(fields, fileField, filePath) {
  const boundary = "----MSA" + Date.now();
  const parts = [];
  for (const [key, val] of Object.entries(fields)) {
    parts.push(`--${boundary}\r\nContent-Disposition: form-data; name="${key}"\r\n\r\n${val}\r\n`);
  }
  const fileName = path.basename(filePath);
  const fileData = fs.readFileSync(filePath);
  parts.push(`--${boundary}\r\nContent-Disposition: form-data; name="${fileField}"; filename="${fileName}"\r\nContent-Type: application/octet-stream\r\n\r\n`);
  const header = Buffer.from(parts.join(""));
  const footer = Buffer.from(`\r\n--${boundary}--\r\n`);
  return {
    body: Buffer.concat([header, fileData, footer]),
    contentType: `multipart/form-data; boundary=${boundary}`
  };
}

async function uploadFile(baseUrl, apiKey, filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const scanType = ext === ".ipa" ? "ipa" : "apk";
  const mp = buildMultipart({ scan_type: scanType }, "file", filePath);
  const res = await request(`${baseUrl.replace(/\/$/, "")}/api/v1/upload`, {
    method: "POST",
    headers: {
      ...apiHeaders(apiKey),
      "Content-Type": mp.contentType,
      "Content-Length": mp.body.length
    },
    body: mp.body
  });
  if (res.status !== 200) throw new Error(`Upload falló (${res.status}): ${res.body.slice(0, 200)}`);
  const data = JSON.parse(res.body);
  return { hash: data.hash, scanType, fileName: data.file_name || path.basename(filePath) };
}

async function startScan(baseUrl, apiKey, hash, scanType, fileName) {
  const body = new URLSearchParams({
    scan_type: scanType,
    file_name: fileName || "",
    hash,
    re_scan: "0"
  }).toString();
  const res = await request(`${baseUrl.replace(/\/$/, "")}/api/v1/scan`, {
    method: "POST",
    headers: {
      ...apiHeaders(apiKey),
      "Content-Type": "application/x-www-form-urlencoded",
      "Content-Length": Buffer.byteLength(body)
    },
    body
  });
  if (res.status !== 200) throw new Error(`Scan falló (${res.status}): ${res.body.slice(0, 200)}`);
  return JSON.parse(res.body);
}

async function getReport(baseUrl, apiKey, hash) {
  const body = new URLSearchParams({ hash }).toString();
  const res = await request(`${baseUrl.replace(/\/$/, "")}/api/v1/report_json`, {
    method: "POST",
    headers: { ...apiHeaders(apiKey), "Content-Type": "application/x-www-form-urlencoded", "Content-Length": Buffer.byteLength(body) },
    body
  });
  if (res.status !== 200) throw new Error(`Reporte falló (${res.status})`);
  return JSON.parse(res.body);
}

function severityFromMobSF(meta) {
  const sev = String(meta?.severity || meta?.cvss || "").toLowerCase();
  if (sev.includes("high") || sev.includes("critical") || (typeof meta?.cvss === "number" && meta.cvss >= 7)) return "High";
  if (sev.includes("medium") || sev.includes("warning") || (typeof meta?.cvss === "number" && meta.cvss >= 4)) return "Medium";
  if (sev.includes("info") || sev.includes("low")) return "Low";
  return "Medium";
}

function parseReport(report) {
  const findings = [];

  const codeFindings = report?.code_analysis?.findings || {};
  for (const [ruleId, data] of Object.entries(codeFindings)) {
    const meta = data.metadata || {};
    const files = data.files || {};
    const fileList = Object.keys(files);
    findings.push({
      source: "MobSF",
      title: meta.description || ruleId,
      severity: severityFromMobSF(meta),
      file: fileList[0] || "",
      line: null,
      evidence: (meta.detailed_desc || meta.description || ruleId).slice(0, 700),
      rule: ruleId
    });
  }

  const manifest = report?.manifest_analysis?.manifest_findings || [];
  for (const item of manifest) {
    findings.push({
      source: "MobSF",
      title: item.title || item.rule || "Manifest finding",
      severity: item.severity?.includes("high") ? "High" : item.severity?.includes("medium") ? "Medium" : "Low",
      file: "AndroidManifest.xml",
      line: null,
      evidence: (item.description || item.title || "").slice(0, 700),
      rule: item.rule || "manifest"
    });
  }

  const secrets = report?.secrets || [];
  for (const s of secrets) {
    findings.push({
      source: "MobSF",
      title: "Secreto detectado en binario",
      severity: "High",
      file: s.file || "",
      line: s.line || null,
      evidence: String(s).slice(0, 700),
      rule: "secret"
    });
  }

  const nsIssues = report?.network_security?.network_findings || [];
  for (const n of nsIssues) {
    findings.push({
      source: "MobSF",
      title: n.title || "Problema de red",
      severity: n.severity?.includes("high") ? "High" : "Medium",
      file: "network_security",
      line: null,
      evidence: (n.description || n.title || "").slice(0, 700),
      rule: "network_security"
    });
  }

  return findings;
}

async function scanProject(baseUrl, apiKey, folder) {
  const binaries = findBinaries(folder);
  if (!binaries.length) {
    return {
      ok: false,
      error: "No se encontraron APK/IPA/AAB en el proyecto. Compila la app o coloca el binario en la carpeta.",
      findings: [],
      binaries: []
    };
  }

  const target = binaries[0];
  const upload = await uploadFile(baseUrl, apiKey, target);
  await startScan(baseUrl, apiKey, upload.hash, upload.scanType, upload.fileName);
  let report;
  let lastError;
  // Large APKs can take several minutes; allow the server to finish before fetching the report.
  for (let attempt = 0; attempt < 120; attempt++) {
    try {
      report = await getReport(baseUrl, apiKey, upload.hash);
      if (report && !report.error) break;
      lastError = new Error(report?.error || report?.message || "MobSF todavía está analizando el archivo.");
    } catch (e) {
      lastError = e;
    }
    await new Promise(r => setTimeout(r, 3000));
  }
  if (!report || report.error) throw lastError || new Error("MobSF no terminó el análisis a tiempo.");
  return {
    ok: true,
    findings: parseReport(report),
    binaries,
    scanned: path.basename(target),
    hash: upload.hash
  };
}

module.exports = { checkHealth, findBinaries, scanProject, parseReport };
