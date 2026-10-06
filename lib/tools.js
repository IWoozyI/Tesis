const path = require("path");
const fs = require("fs");
const { app } = require("electron");

function getToolsDir() {
  return path.join(app.getPath("userData"), "msa-tools");
}

function exeName(name) {
  return process.platform === "win32" ? `${name}.exe` : name;
}

function resolveTool(name) {
  const local = path.join(getToolsDir(), exeName(name));
  if (fs.existsSync(local)) return local;
  return name;
}

function getToolEnv() {
  const toolsDir = getToolsDir();
  fs.mkdirSync(toolsDir, { recursive: true });
  const sep = process.platform === "win32" ? ";" : ":";
  const current = process.env.PATH || "";
  if (current.toLowerCase().includes(toolsDir.toLowerCase())) {
    return { ...process.env };
  }
  return { ...process.env, PATH: `${toolsDir}${sep}${current}` };
}

function isInstalled(name) {
  const local = path.join(getToolsDir(), exeName(name));
  return fs.existsSync(local);
}

module.exports = { getToolsDir, exeName, resolveTool, getToolEnv, isInstalled };
