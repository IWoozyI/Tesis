const TERMS = {
  M1: ["secret", "credential", "password", "token", "apikey", "api_key", "api-key", "hardcoded", "private_key"],
  M2: ["dependency", "package", "npm", "vulnerability", "library", "cve", "supply chain", "outdated"],
  M3: ["auth", "login", "jwt", "permission", "access", "session", "biometric", "oauth", "authorization"],
  M4: ["validation", "input", "output", "injection", "xss", "sqli", "sanitize", "sql injection"],
  M5: ["http", "https", "tls", "ssl", "certificate", "cleartext", "network", "pinning", "nsurlsession"],
  M6: ["privacy", "pii", "personal", "location", "tracking", "gps", "contact", "camera", "microphone"],
  M7: ["binary", "obfusc", "reverse", "apk", "tamper", "root", "jailbreak", "frida", "debug"],
  M8: ["config", "misconfig", "manifest", "debuggable", "exported", "backup", "allowbackup", "permission"],
  M9: ["storage", "sqlite", "asyncstorage", "keychain", "database", "sharedpref", "nsuserdefaults", "plaintext"],
  M10: ["crypto", "encrypt", "hash", "md5", "sha1", "cipher", "aes", "des", "ecb", "weak crypto"]
};

const MOBSF_CATEGORIES = {
  "android_logging": "M6",
  "android_hardcoded": "M1",
  "android_insecure_random": "M10",
  "android_weak_crypto": "M10",
  "android_sqlite": "M9",
  "android_world_readable": "M9",
  "android_world_writable": "M9",
  "android_insecure_storage": "M9",
  "android_clipboard": "M9",
  "android_webview": "M4",
  "android_webview_allow": "M4",
  "android_ssl_pinning": "M5",
  "android_insecure_communication": "M5",
  "android_certificate_transparency": "M5",
  "android_debuggable": "M8",
  "android_allowbackup": "M8",
  "android_exported": "M8",
  "android_task_affinity": "M8",
  "android_root_detection": "M7",
  "android_tamper_detection": "M7",
  "android_obfuscation": "M7",
  "android_ip_disclosure": "M6",
  "android_screenshots": "M6",
  "ios_logging": "M6",
  "ios_hardcoded": "M1",
  "ios_insecure_random": "M10",
  "ios_weak_crypto": "M10",
  "ios_sqlite": "M9",
  "ios_insecure_storage": "M9",
  "ios_webview": "M4",
  "ios_ssl_pinning": "M5",
  "ios_insecure_communication": "M5",
  "ios_debug": "M8",
  "ios_jailbreak": "M7",
  "ios_obfuscation": "M7"
};

function mapFinding(finding) {
  if (finding.rule && MOBSF_CATEGORIES[finding.rule]) {
    return [MOBSF_CATEGORIES[finding.rule]];
  }

  const text = `${finding.title} ${finding.evidence} ${finding.rule} ${finding.file}`.toLowerCase();
  const scores = {};
  for (const [risk, keywords] of Object.entries(TERMS)) {
    scores[risk] = keywords.filter(kw => text.includes(kw)).length;
  }
  const max = Math.max(...Object.values(scores));
  return max ? Object.keys(scores).filter(k => scores[k] === max) : ["Unclassified"];
}

module.exports = { mapFinding, TERMS, MOBSF_CATEGORIES };
