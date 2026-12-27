// Quiposa Audit Action: passive security & checkout-readiness scanner.
// Zero dependencies. Node >= 18 (global fetch). 100% passive: read-only GET
// requests to public resources, or read-only reads of local files.
import fs from "node:fs";
import path from "node:path";

export const VERSION = "1.0.0";

const SEV_ORDER = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };
const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_ASSETS = 25;
const TIMEOUT_MS = 15000;

const SKIP_DIRS = new Set([
  "node_modules", ".git", ".next", ".nuxt", ".output", ".svelte-kit",
  ".wrangler", "coverage", "__pycache__", ".cache", "vendor"
]);
const TEXT_EXTS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sql", ".env", ".json",
  ".html", ".htm", ".yaml", ".yml", ".toml", ".py", ".svelte", ".vue",
  ".astro", ".map", ".txt", ".css"
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 5000;

// Secret / token patterns. Matches are always redacted before reporting.
const SECRET_PATTERNS = [
  {
    id: "STRIPE_LIVE_SECRET", severity: "HIGH",
    title: "Stripe live secret key (sk_live_/rk_live_) exposed",
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
    hint: "Revoke/rotate the key in the Stripe dashboard and keep it only in server-side secrets."
  },
  {
    id: "STRIPE_TEST_SECRET", severity: "MEDIUM",
    title: "Stripe test secret key (sk_test_/rk_test_) exposed",
    regex: /\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b/g,
    hint: "Secret keys must never ship to the browser, even in test mode. Move it to server-side secrets."
  },
  {
    id: "SUPABASE_SECRET_KEY", severity: "HIGH",
    title: "Supabase secret key (sb_secret_) exposed",
    regex: /\bsb_secret_[A-Za-z0-9_-]{16,}\b/g,
    hint: "Supabase secret keys bypass Row Level Security. Revoke it and use it only on the server."
  },
  {
    id: "MERCADOPAGO_ACCESS_TOKEN", severity: "HIGH",
    title: "Mercado Pago access token (APP_USR-) exposed",
    regex: /\bAPP_USR-[0-9]{6,}-[0-9]{4,}-[a-f0-9]{16,}-[0-9]{4,}\b/g,
    hint: "Rotate the access token and store it only in server/Edge Function secrets."
  },
  {
    id: "AI_PROVIDER_SECRET", severity: "HIGH",
    title: "AI provider secret key (sk-...) exposed",
    regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b/g,
    hint: "Rotate the API key and call the provider only from server-side code."
  },
  {
    id: "AWS_ACCESS_KEY", severity: "HIGH",
    title: "AWS access key ID (AKIA...) exposed",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    hint: "Deactivate the IAM key and use server-side credentials."
  },
  {
    id: "PRIVATE_KEY_BLOCK", severity: "HIGH",
    title: "Private key block exposed",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    hint: "Remove the private key from public code and rotate it."
  }
];

const SERVICE_ROLE_ASSIGN_RE =
  /(?:VITE_|NEXT_PUBLIC_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_)[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*["']?\s*[:=]\s*["']([^"'\s]{20,})["']/g;
const SERVICE_ROLE_LITERAL_RE =
  /["']?service_role["']?\s*[:=]\s*["'](eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})["']/g;

const TEST_CHECKOUT_PATTERNS = [
  { id: "STRIPE_TEST_PUBLISHABLE", label: "Stripe test publishable key (pk_test_)", regex: /\bpk_test_[A-Za-z0-9]{16,}\b/g },
  { id: "MERCADOPAGO_TEST_PUBLIC", label: "Mercado Pago test public key (TEST-...)", regex: /\bTEST-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b/g }
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const SUPABASE_URL_RE = /\bhttps:\/\/([a-z0-9]{16,32})\.supabase\.(?:co|in)\b/g;
const SUPABASE_PUBLISHABLE_RE = /\bsb_publishable_[A-Za-z0-9_-]{16,}\b/g;

export function redact(value) {
  const s = String(value);
  if (s.length <= 12) return s.slice(0, 3) + "...";
  return s.slice(0, 8) + "..." + s.slice(-3);
}

function decodeJwtPayload(token) {
  try {
    const part = token.split(".")[1];
    return JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
  } catch {
    return null;
  }
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

function makeFinding(id, severity, title, location, hint, evidence) {
  const f = { id, severity, title, location, hint };
  if (evidence) f.evidence = evidence;
  return f;
}

// Scan a text blob (HTML, JS bundle, source map, source file) for secrets and tokens.
export function scanText(text, location, ctx) {
  const out = [];
  const seen = ctx.seen;
  const push = (key, finding) => {
    if (seen.has(key)) return;
    seen.add(key);
    out.push(finding);
  };
  const loc = (index) => location + (ctx.withLines ? ":" + lineOf(text, index) : "");

  for (const p of SECRET_PATTERNS) {
    p.regex.lastIndex = 0;
    let m;
    while ((m = p.regex.exec(text)) !== null) {
      push(p.id + "|" + m[0], makeFinding(p.id, p.severity, p.title, loc(m.index), p.hint, redact(m[0])));
    }
  }

  for (const re of [SERVICE_ROLE_ASSIGN_RE, SERVICE_ROLE_LITERAL_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      push("SR|" + m[1], makeFinding(
        "SUPABASE_SERVICE_ROLE_EXPOSED", "HIGH",
        "Supabase service_role key exposed in client-side code", loc(m.index),
        "The service_role key bypasses RLS. Rotate it and keep it only in server/Edge Function secrets; never use VITE_/NEXT_PUBLIC_ prefixes for it.",
        redact(m[1])
      ));
    }
  }

  // Supabase JWTs: decode the role claim (anon vs service_role).
  JWT_RE.lastIndex = 0;
  let jm;
  const anonRefs = new Set();
  while ((jm = JWT_RE.exec(text)) !== null) {
    const payload = decodeJwtPayload(jm[0]);
    if (!payload || typeof payload !== "object") continue;
    if (payload.role === "service_role") {
      push("SR|" + jm[0], makeFinding(
        "SUPABASE_SERVICE_ROLE_EXPOSED", "HIGH",
        "Supabase service_role JWT exposed (role claim = service_role)", loc(jm.index),
        "The service_role key bypasses RLS. Rotate it in Supabase > Settings > API and keep it only on the server.",
        redact(jm[0]) + (payload.ref ? " (project " + payload.ref + ")" : "")
      ));
    } else if (payload.role === "anon") {
      anonRefs.add(payload.ref || "unknown");
      ctx.supabaseAnon = true;
    }
  }
  if (anonRefs.size) {
    push("ANON|" + location, makeFinding(
      "SUPABASE_ANON_KEY_DETECTED", "INFO",
      "Supabase anon key detected (public by design)", location,
      "The anon key is meant to be public. Your data is protected only if Row Level Security is enabled with correct policies on every exposed table. RLS cannot be verified from the outside and requires an authorized review.",
      "project ref: " + [...anonRefs].join(", ")
    ));
  }

  SUPABASE_PUBLISHABLE_RE.lastIndex = 0;
  if (SUPABASE_PUBLISHABLE_RE.test(text)) {
    ctx.supabaseAnon = true;
    push("PUB|" + location, makeFinding(
      "SUPABASE_PUBLISHABLE_KEY_DETECTED", "INFO",
      "Supabase publishable key (sb_publishable_) detected (public by design)", location,
      "Publishable keys are meant for client apps. Data safety depends on RLS, which requires an authorized review."
    ));
  }

  SUPABASE_URL_RE.lastIndex = 0;
  const refs = new Set();
  let sm;
  while ((sm = SUPABASE_URL_RE.exec(text)) !== null) refs.add(sm[1]);
  if (refs.size) {
    ctx.supabaseUrl = true;
    push("SBURL|" + location, makeFinding(
      "SUPABASE_PROJECT_DETECTED", "INFO",
      "Supabase project URL detected", location,
      "Supabase detected. Whether tables are protected by RLS cannot be determined passively; it requires an authorized review (e.g. Supabase Security Advisor or a two-account test).",
      "project ref: " + [...refs].join(", ")
    ));
  }

  for (const p of TEST_CHECKOUT_PATTERNS) {
    p.regex.lastIndex = 0;
    let m;
    while ((m = p.regex.exec(text)) !== null) {
      push(p.id + "|" + m[0], makeFinding(
        p.id, "MEDIUM",
        p.label + " found: checkout may still be in test mode", loc(m.index),
        "If this is your production site, switch to live keys and confirm that live webhooks are configured and verified. Test keys cannot collect real payments.",
        redact(m[0])
      ));
    }
  }
  return out;
}

// HTTP helpers (GET only)
async function getUrl(url, opts) {
  const u = new URL(url);
  if (u.protocol !== "https:" && !(opts.allowHttp && u.protocol === "http:")) {
    throw new Error("Only https:// URLs are scanned (got " + u.protocol + ")");
  }
  const res = await fetch(u, {
    method: "GET",
    redirect: "follow",
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: { "user-agent": "quiposa-audit-action/" + VERSION + " (passive check)", accept: "*/*" }
  });
  const buf = Buffer.from(await res.arrayBuffer());
  return { res, body: buf.subarray(0, MAX_BODY_BYTES).toString("utf8"), finalUrl: res.url || url };
}

function headerFindings(headers, location, isHttps) {
  const out = [];
  const csp = headers.get("content-security-policy") || "";
  const checks = [
    ["content-security-policy", "MEDIUM", "Missing Content-Security-Policy (CSP) header", "Add a CSP to limit which scripts and origins can run on your pages."],
    ["x-content-type-options", "LOW", "Missing X-Content-Type-Options: nosniff header", "Send X-Content-Type-Options: nosniff."],
    ["referrer-policy", "LOW", "Missing Referrer-Policy header", "Send a Referrer-Policy such as strict-origin-when-cross-origin."]
  ];
  for (const [h, sev, title, hint] of checks) {
    if (!headers.get(h)) out.push(makeFinding("MISSING_HEADER_" + h.toUpperCase().replace(/-/g, "_"), sev, title, location, hint));
  }
  if (!headers.get("x-frame-options") && !/frame-ancestors/i.test(csp)) {
    out.push(makeFinding("MISSING_HEADER_X_FRAME_OPTIONS", "LOW", "Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)", location, "Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors."));
  }
  if (isHttps && !headers.get("strict-transport-security")) {
    out.push(makeFinding("MISSING_HEADER_STRICT_TRANSPORT_SECURITY", "LOW", "Missing Strict-Transport-Security (HSTS) header", location, "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."));
  }
  return out;
}

function extractAssets(html, baseUrl) {
  const assets = new Set();
  const re = /<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["'][^>]*>/gi;
  const base = new URL(baseUrl);
  let m;
  while ((m = re.exec(html)) !== null) {
    try {
      const u = new URL(m[1], base);
      if (u.origin !== base.origin) continue; // first-party assets only
      if (/\.css(?:\?|$)/i.test(u.pathname)) continue;
      if (!/\.(?:m?js|cjs)(?:\?|$)/i.test(u.pathname) && !/\/(?:assets|_next\/static)\//i.test(u.pathname)) continue;
      u.hash = "";
      assets.add(u.toString());
    } catch { /* ignore bad URLs */ }
  }
  return [...assets].slice(0, MAX_ASSETS);
}

function sourceMapRefs(js) {
  const refs = [];
  const re = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)|\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\//g;
  let m;
  while ((m = re.exec(js)) !== null) refs.push(m[1] || m[2]);
  return refs;
}

async function checkSourceMap(mapUrl, fromAsset, findings, ctx, opts) {
  if (mapUrl.startsWith("data:")) {
    findings.push(makeFinding("PUBLIC_SOURCE_MAP", "MEDIUM", "Inline source map embedded in public JavaScript", fromAsset, "Disable source map generation for production builds (e.g. build.sourcemap=false in Vite)."));
    return;
  }
  let u;
  try { u = new URL(mapUrl, fromAsset); } catch { return; }
  if (u.origin !== new URL(fromAsset).origin) return;
  const key = "MAP|" + u.toString();
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  try {
    const { res, body } = await getUrl(u.toString(), opts);
    ctx.requests++;
    if (res.status === 200 && /"mappings"\s*:/.test(body) && /"sources"\s*:/.test(body)) {
      let n = 0;
      try { n = (JSON.parse(body).sources || []).length; } catch { /* ignore */ }
      findings.push(makeFinding("PUBLIC_SOURCE_MAP", "MEDIUM", "Public source map accessible" + (n ? " (" + n + " source files)" : ""), u.toString(), "Source maps expose your original source code. Disable production source maps or restrict access to .map files."));
      findings.push(...scanText(body, u.toString(), ctx));
    }
  } catch { /* unreachable map = not public */ }
}

export async function scanUrl(targetUrl, options = {}) {
  const start = performance.now();
  const opts = { allowHttp: !!options.allowHttp };
  const findings = [];
  const ctx = { seen: new Set(), requests: 0, withLines: false };
  const notes = [];
  const parsed = new URL(targetUrl);

  if (parsed.protocol === "http:" && !opts.allowHttp) {
    throw new Error("Only https:// URLs are scanned. Got: " + targetUrl);
  }

  const { res, body: html, finalUrl } = await getUrl(targetUrl, opts);
  ctx.requests++;
  const isHttps = new URL(finalUrl).protocol === "https:";
  if (parsed.protocol === "http:") {
    findings.push(makeFinding("NO_HTTPS", "HIGH", "Target URL does not use HTTPS", targetUrl, "Serve production apps over HTTPS."));
  } else if (!isHttps) {
    findings.push(makeFinding("HTTPS_DOWNGRADE", "HIGH", "HTTPS URL redirected to plain HTTP", finalUrl, "Keep HTTPS on every redirect."));
  }
  if (res.status >= 400) notes.push("Target responded with HTTP " + res.status + ".");

  findings.push(...headerFindings(res.headers, finalUrl, isHttps));
  findings.push(...scanText(html, finalUrl, ctx));

  const assets = extractAssets(html, finalUrl);
  let assetsScanned = 0;
  for (const asset of assets) {
    let js;
    try {
      const r = await getUrl(asset, opts);
      ctx.requests++;
      if (r.res.status !== 200) continue;
      js = r.body;
    } catch { continue; }
    assetsScanned++;
    findings.push(...scanText(js, asset, ctx));
    const refs = sourceMapRefs(js);
    const candidates = refs.length ? refs : [asset.split("?")[0] + ".map"];
    for (const ref of candidates.slice(0, 2)) await checkSourceMap(ref, asset, findings, ctx, opts);
  }
  for (const ref of sourceMapRefs(html).slice(0, 3)) await checkSourceMap(ref, finalUrl, findings, ctx, opts);

  if (ctx.supabaseUrl || ctx.supabaseAnon) {
    notes.push("Supabase detected: RLS status cannot be verified passively and requires an authorized review.");
  }

  return buildReport({
    target: targetUrl, mode: "url", httpStatus: res.status, finalUrl,
    assetsScanned, requests: ctx.requests, findings, notes,
    durationMs: Math.round(performance.now() - start)
  });
}

// Local directory scan (read-only)
function walk(dir, files, depth = 0) {
  if (files.length >= MAX_FILES || depth > 25) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (files.length >= MAX_FILES) return;
    if (e.isSymbolicLink()) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) walk(full, files, depth + 1);
    } else if (e.isFile()) {
      const ext = path.extname(e.name).toLowerCase();
      const isEnv = e.name === ".env" || e.name.startsWith(".env.");
      if (isEnv || TEXT_EXTS.has(ext)) {
        try { if (fs.statSync(full).size <= MAX_FILE_BYTES) files.push(full); } catch { /* ignore */ }
      }
    }
  }
}

export function scanDirectory(targetDir) {
  const start = performance.now();
  const abs = path.resolve(targetDir);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) throw new Error("Path is not a directory: " + targetDir);
  const files = [];
  walk(abs, files);
  const findings = [];
  const ctx = { seen: new Set(), withLines: true };
  const notes = [];
  const created = new Map();
  const rlsEnabled = new Set();

  for (const file of files) {
    const rel = path.relative(abs, file).replace(/\\/g, "/") || path.basename(file);
    const base = path.basename(file);
    let content;
    try { content = fs.readFileSync(file, "utf8"); } catch { continue; }
    const isTest = /(^|\/)(tests?|__tests__|fixtures?)\//i.test(rel) || /\.(test|spec)\.[mc]?[jt]sx?$/i.test(rel);
    const isExampleEnv = /\.(example|sample|template)$/i.test(base);
    const isBuilt = /(^|\/)(dist|build|out)\//.test(rel);

    if ((base === ".env" || base.startsWith(".env.")) && !isExampleEnv) {
      if (/(SERVICE_ROLE|sb_secret_|sk_live_|sk_test_|APP_USR-|WEBHOOK_SECRET|PASSWORD\s*=\s*\S+)/i.test(content)) {
        findings.push(makeFinding("COMMITTED_ENV_SECRETS", "HIGH", "Committed .env file contains secrets", rel, "Add .env* to .gitignore, remove it from git history and rotate the exposed secrets."));
      }
    }

    if (isBuilt && rel.endsWith(".map")) {
      findings.push(makeFinding("BUILT_SOURCE_MAP_PRESENT", "LOW", "Source map present in build output", rel, "If this build output is deployed publicly, disable production source maps."));
    }

    if (!isTest && !isExampleEnv) {
      const local = scanText(content, rel, ctx);
      // Test-mode publishable keys in source are normal during development; flag them only in built output.
      findings.push(...local.filter(f => isBuilt || !/^(STRIPE_TEST_PUBLISHABLE|MERCADOPAGO_TEST_PUBLIC)$/.test(f.id)));
    }

    if (rel.endsWith(".sql")) {
      const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["']?([a-zA-Z_][a-zA-Z0-9_]*)["']?/gi;
      let m;
      while ((m = createRe.exec(content)) !== null) {
        const t = m[1].toLowerCase();
        if (!created.has(t)) created.set(t, { file: rel, line: lineOf(content, m.index) });
      }
      const rlsRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?["']?([a-zA-Z_][a-zA-Z0-9_]*)["']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
      while ((m = rlsRe.exec(content)) !== null) rlsEnabled.add(m[1].toLowerCase());
      const openRe = /CREATE\s+POLICY\s+[^;]+?\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b[^;]+?\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
      while ((m = openRe.exec(content)) !== null) {
        findings.push(makeFinding("SUPABASE_OPEN_WRITE_POLICY", "HIGH", "Wide-open Supabase write policy (USING/WITH CHECK true)", rel + ":" + lineOf(content, m.index), "Scope write policies to auth.uid() = user_id or a verified role."));
      }
    }

    if (!isTest && /webhook/i.test(rel) && /\.(js|mjs|cjs|ts|tsx)$/i.test(rel)) {
      const payment = /(mercadopago|mercado_pago|stripe|payment_intent|checkout\.session)/i.test(content);
      const verify = /(x-signature|stripe-signature|constructEvent|hmac|timingSafeEqual|verifySignature|webhook_secret|WEBHOOK_SECRET)/i.test(content);
      if (payment && !verify) {
        findings.push(makeFinding("UNVERIFIED_PAYMENT_WEBHOOK", "HIGH", "Payment webhook handler without signature verification", rel, "Verify stripe-signature / x-signature before unlocking paid access."));
      }
    }
  }

  for (const [t, loc] of created) {
    if (!rlsEnabled.has(t)) {
      findings.push(makeFinding("SUPABASE_TABLE_MISSING_RLS", "HIGH", 'SQL table "' + t + '" created without ENABLE ROW LEVEL SECURITY', loc.file + ":" + loc.line, "Run: ALTER TABLE public." + t + " ENABLE ROW LEVEL SECURITY; and add least-privilege policies."));
    }
  }

  if (ctx.supabaseUrl || ctx.supabaseAnon) notes.push("Supabase detected: confirm RLS policies with an authorized review.");

  return buildReport({ target: targetDir, mode: "directory", filesScanned: files.length, findings, notes, durationMs: Math.round(performance.now() - start) });
}

export function buildReport(meta) {
  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const findings = [...meta.findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const penalty = counts.HIGH * 20 + counts.MEDIUM * 8 + counts.LOW * 3;
  const score = Math.max(0, 100 - penalty);
  return { tool: "quiposa-audit-action", version: VERSION, ...meta, findings, score, counts };
}

export function shouldFail(report, failOn) {
  const f = String(failOn || "high").trim().toLowerCase();
  if (!["high", "medium", "none"].includes(f)) throw new Error("Invalid fail-on value: " + failOn + " (expected high, medium or none)");
  if (f === "none") return false;
  if (f === "high") return report.counts.HIGH > 0;
  return report.counts.HIGH + report.counts.MEDIUM > 0;
}

const esc = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

export function renderSummary(reports, failOn, failed) {
  const L = ["## Quiposa Security & Checkout Readiness Audit", ""];
  for (const r of reports) {
    L.push("### Target: `" + r.target + "` (" + r.mode + ")", "");
    L.push("- **Score:** " + r.score + "/100");
    L.push("- **Findings:** " + r.counts.HIGH + " high · " + r.counts.MEDIUM + " medium · " + r.counts.LOW + " low · " + r.counts.INFO + " info");
    if (r.mode === "url") L.push("- **HTTP status:** " + r.httpStatus + " · first-party JS assets scanned: " + r.assetsScanned);
    else L.push("- **Files scanned:** " + r.filesScanned);
    L.push("");
    if (r.findings.length) {
      L.push("| Severity | Finding | Location | Evidence / note |", "|---|---|---|---|");
      for (const f of r.findings.slice(0, 50)) {
        L.push("| " + f.severity + " | " + esc(f.title) + " | `" + esc(f.location) + "` | " + esc(f.evidence || f.hint) + " |");
      }
      L.push("");
      const fixes = r.findings.filter(f => f.severity !== "INFO").slice(0, 10);
      if (fixes.length) {
        L.push("<details><summary>Suggested fixes</summary>", "");
        for (const f of fixes) L.push("- **" + esc(f.title) + ":** " + esc(f.hint));
        L.push("", "</details>", "");
      }
    } else {
      L.push("No issues detected by the automated passive checks.", "");
    }
    for (const n of r.notes || []) L.push("> " + n, "");
  }
  L.push("**fail-on:** `" + failOn + "` → " + (failed ? "❌ threshold reached" : "✅ passed"), "");
  L.push("---", "");
  L.push("_100% passive automated check (read-only GET requests / local file reads). Not a manual audit or penetration test. Secrets are redacted._", "");
  L.push("**Next step:** [Free 3-minute passive scan](https://launchlatam.pages.dev/en/#escaneo) · [24h Security & Checkout Audit: USD 199](https://launchlatam.pages.dev/en/security-audit-24h/) · [Quiposa](https://launchlatam.pages.dev/en/)", "");
  L.push("> **24h audit or you pay USD 0** — and if we don't find at least one verifiable medium- or high-severity real risk (open or missing RLS policies, exposed secret keys, checkout/webhook failures, or missing critical server-side validations; excluding isolated minor header notices), you get a 100% refund.", "");
  return L.join("\n");
}

export function renderText(r) {
  const L = ["", "Quiposa Security & Checkout Readiness Audit: " + r.target + " (" + r.mode + ")",
    "Score: " + r.score + "/100 | " + r.counts.HIGH + " high, " + r.counts.MEDIUM + " medium, " + r.counts.LOW + " low, " + r.counts.INFO + " info", ""];
  for (const f of r.findings) {
    L.push("[" + f.severity + "] " + f.title + " (" + f.location + ")" + (f.evidence ? " | " + f.evidence : ""));
    L.push("   -> " + f.hint);
  }
  for (const n of r.notes || []) L.push("Note: " + n);
  return L.join("\n");
}
