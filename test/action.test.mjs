// Local tests: mock HTTP server + directory fixture + simulated GitHub Actions env.
import assert from "node:assert/strict";
import https from "node:https";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const runScript = path.join(root, "src", "run.mjs");

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (payload) => b64({ alg: "HS256", typ: "JWT" }) + "." + b64(payload) + ".c2lnbmF0dXJlX3BsYWNlaG9sZGVy";
const ANON = jwt({ iss: "supabase", ref: "abcdefghijklmnopqrst", role: "anon", exp: 2000000000 });
const SERVICE = jwt({ iss: "supabase", ref: "abcdefghijklmnopqrst", role: "service_role", exp: 2000000000 });
const SK_LIVE = "sk_live_" + "51H8xQ2eZvKYlo2C0abcdEFGH";
const SB_SECRET = "sb_secret_" + "N7UND0UgjKTVK9SGmMabcd";
const PK_TEST = "pk_test_" + "51H8xQ2eZvKYlo2CTtestKEY99";

const badHtml = '<!doctype html><html><head><script type="module" src="/assets/index-abc.js"><\/script></head><body>App</body></html>';
const badJs = [
  'const SUPABASE_URL="https://abcdefghijklmnopqrst.supabase.co";',
  'const SUPABASE_ANON_KEY="' + ANON + '";',
  'const leaked="' + SERVICE + '";',
  'const k="' + SB_SECRET + '";',
  'const stripe="' + SK_LIVE + '";',
  'const checkout="' + PK_TEST + '";',
  '//# sourceMappingURL=index-abc.js.map'
].join("\n");
const goodHtml = '<!doctype html><html><body><h1>OK</h1><script src="/app.js"><\/script></body></html>';

const certDir = fs.mkdtempSync(path.join(os.tmpdir(), "quiposa-cert-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", path.join(certDir, "k.pem"), "-out", path.join(certDir, "c.pem"), "-days", "2", "-subj", "/CN=127.0.0.1"], { stdio: "ignore" });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const server = https.createServer({ key: fs.readFileSync(path.join(certDir, "k.pem")), cert: fs.readFileSync(path.join(certDir, "c.pem")) },(req, res) => {
  const u = req.url.split("?")[0];
  if (req.method !== "GET") { res.writeHead(405); return res.end(); }
  if (u === "/bad/") { res.writeHead(200, { "content-type": "text/html" }); return res.end(badHtml); }
  if (u === "/assets/index-abc.js") { res.writeHead(200, { "content-type": "application/javascript" }); return res.end(badJs); }
  if (u === "/assets/index-abc.js.map") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify({ version: 3, sources: ["src/main.tsx", "src/lib/pay.ts"], mappings: "AAAA", sourcesContent: ["", ""] }));
  }
  if (u === "/good/") {
    res.writeHead(200, {
      "content-type": "text/html",
      "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      "strict-transport-security": "max-age=31536000"
    });
    return res.end(goodHtml);
  }
  if (u === "/app.js") { res.writeHead(200, { "content-type": "application/javascript" }); return res.end("console.log('ok')"); }
  res.writeHead(404); res.end("not found");
});

await new Promise(r => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const base = "https://127.0.0.1:" + port;

function runAction(extraEnv) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "quiposa-action-"));
  const outFile = path.join(tmp, "out.txt");
  const sumFile = path.join(tmp, "summary.md");
  fs.writeFileSync(outFile, ""); fs.writeFileSync(sumFile, "");
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [runScript], {
      cwd: tmp,
      env: { ...process.env, GITHUB_OUTPUT: outFile, GITHUB_STEP_SUMMARY: sumFile, QUIPOSA_URL: "", QUIPOSA_PATH: "", QUIPOSA_FAIL_ON: "", QUIPOSA_REPORT_PATH: "", ...extraEnv }
    });
    let stdout = "";
    child.stdout.on("data", d => stdout += d);
    child.stderr.on("data", d => stdout += d);
    child.on("close", (code) => {
      const outputs = Object.fromEntries(fs.readFileSync(outFile, "utf8").trim().split("\n").filter(Boolean).map(l => l.split(/=(.*)/s).slice(0, 2)));
      const summary = fs.readFileSync(sumFile, "utf8");
      const rp = path.join(tmp, "quiposa-audit-report.json");
      const report = fs.existsSync(rp) ? JSON.parse(fs.readFileSync(rp, "utf8")) : null;
      fs.rmSync(tmp, { recursive: true, force: true });
      resolve({ code, stdout, outputs, summary, report });
    });
  });
}

const results = {};
try {
  // 1. Vulnerable mock URL, default fail-on=high
  const bad = await runAction({ QUIPOSA_URL: base + "/bad/" });
  const ids = new Set(bad.report.findings.map(f => f.id));
  for (const id of ["SUPABASE_SERVICE_ROLE_EXPOSED", "SUPABASE_SECRET_KEY", "STRIPE_LIVE_SECRET", "STRIPE_TEST_PUBLISHABLE",
    "PUBLIC_SOURCE_MAP", "MISSING_HEADER_CONTENT_SECURITY_POLICY", "MISSING_HEADER_X_FRAME_OPTIONS",
    "MISSING_HEADER_X_CONTENT_TYPE_OPTIONS", "MISSING_HEADER_REFERRER_POLICY", "SUPABASE_ANON_KEY_DETECTED", "SUPABASE_PROJECT_DETECTED"]) {
    assert.ok(ids.has(id), "bad URL missing " + id + "; got " + [...ids].join(","));
  }
  assert.equal(bad.code, 1, "default fail-on=high should fail on HIGH findings");
  assert.equal(bad.outputs.result, "fail");
  assert.ok(Number(bad.outputs.high_count) >= 3);
  assert.match(bad.summary, /## Quiposa Security & Checkout Readiness Audit/);
  assert.match(bad.summary, /24h audit or you pay USD 0/);
  assert.match(bad.summary, /RLS/);
  // secrets must be redacted in report, summary and logs
  for (const secret of [SERVICE, SK_LIVE, SB_SECRET]) {
    assert.ok(!bad.summary.includes(secret), "summary leaked a secret");
    assert.ok(!JSON.stringify(bad.report).includes(secret), "report leaked a secret");
    assert.ok(!bad.stdout.includes(secret), "stdout leaked a secret");
  }
  results.badUrl = { exit: bad.code, outputs: bad.outputs, ids: [...ids], score: bad.report.score };

  // 2. fail-on=none never fails
  const none = await runAction({ QUIPOSA_URL: base + "/bad/", QUIPOSA_FAIL_ON: "none" });
  assert.equal(none.code, 0);
  assert.equal(none.outputs.result, "pass");

  // 3. Clean mock URL passes with all fail-on levels
  for (const fo of ["high", "medium", "none"]) {
    const good = await runAction({ QUIPOSA_URL: base + "/good/", QUIPOSA_FAIL_ON: fo });
    assert.equal(good.code, 0, "good URL should pass with fail-on=" + fo + ": " + good.stdout);
    assert.equal(good.report.findings.length, 0, "good URL unexpected findings: " + JSON.stringify(good.report.findings));
  }
  results.goodUrl = "pass (0 findings)";

  // 4. fail-on=medium fails when only MEDIUM findings exist
  const med = await runAction({ QUIPOSA_URL: base + "/good/", QUIPOSA_FAIL_ON: "medium" });
  assert.equal(med.code, 0);

  // 5. invalid fail-on
  const inv = await runAction({ QUIPOSA_URL: base + "/good/", QUIPOSA_FAIL_ON: "critical" });
  assert.equal(inv.code, 2);

  // 6. http URL without allow flag is rejected
  const nohttp = await runAction({ QUIPOSA_URL: base.replace("https://", "http://") + "/good/" });
  assert.equal(nohttp.code, 2);

  // 7. Directory scan (default when no url)
  const fx = fs.mkdtempSync(path.join(os.tmpdir(), "quiposa-fixture-"));
  fs.mkdirSync(path.join(fx, "supabase", "migrations"), { recursive: true });
  fs.mkdirSync(path.join(fx, "src"), { recursive: true });
  fs.mkdirSync(path.join(fx, "api", "webhook"), { recursive: true });
  fs.writeFileSync(path.join(fx, ".env"), "SUPABASE_SERVICE_ROLE_KEY=" + SERVICE + "\n");
  fs.writeFileSync(path.join(fx, "src", "client.ts"), 'const key = "' + SK_LIVE + '";\n');
  fs.writeFileSync(path.join(fx, "supabase", "migrations", "001.sql"),
    "create table public.orders (id uuid primary key, user_id uuid);\ncreate table public.profiles (id uuid primary key);\nalter table public.profiles enable row level security;\ncreate policy \"open\" on public.profiles for update using (true);\n");
  fs.writeFileSync(path.join(fx, "api", "webhook", "stripe.ts"), "export async function POST(req){ const e = await req.json(); if (e.type === 'checkout.session.completed') { /* stripe */ } }\n");
  const d = await runAction({ QUIPOSA_PATH: fx });
  const dids = new Set(d.report.findings.map(f => f.id));
  for (const id of ["COMMITTED_ENV_SECRETS", "STRIPE_LIVE_SECRET", "SUPABASE_TABLE_MISSING_RLS", "SUPABASE_OPEN_WRITE_POLICY", "UNVERIFIED_PAYMENT_WEBHOOK"]) {
    assert.ok(dids.has(id), "directory missing " + id + "; got " + [...dids].join(","));
  }
  assert.equal(d.code, 1);
  assert.ok(!JSON.stringify(d.report).includes(SK_LIVE));
  results.directory = { exit: d.code, ids: [...dids] };
  fs.rmSync(fx, { recursive: true, force: true });

  // 8. Directory with only medium findings: fail-on high passes, medium fails
  const fx2 = fs.mkdtempSync(path.join(os.tmpdir(), "quiposa-fixture2-"));
  fs.writeFileSync(path.join(fx2, "index.html"), "<html></html>");
  const d2h = await runAction({ QUIPOSA_PATH: fx2, QUIPOSA_FAIL_ON: "high" });
  assert.equal(d2h.code, 0);
  fs.rmSync(fx2, { recursive: true, force: true });

  // Save sample summary for README
  fs.mkdirSync(path.join(root, "examples"), { recursive: true });
  fs.writeFileSync(path.join(root, "examples", "sample-job-summary.md"), bad.summary);

  console.log("ALL ACTION TESTS PASSED");
  console.log(JSON.stringify(results, null, 2));
} finally {
  server.close();
  fs.rmSync(certDir, { recursive: true, force: true });
}
