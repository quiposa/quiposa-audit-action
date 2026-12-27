#!/usr/bin/env node
// Entry point for the Quiposa Audit GitHub Action (composite) and local runs.
import fs from "node:fs";
import path from "node:path";
import { scanUrl, scanDirectory, shouldFail, renderSummary, renderText } from "./scanner.mjs";

const env = process.env;
const url = (env.QUIPOSA_URL || "").trim();
const dir = (env.QUIPOSA_PATH || "").trim();
const failOn = (env.QUIPOSA_FAIL_ON || "high").trim().toLowerCase() || "high";
const allowHttp = /^(true|1|yes)$/i.test((env.QUIPOSA_ALLOW_HTTP || "").trim());
const reportFile = (env.QUIPOSA_REPORT_PATH || "quiposa-audit-report.json").trim();

function setOutput(name, value) {
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, name + "=" + String(value) + "\n");
}

async function main() {
  if (!["high", "medium", "none"].includes(failOn)) {
    throw new Error("Invalid fail-on input '" + failOn + "'. Use high, medium or none.");
  }
  const reports = [];
  if (url) {
    if (!/^https?:\/\//i.test(url)) throw new Error("The 'url' input must start with https://");
    reports.push(await scanUrl(url, { allowHttp }));
  }
  // Scan the local path when given explicitly, or by default when no URL is provided.
  if (dir || !url) reports.push(scanDirectory(dir || "."));

  const totals = { HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  let failed = false;
  for (const r of reports) {
    for (const k of Object.keys(totals)) totals[k] += r.counts[k] || 0;
    if (shouldFail(r, failOn)) failed = true;
    console.log(renderText(r));
  }
  const score = Math.min(...reports.map(r => r.score));

  const outPath = path.resolve(reportFile);
  fs.writeFileSync(outPath, JSON.stringify(reports.length === 1 ? reports[0] : { reports }, null, 2) + "\n");

  setOutput("score", score);
  setOutput("high_count", totals.HIGH);
  setOutput("medium_count", totals.MEDIUM);
  setOutput("low_count", totals.LOW);
  setOutput("findings_count", totals.HIGH + totals.MEDIUM + totals.LOW + totals.INFO);
  setOutput("report_path", reportFile);
  setOutput("result", failed ? "fail" : "pass");

  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, renderSummary(reports, failOn, failed) + "\n");

  for (const r of reports) {
    for (const f of r.findings) {
      if (f.severity === "INFO") continue;
      const level = f.severity === "HIGH" ? "error" : "warning";
      console.log("::" + level + " title=Quiposa " + f.severity + "::" + f.title + " (" + f.location + ")");
    }
  }

  console.log("\nReport written to " + reportFile);
  console.log("Free passive scan: https://launchlatam.pages.dev/en/#escaneo");
  console.log("24h Security & Checkout Audit (USD 199): https://launchlatam.pages.dev/en/security-audit-24h/\n");

  if (failed) {
    console.log("::error::Quiposa audit found findings at or above the fail-on='" + failOn + "' threshold. See the Job Summary.");
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.log("::error::Quiposa audit could not run: " + (err && err.message ? err.message : err));
  process.exitCode = 2;
});
