import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  auditHtmlDocument,
  checkBasicAccessibility,
  checkRobotsAiAccess,
  checkSecurityHeaders,
  detectTrackers,
  extractJsonLdTypes,
} from "../src/audit.mjs";

const root = path.resolve(import.meta.dirname, "..");

// 1. Clean zero-tracker clinic page scores 100/100
const cleanHtml = `<!doctype html>
<html lang="en">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Example Family Practice</title>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"MedicalClinic","name":"Example Family Practice"}</script>
</head>
<body><main><h1>Welcome</h1><img src="office.jpg" alt="Clinic waiting room"></main></body>
</html>`;

const cleanReport = auditHtmlDocument({
  url: "https://example.org/",
  html: cleanHtml,
  headers: {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
  },
  robotsTxt: "User-agent: *\nAllow: /\nSitemap: https://example.org/sitemap.xml\n",
  llmsTxtStatus: 200,
});
assert.equal(cleanReport.score, 100);
assert.equal(cleanReport.trackers.length, 0);
assert.equal(cleanReport.schema.hasHealthcareType, true);
assert.equal(cleanReport.findings.length, 0);

// 2. Dirty clinic page detects trackers, missing alt, missing headers, blocked bot
const dirtyHtml = `<html><head><script src="https://connect.facebook.net/en_US/fbevents.js"></script><script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script><script type="application/ld+json">{bad json</script></head><body><img src="a.png"></body></html>`;
const dirtyReport = auditHtmlDocument({
  url: "https://dirty.example.org/",
  html: dirtyHtml,
  headers: {},
  robotsTxt: "User-agent: OAI-SearchBot\nDisallow: /\n",
  llmsTxtStatus: 404,
});
assert.equal(detectTrackers(dirtyHtml).length, 2);
assert.equal(dirtyReport.schema.malformedCount, 1);
assert.equal(dirtyReport.accessibility.imgsMissingAlt, 1);
assert.equal(dirtyReport.aiSearch.blockedBots.includes("OAI-SearchBot"), true);
assert.equal(dirtyReport.aiSearch.llmsTxtPresent, false);
assert.ok(dirtyReport.score < 40);

// 3. Nested JSON-LD @graph extraction
const graphHtml = `<script type="application/ld+json">{"@graph":[{"@type":"Dentist"},{"@type":"FAQPage"}]}</script>`;
assert.deepEqual(extractJsonLdTypes(graphHtml).sort(), ["Dentist", "FAQPage"]);

// 4. Security header & robots helpers
const sec = checkSecurityHeaders({ "Content-Security-Policy": "frame-ancestors 'none'" });
assert.equal(sec.csp, true);
assert.equal(sec.frameProtection, true);
assert.equal(checkBasicAccessibility(cleanHtml).htmlLang, true);
assert.equal(checkRobotsAiAccess("User-agent: GPTBot\nAllow: /").blockedBots.length, 0);

// 5. CLI flags and copy hygiene
const binPath = path.join(root, "bin", "medical-site-audit.mjs");
assert.equal(execFileSync("node", [binPath, "--version"], { encoding: "utf8" }).trim(), "1.0.0");
const helpOut = execFileSync("node", [binPath, "--help"], { encoding: "utf8" });
assert.ok(helpOut.includes("medical-site-audit"));

const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
for (const text of [readme, helpOut]) {
  assert.equal(text.includes("\u2014"), false, "No em-dash allowed");
  assert.equal(text.includes("\u2013"), false, "No en-dash allowed");
  assert.equal(text.includes("-- "), false, "No double-dash prose separator allowed");
}

console.log("ALL medical-site-audit UNIT TESTS PASSED (5/5)");
