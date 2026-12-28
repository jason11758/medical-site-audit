#!/usr/bin/env node
import { auditUrl } from "../src/audit.mjs";

const args = process.argv.slice(2);
const jsonFlag = args.includes("--json");
const helpFlag = args.includes("--help") || args.includes("-h");
const versionFlag = args.includes("--version") || args.includes("-v");
const urlArg = args.find((a) => !a.startsWith("-"));

if (versionFlag) {
  console.log("1.0.0");
  process.exit(0);
}

if (helpFlag || !urlArg) {
  console.log(`medical-site-audit v1.0.0
Zero-dependency, zero-telemetry audit for medical, dental, and therapy websites.

Usage:
  medical-site-audit <url> [--json]

Examples:
  medical-site-audit https://exampleclinic.com
  medical-site-audit https://exampleclinic.com --json

Checks:
  1. Third-party tracking pixels (Meta, GA4, GTM, Google Ads, TikTok, Hotjar, Clarity, HubSpot)
  2. Security headers (HSTS, CSP, X-Content-Type-Options, Referrer-Policy)
  3. Basic accessibility signals (html lang, title, h1, main landmark, img alt)
  4. Healthcare Schema.org JSON-LD (MedicalClinic, Physician, Dentist, FAQPage)
  5. AI search discovery (/robots.txt bot rules and /llms.txt)

Full interactive 16-point scorecard:
  https://medwebdesk.com/resources/medical-website-readiness-scorecard/`);
  process.exit(helpFlag ? 0 : 1);
}

const normalizedUrl = /^https?:\/\//i.test(urlArg) ? urlArg : `https://${urlArg}`;

try {
  const result = await auditUrl(normalizedUrl);
  if (jsonFlag) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Audit: ${result.url}`);
    console.log(`Score: ${result.score}/100`);
    console.log(`Trackers detected: ${result.trackers.length}`);
    console.log(`Schema types: ${result.schema.types.join(", ") || "none"}`);
    console.log(`robots.txt: ${result.aiSearch.robotsPresent ? "present" : "missing"} | llms.txt: ${result.aiSearch.llmsTxtPresent ? "present" : "missing"}`);
    if (result.findings.length === 0) {
      console.log("Findings: none (all checked signals passed).");
    } else {
      console.log("\nFindings:");
      for (const f of result.findings) {
        console.log(`  [${f.severity.toUpperCase()}] (${f.category}) ${f.message}`);
      }
    }
    console.log("\nDisclaimer: Informational technical check only, not legal or HIPAA advice.");
    console.log("Scorecard & free clinic templates: https://medwebdesk.com/templates/");
  }
  process.exit(0);
} catch (err) {
  console.error(`Error auditing ${normalizedUrl}: ${err.message}`);
  process.exit(2);
}
