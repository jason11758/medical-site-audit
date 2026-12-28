# medical-site-audit

Zero-dependency, zero-telemetry MIT Node.js CLI for auditing independent medical, dental, and therapy practice websites across five operational dimensions:

1. **Third-party tracking pixels:** Detects Meta Pixel, GA4/`gtag.js`, Google Tag Manager, Google Ads/DoubleClick, TikTok Pixel, LinkedIn Insight, Hotjar, Microsoft Clarity, HubSpot, and Intercom script patterns.
2. **Security headers:** Checks `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and framing protections.
3. **Basic accessibility signals:** Checks `<html lang>`, non-empty `<title>`, viewport meta tag, `<h1>`, `<main>` landmark, and `<img>` tags missing `alt` attributes.
4. **Healthcare Schema.org JSON-LD:** Extracts `@type` values (including nested `@graph` blocks), flags malformed JSON-LD, and checks for healthcare types such as `MedicalClinic`, `Physician`, `Dentist`, `Optometrist`, `PhysicalTherapy`, or `LocalBusiness`.
5. **AI search discovery:** Checks `/robots.txt` access rules for AI crawlers (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Claude-SearchBot`, `PerplexityBot`, `Google-Extended`) and verifies whether `/llms.txt` is reachable.

Everything runs locally from your machine. Zero telemetry, zero external APIs, zero data stored.

## Usage

```bash
node bin/medical-site-audit.mjs https://exampleclinic.com
node bin/medical-site-audit.mjs https://exampleclinic.com --json
```

Requirements: Node.js 18 or newer.

## Programmatic API

```js
import { auditUrl, auditHtmlDocument } from "./src/audit.mjs";

const report = await auditUrl("https://exampleclinic.com");
console.log(report.score, report.findings);
```

## Related Free Resources (No Login Required)

- [16-Point Medical Website Readiness Scorecard](https://medwebdesk.com/resources/medical-website-readiness-scorecard/)
- [Free NPI to Healthcare Schema.org JSON-LD Generator](https://medwebdesk.com/tools/npi-to-schema-generator/)
- [10 Free Zero-Tracker Medical HTML Website Templates](https://medwebdesk.com/templates/)
- [MedWebDesk](https://medwebdesk.com/)

## Disclaimer

This tool provides automated technical hygiene checks only. It does not constitute legal advice or a HIPAA compliance certification.

## License

MIT
