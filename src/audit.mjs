export const TRACKER_PATTERNS = [
  { id: "meta_pixel", label: "Meta / Facebook Pixel", regex: /connect\.facebook\.net|fbevents\.js|fbq\s*\(/i },
  { id: "ga4_gtag", label: "Google Analytics / gtag.js", regex: /googletagmanager\.com\/gtag\/js|google-analytics\.com\/(?:analytics\.js|g\/collect)|gtag\s*\(/i },
  { id: "gtm", label: "Google Tag Manager", regex: /googletagmanager\.com\/gtm\.js/i },
  { id: "google_ads", label: "Google Ads Conversion / DoubleClick", regex: /googleadservices\.com|doubleclick\.net|googlesyndication\.com/i },
  { id: "tiktok_pixel", label: "TikTok Pixel", regex: /analytics\.tiktok\.com|ttq\.load\s*\(/i },
  { id: "linkedin_insight", label: "LinkedIn Insight Tag", regex: /snap\.licdn\.com|linkedin\.com\/px/i },
  { id: "hotjar", label: "Hotjar Session Replay", regex: /static\.hotjar\.com|hj\s*\(/i },
  { id: "clarity", label: "Microsoft Clarity", regex: /clarity\.ms\/tag/i },
  { id: "hubspot", label: "HubSpot Tracking Script", regex: /js\.hs-scripts\.com|js\.hs-analytics\.net/i },
  { id: "intercom", label: "Intercom Widget", regex: /widget\.intercom\.io/i },
];

export const HEALTHCARE_SCHEMA_TYPES = [
  "MedicalClinic",
  "MedicalBusiness",
  "MedicalOrganization",
  "Physician",
  "Dentist",
  "Optometrist",
  "PhysicalTherapy",
  "Hospital",
  "HealthAndBeautyBusiness",
  "LocalBusiness",
  "FAQPage",
];

export const AI_BOT_NAMES = [
  "GPTBot",
  "OAI-SearchBot",
  "ClaudeBot",
  "Claude-SearchBot",
  "PerplexityBot",
  "Google-Extended",
];

export function detectTrackers(html) {
  const source = String(html || "");
  return TRACKER_PATTERNS.filter((entry) => entry.regex.test(source)).map(({ id, label }) => ({
    id,
    label,
  }));
}

export function extractJsonLdTypes(html) {
  const source = String(html || "");
  const types = new Set();
  const scriptRegex = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = scriptRegex.exec(source)) !== null) {
    const raw = match[1].trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      collectTypes(parsed, types);
    } catch {
      // Malformed JSON-LD is reported separately
    }
  }
  return Array.from(types);
}

function collectTypes(node, out) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectTypes(item, out);
    return;
  }
  const t = node["@type"];
  if (typeof t === "string") out.add(t);
  else if (Array.isArray(t)) {
    for (const item of t) if (typeof item === "string") out.add(item);
  }
  for (const val of Object.values(node)) {
    if (val && typeof val === "object") collectTypes(val, out);
  }
}

export function countMalformedJsonLd(html) {
  const source = String(html || "");
  let bad = 0;
  const scriptRegex = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = scriptRegex.exec(source)) !== null) {
    const raw = match[1].trim();
    if (!raw) continue;
    try {
      JSON.parse(raw);
    } catch {
      bad += 1;
    }
  }
  return bad;
}

export function checkBasicAccessibility(html) {
  const source = String(html || "");
  const htmlLang = /<html[^>]*\blang=["'][^"']+["']/i.test(source);
  const titleMatch = source.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const hasTitle = Boolean(titleMatch && titleMatch[1].replace(/\s+/g, " ").trim().length > 0);
  const hasViewport = /<meta[^>]*name=["']viewport["']/i.test(source);
  const hasH1 = /<h1\b[^>]*>/i.test(source);
  const hasMainLandmark = /<main\b[^>]*>|role=["']main["']/i.test(source);

  const imgTags = source.match(/<img\b[^>]*>/gi) || [];
  let imgsMissingAlt = 0;
  for (const tag of imgTags) {
    if (!/\balt\s*=/i.test(tag)) imgsMissingAlt += 1;
  }

  return {
    htmlLang,
    hasTitle,
    hasViewport,
    hasH1,
    hasMainLandmark,
    imageCount: imgTags.length,
    imgsMissingAlt,
  };
}

export function checkSecurityHeaders(headersInput) {
  const map = new Map();
  if (headersInput && typeof headersInput.forEach === "function") {
    headersInput.forEach((v, k) => map.set(String(k).toLowerCase(), String(v)));
  } else if (headersInput && typeof headersInput === "object") {
    for (const [k, v] of Object.entries(headersInput)) {
      map.set(k.toLowerCase(), String(v));
    }
  }
  return {
    hsts: map.has("strict-transport-security"),
    csp: map.has("content-security-policy"),
    xContentTypeOptions: (map.get("x-content-type-options") || "").toLowerCase().includes("nosniff"),
    referrerPolicy: map.has("referrer-policy"),
    frameProtection:
      map.has("x-frame-options") ||
      /frame-ancestors/i.test(map.get("content-security-policy") || ""),
  };
}

export function checkRobotsAiAccess(robotsTxt) {
  const text = String(robotsTxt || "");
  if (!text.trim()) {
    return { present: false, blockedBots: [], allowedBots: [], sitemapListed: false };
  }
  const blocks = [];
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === "user-agent") {
      if (!current || current.rules.length > 0) {
        current = { agents: [val.toLowerCase()], rules: [] };
        blocks.push(current);
      } else {
        current.agents.push(val.toLowerCase());
      }
    } else if ((key === "disallow" || key === "allow") && current) {
      current.rules.push({ type: key, path: val });
    }
  }

  const blockedBots = [];
  const allowedBots = [];
  for (const bot of AI_BOT_NAMES) {
    const botLower = bot.toLowerCase();
    const specific = blocks.filter((b) => b.agents.includes(botLower));
    const targetBlocks = specific.length > 0 ? specific : blocks.filter((b) => b.agents.includes("*"));
    const rules = targetBlocks.flatMap((b) => b.rules);
    const hasAllowRoot = rules.some((r) => r.type === "allow" && (r.path === "/" || r.path === ""));
    const hasDisallowAll = rules.some((r) => r.type === "disallow" && r.path === "/");
    if (hasDisallowAll && !hasAllowRoot) blockedBots.push(bot);
    else allowedBots.push(bot);
  }

  return {
    present: true,
    blockedBots,
    allowedBots,
    sitemapListed: /^sitemap:\s*https?:\/\//im.test(text),
  };
}

export function scoreAudit(report) {
  let score = 100;
  const findings = [];

  if (report.trackers.length > 0) {
    const penalty = Math.min(40, report.trackers.length * 15);
    score -= penalty;
    findings.push({
      severity: "high",
      category: "privacy",
      message: `Found ${report.trackers.length} third-party tracking script pattern(s): ${report.trackers.map((t) => t.label).join(", ")}.`,
    });
  }

  if (!report.security.hsts) {
    score -= 8;
    findings.push({ severity: "medium", category: "security", message: "Missing Strict-Transport-Security (HSTS) header." });
  }
  if (!report.security.csp) {
    score -= 10;
    findings.push({ severity: "medium", category: "security", message: "Missing Content-Security-Policy (CSP) header." });
  }
  if (!report.security.xContentTypeOptions) {
    score -= 4;
    findings.push({ severity: "low", category: "security", message: "Missing X-Content-Type-Options: nosniff header." });
  }
  if (!report.security.referrerPolicy) {
    score -= 4;
    findings.push({ severity: "low", category: "security", message: "Missing Referrer-Policy header." });
  }

  if (!report.accessibility.htmlLang) {
    score -= 5;
    findings.push({ severity: "medium", category: "accessibility", message: "Missing lang attribute on <html> element." });
  }
  if (!report.accessibility.hasTitle) {
    score -= 5;
    findings.push({ severity: "medium", category: "accessibility", message: "Missing non-empty <title> element." });
  }
  if (!report.accessibility.hasH1) {
    score -= 4;
    findings.push({ severity: "low", category: "accessibility", message: "No <h1> heading detected on page." });
  }
  if (!report.accessibility.hasMainLandmark) {
    score -= 3;
    findings.push({ severity: "low", category: "accessibility", message: "No <main> landmark detected on page." });
  }
  if (report.accessibility.imgsMissingAlt > 0) {
    score -= Math.min(10, report.accessibility.imgsMissingAlt * 3);
    findings.push({
      severity: "medium",
      category: "accessibility",
      message: `${report.accessibility.imgsMissingAlt} image(s) missing an alt attribute.`,
    });
  }

  if (report.schema.malformedCount > 0) {
    score -= 6;
    findings.push({
      severity: "medium",
      category: "schema",
      message: `${report.schema.malformedCount} malformed JSON-LD script block(s) found.`,
    });
  }
  if (!report.schema.hasHealthcareType) {
    score -= 8;
    findings.push({
      severity: "medium",
      category: "schema",
      message: "No healthcare Schema.org JSON-LD type (such as MedicalClinic, Physician, or Dentist) detected.",
    });
  }

  if (!report.aiSearch.robotsPresent) {
    score -= 4;
    findings.push({ severity: "low", category: "ai-search", message: "No /robots.txt file found." });
  } else if (report.aiSearch.blockedBots.length > 0) {
    score -= 6;
    findings.push({
      severity: "medium",
      category: "ai-search",
      message: `robots.txt blocks AI crawler(s): ${report.aiSearch.blockedBots.join(", ")}.`,
    });
  }
  if (!report.aiSearch.llmsTxtPresent) {
    score -= 5;
    findings.push({ severity: "low", category: "ai-search", message: "No /llms.txt discovery file found." });
  }

  return {
    score: Math.max(0, Math.min(100, score)),
    findings,
  };
}

export function auditHtmlDocument({ url, html, headers = {}, robotsTxt = "", llmsTxtStatus = 0 }) {
  const trackers = detectTrackers(html);
  const types = extractJsonLdTypes(html);
  const malformedCount = countMalformedJsonLd(html);
  const hasHealthcareType = types.some((t) => HEALTHCARE_SCHEMA_TYPES.includes(t));
  const accessibility = checkBasicAccessibility(html);
  const security = checkSecurityHeaders(headers);
  const robots = checkRobotsAiAccess(robotsTxt);

  const report = {
    url,
    auditedAt: new Date().toISOString(),
    trackers,
    security,
    accessibility,
    schema: {
      types,
      malformedCount,
      hasHealthcareType,
    },
    aiSearch: {
      robotsPresent: robots.present,
      sitemapListed: robots.sitemapListed,
      blockedBots: robots.blockedBots,
      allowedBots: robots.allowedBots,
      llmsTxtPresent: llmsTxtStatus >= 200 && llmsTxtStatus < 300,
    },
  };

  const { score, findings } = scoreAudit(report);
  return { ...report, score, findings };
}

export async function auditUrl(targetUrl, { fetchImpl = globalThis.fetch, timeoutMs = 12000 } = {}) {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }

  const origin = parsed.origin;
  const fetchWithTimeout = async (u) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetchImpl(u, {
        redirect: "follow",
        signal: controller.signal,
        headers: { "User-Agent": "medical-site-audit/1.0 (+https://github.com/jason11758/medical-site-audit)" },
      });
    } finally {
      clearTimeout(timer);
    }
  };

  const pageRes = await fetchWithTimeout(parsed.toString());
  const html = await pageRes.text();

  let robotsTxt = "";
  try {
    const r = await fetchWithTimeout(`${origin}/robots.txt`);
    if (r.ok) robotsTxt = await r.text();
  } catch {
    robotsTxt = "";
  }

  let llmsTxtStatus = 0;
  try {
    const l = await fetchWithTimeout(`${origin}/llms.txt`);
    llmsTxtStatus = l.status;
  } catch {
    llmsTxtStatus = 0;
  }

  return auditHtmlDocument({
    url: pageRes.url || parsed.toString(),
    html,
    headers: pageRes.headers,
    robotsTxt,
    llmsTxtStatus,
  });
}
