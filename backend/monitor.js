import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const WATCHLIST_PATH = path.join(ROOT_DIR, "watchlist.json");
const ALERTS_PATH = path.join(ROOT_DIR, "docs", "alerts.json");
const USER_AGENT =
  "BreachWatchMonitor/2.1 (Zero-Firebase Defensive Monitor; polite hourly poll)";

// ---- Source health (v2.0) ----
// Every checker records how its run went so the feed (and the app) can
// show which sources worked and which failed, instead of a silent [].
// last_success_at is carried over from the previous alerts.json when a
// source fails this run, so "last worked" stays truthful. Only source
// names, timestamps, counts and short error text are stored.
const sourceHealth = new Map();
let previousHealth = new Map();
function healthRecord(source, status, fetched, error) {
  const now = new Date().toISOString();
  const prev = previousHealth.get(source) || {};
  sourceHealth.set(source, {
    source,
    status, // "ok" | "error" | "offline" | "skipped"
    last_attempt_at: now,
    last_success_at: status === "ok" ? now : prev.last_success_at || null,
    fetched_this_run: fetched,
    stored_count: 0, // filled in after the merge/cap in main()
    error: error ? String(error).slice(0, 200) : "",
  });
}
const healthOk = (source, fetched) => healthRecord(source, "ok", fetched, "");
const healthFail = (source, err) =>
  healthRecord(source, "error", 0, (err && err.message) || String(err));

function loadJson(filePath, fallback) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

function makeId(parts) {
  return crypto.createHash("sha256").update(parts.join("|").toLowerCase()).digest("hex").slice(0, 16);
}

// Only public reporting links are kept. Leak-site / onion / file links are
// dropped so the app can never point at stolen data; the source name remains.
const SAFE_SOURCE_HOSTS = [
  "haveibeenpwned.com", "databreaches.net", "ransomware.live", "crt.sh",
  "bleepingcomputer.com", "therecord.media", "techcrunch.com",
  "reuters.com", "apnews.com", "bbc.com", "bbc.co.uk",
  "dawn.com", "tribune.com.pk", "geo.tv", "arynews.tv",
  "thenews.com.pk", "nccia.gov.pk", "gov.pk",
  // Official US public sources (federal + state Attorney General filings).
  "cisa.gov", "oag.ca.gov", "texasattorneygeneral.gov", "oag.my.site.com",
  "maine.gov", "identitytheft.gov", "ftc.gov", "hhs.gov",
];
function safeSourceUrl(url, fallback) {
  try {
    const u = new URL(url);
    if (u.protocol !== "https:") return fallback;
    const host = u.hostname.toLowerCase();
    if (host.endsWith(".onion")) return fallback;
    if (/\.(zip|rar|7z|tar|gz|sql|csv|dump)$/i.test(u.pathname)) return fallback;
    const allowed = SAFE_SOURCE_HOSTS.some((h) => host === h || host.endsWith("." + h));
    return allowed ? url : fallback;
  } catch {
    return fallback;
  }
}

// Exact per-alert public report link vs source homepage/listing (v1.7).
// Exact: HIBP breach anchor, CA AG notice, TX AG notice anchor (#BR-...),
// CISA KEV catalog entry for the CVE, crt.sh cert, news article.
// Homepage: Ransomware.live (its victim pages embed leak/magnet links, so
// they are never linked), TX AG listing page, bare CISA catalog.
function isExactSourceLink(url) {
  try {
    const u = new URL(url);
    const host = u.hostname.toLowerCase();
    const path = u.pathname.toLowerCase();
    if (host.endsWith("ransomware.live")) return false;
  // HHS OCR portal: official listing page, no per-record public page.
  if (host.endsWith("ocrportal.hhs.gov")) return false;
    if (host.endsWith("cisa.gov")) return u.search.includes("search_api_fulltext=");
    if (host.endsWith("texasattorneygeneral.gov")) return false;
    if (host.endsWith("oag.my.site.com")) return u.hash.startsWith("#BR-");
    if (host.endsWith("haveibeenpwned.com")) return u.hash.length > 1;
    if (host.endsWith("oag.ca.gov")) return path.includes("/databreach/reports/");
    if (host.endsWith("crt.sh")) return u.search.includes("id=");
    if (path === "/" || path === "") return false;
    return true;
  } catch {
    return false;
  }
}

function matchesKeywords(text, keywords) {
  if (!keywords || keywords.length === 0) return true;
  const hay = (text || "").toLowerCase();
  return keywords.some((kw) => hay.includes(kw.toLowerCase()));
}

async function fetchJson(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.json();
}

async function fetchText(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": USER_AGENT, Accept: "application/rss+xml, application/xml, text/xml" },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  return res.text();
}

// Polite fetch with timeout + retry. One failing source must never break
// the run: every checker catches its own errors and returns [].
async function fetchWithRetry(url, options = {}, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url, {
        ...options,
        headers: { "User-Agent": USER_AGENT, ...(options.headers || {}) },
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      return res;
    } catch (err) {
      lastErr = err;
      if (i < attempts - 1) await new Promise((r) => setTimeout(r, 1500 * (i + 1)));
    }
  }
  throw lastErr;
}
async function fetchJsonRetry(url) {
  const res = await fetchWithRetry(url, { headers: { Accept: "application/json" } });
  return res.json();
}
async function fetchTextRetry(url, accept = "text/html") {
  const res = await fetchWithRetry(url, { headers: { Accept: accept } });
  return res.text();
}

function usDateToIso(text) {
  const m = String(text || "").match(/(\d{1,2})\/(\d{1,2})\/(\d{4})/);
  if (!m) return null;
  const d = new Date(Date.UTC(+m[3], +m[1] - 1, +m[2]));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}
function decodeHtml(text) {
  return String(text || "")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#0?39;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}
// Map official filing wording to clean exposed-data category labels.
// Labels only; actual personal values are never fetched or stored.
function usDataCategories(rawTypes) {
  const cats = [];
  const add = (c) => { if (!cats.includes(c)) cats.push(c); };
  for (const raw of rawTypes || []) {
    const t = String(raw).toLowerCase();
    if (/credit|debit|card/.test(t)) add("Payment Card / Financial");
    else if (/bank|financial account/.test(t)) add("Payment Card / Financial");
    else if (/social security|ssn/.test(t)) add("SSN / Identity");
    else if (/driver|state id|passport|government id/.test(t)) add("Driver's License / Government ID");
    else if (/medical|health|hipaa/.test(t)) add("Medical / HIPAA");
    else if (/password|credential|username/.test(t)) add("Credentials");
    else if (/date of birth/.test(t)) add("Date of Birth");
    else if (/address/.test(t)) add("Addresses");
    else if (/phone/.test(t)) add("Phone Numbers");
    else if (/email/.test(t)) add("Email Addresses");
    else if (/^name/.test(t)) add("Names");
    else if (t.trim()) add(decodeHtml(raw));
  }
  return cats;
}

async function checkHibp(watchlist) {
  const items = [];
  try {
    const breaches = await fetchJson("https://haveibeenpwned.com/api/v3/breaches");
    const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
    for (const b of breaches) {
      const addedMs = Date.parse(b.AddedDate || "");
      if (Number.isNaN(addedMs) || addedMs < cutoff) continue;
      const summaryText = `${b.Name} ${b.Title} ${b.Domain} ${b.Description || ""} ${(b.DataClasses || []).join(" ")}`;
      const isWatch = matchesKeywords(summaryText, watchlist.keywords);
      const isMajor = (b.PwnCount || 0) >= 1000000;
      if (!isWatch && !isMajor) continue;
      items.push({
        id: makeId(["hibp", b.Name, b.AddedDate]),
        source: "Have I Been Pwned",
        severity: isMajor || isWatch ? "HIGH" : "MEDIUM",
        title: `${b.Title} (${Number(b.PwnCount || 0).toLocaleString()} accounts)`,
        summary: `Exposed: ${(b.DataClasses || []).slice(0, 6).join(", ")}. Breach date: ${b.BreachDate || "Unknown"}.`,
        // Metadata only: labels and counts, never actual leaked values.
        country: "Unknown",
        data_types: b.DataClasses || [],
        affected_count: Number(b.PwnCount || 0),
        url: `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(b.Name || "")}`,
        published_at: b.AddedDate || new Date().toISOString(),
      });
    }
    healthOk("Have I Been Pwned", items.length);
  } catch (err) {
    console.warn("[HIBP] Skipped:", err.message);
    healthFail("Have I Been Pwned", err);
  }
  return items;
}

// Polite fetch for ransomware.live (v2.0): the API returned HTTP 404 on
// a previous run and the source was silently skipped. Retry up to 3
// times with growing backoff (2s, 5s), honour Retry-After on 429/503
// (capped), 20s timeout and a clear user-agent. On persistent failure
// the caller keeps the previously stored records and the failure is
// recorded in source health — records are never fabricated.
async function fetchRansomwareVictims() {
  const url = "https://api.ransomware.live/v2/recentvictims";
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
        signal: AbortSignal.timeout(20000),
      });
      if (!res.ok) {
        const retryAfter = Number(res.headers.get("retry-after")) || 0;
        const err = new Error(`HTTP ${res.status} for ${url}`);
        err.retryAfterMs = Math.min(retryAfter * 1000, 30000);
        throw err;
      }
      const data = await res.json();
      if (!Array.isArray(data)) throw new Error("Unexpected response shape (not a list)");
      return data;
    } catch (err) {
      lastErr = err;
      if (attempt < 2) {
        const backoff = err.retryAfterMs > 0 ? err.retryAfterMs : attempt === 0 ? 2000 : 5000;
        console.warn(`[Ransomware.live] attempt ${attempt + 1} failed (${err.message}); retrying in ${backoff}ms`);
        await new Promise((r) => setTimeout(r, backoff));
      }
    }
  }
  throw lastErr;
}

async function checkRansomwareLive(watchlist) {
  const items = [];
  const countries = (watchlist.countries || []).map((c) => c.toUpperCase());
  try {
    const victims = await fetchRansomwareVictims();
    for (const v of Array.isArray(victims) ? victims.slice(0, 100) : []) {
      const country = (v.country || "").toUpperCase();
      const text = `${v.victim || ""} ${v.activity || ""} ${v.description || ""} ${country}`;
      const countryMatch = countries.length > 0 && countries.includes(country);
      const kwMatch = matchesKeywords(text, watchlist.keywords);
      if (!countryMatch && !kwMatch) continue;
      items.push({
        id: makeId(["ransomware", v.victim || "", v.group_name || "", v.published || ""]),
        source: "Ransomware.live",
        severity: countryMatch ? "HIGH" : "MEDIUM",
        // API has used both group_name and group; id below keeps the
        // original fields so already-stored alerts keep their identity.
        title: `${v.victim || "Unnamed Org"} — ${v.group_name || v.group || "Unknown"}`,
        summary: `Sector: ${v.activity || "N/A"} | Country: ${country || "N/A"}.`,
        country: country || "Unknown",
        data_types: [],
        affected_count: 0,
        // post_url often points at a leak site: keep it only when it is a
        // verified public report, otherwise link the public source homepage.
        url: safeSourceUrl(v.post_url || "", "https://www.ransomware.live/"),
        published_at: v.published || v.discovered || v.attackdate || new Date().toISOString(),
      });
    }
    healthOk("Ransomware.live", items.length);
  } catch (err) {
    console.warn("[Ransomware.live] Skipped after retries:", err.message);
    healthFail("Ransomware.live", err);
  }
  return items;
}

function parseRssItems(xml) {
  const results = [];
  const itemMatches = xml.match(/<item[\s\S]*?<\/item>/gi) || [];
  for (const block of itemMatches.slice(0, 25)) {
    const extract = (tag) => {
      const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i"));
      if (!m) return "";
      return m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    };
    results.push({ title: extract("title"), link: extract("link"), pubDate: extract("pubDate"), description: extract("description") });
  }
  return results;
}

async function checkRssFeeds(watchlist) {
  const items = [];
  const terms = ["breach", "leak", "ransomware", "exposed", "data", "hack", "phishing"];
  for (const feed of watchlist.rss_feeds || []) {
    const before = items.length;
    try {
      const xml = await fetchText(feed.url);
      for (const entry of parseRssItems(xml)) {
        const text = `${entry.title} ${entry.description}`;
        if (!terms.some((t) => text.toLowerCase().includes(t)) || !matchesKeywords(text, watchlist.keywords)) continue;
        items.push({
          id: makeId(["rss", feed.name, entry.link || entry.title]),
          source: feed.name,
          severity: "MEDIUM",
          title: entry.title,
          summary: (entry.description || "").slice(0, 220),
          country: "Unknown",
          data_types: [],
          affected_count: 0,
          url: safeSourceUrl(entry.link || "", safeSourceUrl(feed.url, "")),
          published_at: entry.pubDate ? new Date(entry.pubDate).toISOString() : new Date().toISOString(),
        });
      }
      healthOk(feed.name, items.length - before);
    } catch (err) {
      console.warn(`[RSS:${feed.name}] Skipped:`, err.message);
      healthFail(feed.name, err);
    }
  }
  return items;
}

async function checkCrtSh(watchlist) {
  const items = [];
  const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
  const domains = watchlist.authorized_domains || [];
  if (domains.length === 0) {
    healthRecord("crt.sh SSL Monitor", "skipped", 0,
      "No authorized domains configured in watchlist.json");
    return items;
  }
  let failures = 0;
  let lastErr = null;
  for (const domain of domains) {
    try {
      const certs = await fetchJson(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`);
      const seen = new Set();
      for (const c of Array.isArray(certs) ? certs.slice(0, 50) : []) {
        const ms = Date.parse(c.entry_timestamp || "");
        if (Number.isNaN(ms) || ms < cutoff) continue;
        const nameVal = (c.name_value || "").split("\n")[0].trim();
        if (!nameVal || seen.has(nameVal)) continue;
        seen.add(nameVal);
        items.push({
          id: makeId(["crtsh", domain, nameVal, c.id || ""]),
          source: "crt.sh SSL Monitor",
          severity: "INFO",
          title: `New SSL Cert: ${nameVal}`,
          summary: `Issued by ${c.issuer_name || "Unknown CA"} for ${domain}.`,
          country: "Unknown",
          data_types: [],
          affected_count: 0,
          url: `https://crt.sh/?id=${c.id || ""}`,
          published_at: c.entry_timestamp || new Date().toISOString(),
        });
      }
    } catch (err) {
      failures++;
      lastErr = err;
      console.warn(`[crt.sh:${domain}] Skipped:`, err.message);
    }
  }
  if (failures === domains.length) healthFail("crt.sh SSL Monitor", lastErr);
  else healthOk("crt.sh SSL Monitor", items.length);
  return items;
}

// ---- Official US public feeds (v1.6 USA Breach Intelligence) ----
// Public official sources only, metadata labels and counts only. Actual
// personal data values are never fetched, stored or shown.

async function checkCisaKev() {
  const items = [];
  try {
    const feed = await fetchJsonRetry(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    );
    const cutoff = Date.now() - 45 * 24 * 60 * 60 * 1000;
    const recent = (feed.vulnerabilities || [])
      .filter((v) => Date.parse(v.dateAdded || "") >= cutoff)
      .sort((a, b) => Date.parse(b.dateAdded) - Date.parse(a.dateAdded))
      .slice(0, 40);
    for (const v of recent) {
      const ransomware = /known/i.test(v.knownRansomwareCampaignUse || "");
      items.push({
        id: makeId(["cisa-kev", v.cveID || "", v.dateAdded || ""]),
        source: "CISA KEV",
        source_type: "CISA KEV",
        verification_tier: "CISA KEV",
        severity: ransomware ? "CRITICAL" : "HIGH",
        title: `${v.vendorProject || ""} ${v.product || ""} — ${v.cveID || ""}`.trim(),
        summary: `${v.vulnerabilityName || ""}. ${(v.shortDescription || "").slice(0, 260)} ` +
          `CISA due date: ${v.dueDate || "Unknown"}.` +
          (ransomware ? " Known ransomware campaign use." : ""),
        country: "US",
        us_state: "Nationwide",
        data_types: ["Vulnerability (CISA KEV)"],
        affected_count: 0,
        // Exact KEV catalog entry for this CVE (catalog search deep link);
        // falls back to the catalog homepage if the CVE id is malformed.
        url: /^CVE-\d{4}-\d+$/i.test(v.cveID || "")
          ? `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(v.cveID)}`
          : "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        published_at: v.dateAdded
          ? new Date(`${v.dateAdded}T00:00:00Z`).toISOString()
          : new Date().toISOString(),
      });
    }
    healthOk("CISA KEV", items.length);
    console.log(`[CISA KEV] ${items.length} recent entries`);
  } catch (err) {
    console.warn("[CISA KEV] Skipped:", err.message);
    healthFail("CISA KEV", err);
  }
  return items;
}

async function checkCaliforniaAg() {
  const items = [];
  try {
    const html = await fetchTextRetry("https://oag.ca.gov/privacy/databreach/list");
    const cutoff = Date.now() - 45 * 24 * 60 * 60 * 1000;
    const rows = html.match(/<tr[^>]*>[\s\S]*?<\/tr>/gi) || [];
    for (const row of rows) {
      const link = row.match(/href="(https:\/\/oag\.ca\.gov\/ecrime\/databreach\/reports\/[^"]+)"/i);
      const org = row.match(/views-field-field-sb24-org-name[^>]*>\s*<a[^>]*>([\s\S]*?)<\/a>/i);
      if (!link || !org) continue;
      const dates = [...row.matchAll(/(\d{2}\/\d{2}\/\d{4})/g)].map((m) => m[1]);
      const reported = dates.length ? usDateToIso(dates[dates.length - 1]) : null;
      if (!reported || Date.parse(reported) < cutoff) continue;
      const breachDates = dates.slice(0, -1).join(", ");
      const name = decodeHtml(org[1]);
      items.push({
        id: makeId(["ca-ag", link[1]]),
        source: "California Attorney General",
        source_type: "Official US Filing",
        verification_tier: "Official US Filing",
        severity: "MEDIUM",
        title: name,
        summary: `Official California AG breach filing. Breach date(s): ${breachDates || "Not listed"}. ` +
          `Reported: ${dates[dates.length - 1]}. The public list does not state affected ` +
          `count or data categories; see the official notice.`,
        country: "US",
        us_state: "CA",
        data_types: [],
        affected_count: 0,
        url: link[1],
        published_at: reported,
      });
      if (items.length >= 40) break;
    }
    healthOk("California Attorney General", items.length);
    console.log(`[California AG] ${items.length} recent filings`);
  } catch (err) {
    console.warn("[California AG] Skipped:", err.message);
    healthFail("California Attorney General", err);
  }
  return items;
}

async function checkTexasAg() {
  const items = [];
  const pageUrl =
    "https://oag.my.site.com/datasecuritybreachreport/apex/DataSecurityReportsPage";
  try {
    // The Texas OAG public list is a Salesforce Visualforce page; its data
    // comes from the same public remoting call the page itself makes.
    const pageRes = await fetchWithRetry(pageUrl, { headers: { Accept: "text/html" } });
    const page = await pageRes.text();
    const cookies = (pageRes.headers.getSetCookie ? pageRes.headers.getSetCookie() : [])
      .map((c) => c.split(";")[0]).join("; ");
    const csrf = (page.match(/"csrf":"([^"]+)"/) || [])[1];
    const vid = (page.match(/"vid":"([^"]+)"/) || [])[1];
    const authorization = (page.match(/"authorization":"([^"]+)"/) || [])[1];
    if (!csrf || !authorization) throw new Error("Texas OAG page layout changed");
    const res = await fetchWithRetry(
      "https://oag.my.site.com/datasecuritybreachreport/apexremote",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "XMLHttpRequest",
          Referer: pageUrl,
          Cookie: cookies,
        },
        body: JSON.stringify({
          action: "DataSecurityReports",
          method: "getDatareports",
          data: [false],
          type: "rpc",
          tid: 2,
          ctx: { csrf, vid, ns: "", ver: 47, authorization },
        }),
      }
    );
    const payload = await res.json();
    const records = Array.isArray(payload) && payload[0] ? payload[0].result : null;
    if (!Array.isArray(records)) throw new Error("Texas OAG response shape changed");
    const cutoff = Date.now() - 60 * 24 * 60 * 60 * 1000;
    const recent = records
      .map((r) => ({ r, ms: Number(r.Published_at_AG_website_Date__c) || Date.parse(r.Published_at_AG_website_Date__c || "") }))
      .filter((x) => !Number.isNaN(x.ms) && x.ms >= cutoff)
      .sort((a, b) => b.ms - a.ms)
      .slice(0, 40);
    for (const { r, ms } of recent) {
      const affected = Number(r.Number_of_Texans_affected_by_the_breach__c || 0);
      const rawTypes = String(r.Types_of_Personal_Information_Involved__c || "")
        .split(/[;,]/).map((t) => t.trim()).filter(Boolean);
      const categories = usDataCategories(rawTypes);
      const name = decodeHtml(r.Business_Name__c || "Unnamed entity");
      // Official report number, e.g. BR-0005622. The public list page
      // anchors each notice as DataSecurityReportsPage#BR-xxxxxxx.
      const reportNo = /^BR-\d+$/.test(String(r.Name || "").trim())
        ? String(r.Name).trim() : "";
      items.push({
        id: makeId(["tx-ag", r.Name || name, r.Published_at_AG_website_Date__c || ""]),
        source: "Texas Attorney General",
        source_type: "Official US Filing",
        verification_tier: "Official US Filing",
        severity: affected >= 100000 ? "CRITICAL" : affected >= 10000 ? "HIGH" : "MEDIUM",
        title: name,
        summary: `Official Texas AG breach filing${reportNo ? ` ${reportNo}` : ""}. ` +
          `${affected.toLocaleString()} Texans affected. ` +
          `Information types: ${categories.join(", ") || "Not listed"}.`,
        country: "US",
        us_state: "TX",
        data_types: categories,
        affected_count: affected,
        // Exact official notice anchor when the report number is known;
        // otherwise the official listing page (never a guessed link).
        url: reportNo
          ? `${pageUrl}#${encodeURIComponent(reportNo)}`
          : "https://www.texasattorneygeneral.gov/consumer-protection/data-breach-reporting",
        published_at: new Date(ms).toISOString(),
      });
    }
    healthOk("Texas Attorney General", items.length);
    console.log(`[Texas AG] ${items.length} recent filings`);
  } catch (err) {
    console.warn("[Texas AG] Skipped:", err.message);
    healthFail("Texas Attorney General", err);
  }
  return items;
}

async function checkMaineAg() {
  const items = [];
  try {
    // Maine AG took its public breach database offline in June 2026 after
    // fake submissions. This fetcher stays ready and fails gracefully
    // until the official list returns; it never fabricates records.
    const html = await fetchTextRetry(
      "https://www.maine.gov/agviewer/content/ag/985235c7-cb95-4be2-8792-a1252b4f8318/list.html"
    );
    if (/offline|unavailable/i.test(html) && !/<tr/i.test(html)) {
      console.warn("[Maine AG] Public database offline, skipped");
      healthRecord("Maine Attorney General", "offline", 0,
        "Official public breach database is offline");
      return items;
    }
    const cutoff = Date.now() - 60 * 24 * 60 * 60 * 1000;
    const rows = html.match(/<tr[^>]*>[\s\S]*?<\/tr>/gi) || [];
    for (const row of rows) {
      const link = row.match(/href="([^"]+\.html)"/i);
      const text = decodeHtml(row);
      const dateMatch = text.match(/(\d{1,2}\/\d{1,2}\/\d{4})/);
      if (!link || !dateMatch) continue;
      const reported = usDateToIso(dateMatch[1]);
      if (!reported || Date.parse(reported) < cutoff) continue;
      const name = text.split(dateMatch[1])[0].trim().slice(0, 120);
      if (!name) continue;
      const url = link[1].startsWith("http")
        ? link[1]
        : `https://www.maine.gov${link[1].startsWith("/") ? "" : "/"}${link[1]}`;
      items.push({
        id: makeId(["me-ag", url]),
        source: "Maine Attorney General",
        source_type: "Official US Filing",
        verification_tier: "Official US Filing",
        severity: "MEDIUM",
        title: name,
        summary: "Official Maine AG breach filing. See the official notice for details.",
        country: "US",
        us_state: "ME",
        data_types: [],
        affected_count: 0,
        url: safeSourceUrl(url, "https://www.maine.gov/ag/consumer-protection/privacy-identity-theft-data-security-breaches"),
        published_at: reported,
      });
      if (items.length >= 40) break;
    }
    healthOk("Maine Attorney General", items.length);
    console.log(`[Maine AG] ${items.length} recent filings`);
  } catch (err) {
    console.warn("[Maine AG] Skipped (portal offline/unreachable):", err.message);
    healthFail("Maine Attorney General", err);
  }
  return items;
}



async function checkHhsOcr() {
  // HHS OCR HIPAA Breach Portal (v1.9): breaches of unsecured PHI
  // affecting 500+ individuals, posted by the US Department of Health
  // and Human Services as required by the HITECH Act. The portal is a
  // session-based JSF app with no plain structured GET: load the
  // frontpage (keeps the session cookie), submit "View HIPAA Breach
  // Reports" with its ViewState, then read the results table the
  // portal itself renders (newest first). Metadata labels and counts
  // only: entity name, state, entity type, individuals affected,
  // submission date, breach type and location labels. No personal
  // data values exist in this table and none are fetched. The portal
  // has no per-record public page, so the official listing URL is
  // used and labelled homepage/listing, never exact. The whole flow
  // is retried politely (fresh session, short delay) because the
  // portal occasionally returns the frontpage instead of the table;
  // any persistent layout change fails gracefully to [].
  const portalUrl = "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf";
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const items = [];
      const frontRes = await fetchWithRetry(portalUrl, { headers: { Accept: "text/html" } });
      const front = await frontRes.text();
      const cookies = (frontRes.headers.getSetCookie ? frontRes.headers.getSetCookie() : [])
        .map((c) => c.split(";")[0]).join("; ");
      const viewState = (front.match(/name="javax\.faces\.ViewState"[^>]*value="([^"]*)"/) || [])[1];
      // The "View HIPAA Breach Reports" command link carries a generated
      // component id; parse it from the page instead of hard-coding it.
      const labelAt = front.indexOf("View HIPAA Breach Reports");
      const param = labelAt >= 0
        ? [...front.slice(Math.max(0, labelAt - 600), labelAt)
            .matchAll(/\{'([^']+)':'([^']+)'\}/g)].pop()
        : null;
      if (!viewState || !param) throw new Error("HHS OCR frontpage layout changed");
      const body = new URLSearchParams({
        ocrForm: "ocrForm",
        [param[1]]: param[2],
        "javax.faces.ViewState": viewState,
      });
      const res = await fetchWithRetry(frontRes.url || portalUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "text/html",
          Referer: frontRes.url || portalUrl,
          Cookie: cookies,
        },
        body: body.toString(),
      });
      const html = await res.text();
      if (!/Name of Covered Entity/i.test(html) || !/Individuals Affected/i.test(html)) {
        throw new Error("HHS OCR report table not found");
      }
      const tbody = (html.match(/id="ocrForm:reportResultTable_data"[^>]*>([\s\S]*?)<\/tbody>/i) || [])[1];
      if (!tbody) throw new Error("HHS OCR results table missing");
      const cutoff = Date.now() - 60 * 24 * 60 * 60 * 1000;
      const rows = tbody.match(/<tr[^>]*>[\s\S]*?<\/tr>/gi) || [];
      for (const row of rows) {
        const cells = [...row.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)]
          .map((m) => decodeHtml(m[1]));
        // Columns: expand, entity, state, entity type, individuals
        // affected, submission date, breach type, location, business
        // associate present, web description (not stored).
        if (cells.length < 9) continue;
        const [, name, state, entityType, affectedRaw, submitted, breachType, location, baPresent] = cells;
        if (!name) continue;
        const reported = usDateToIso(submitted);
        if (!reported || Date.parse(reported) < cutoff) continue;
        const affected = Number(String(affectedRaw).replace(/[^0-9]/g, "")) || 0;
        items.push({
          id: makeId(["hhs-ocr", name, state, submitted, breachType, location]),
          source: "HHS OCR HIPAA Breach Portal",
          source_type: "Official US Filing",
          verification_tier: "Official US Filing",
          severity: affected >= 100000 ? "CRITICAL" : affected >= 10000 ? "HIGH" : "MEDIUM",
          title: name,
          summary: `Official HHS OCR HIPAA breach filing. Entity type: ${entityType || "Not listed"}. ` +
            `${affected.toLocaleString()} individuals affected. ` +
            `Type of breach: ${breachType || "Not listed"}. ` +
            `Location of breached information: ${location || "Not listed"}. ` +
            `Business associate present: ${baPresent || "Not listed"}. ` +
            `Breach submission date: ${submitted}.`,
          country: "US",
          us_state: /^[A-Z]{2}$/.test(state) ? state : "Nationwide",
          data_types: ["Medical / HIPAA"],
          affected_count: affected,
          url: portalUrl,
          published_at: reported,
        });
        if (items.length >= 40) break;
      }
      healthOk("HHS OCR HIPAA Breach Portal", items.length);
      console.log(`[HHS OCR] ${items.length} recent HIPAA filings`);
      return items;
    } catch (err) {
      lastErr = err;
      if (attempt < 2) await new Promise((r) => setTimeout(r, 2000 * (attempt + 1)));
    }
  }
  console.warn("[HHS OCR] Skipped:", lastErr && lastErr.message);
  healthFail("HHS OCR HIPAA Breach Portal", lastErr);
  return [];
}

async function main() {
  const watchlist = loadJson(WATCHLIST_PATH, { keywords: [], countries: [], authorized_domains: [] });
  const existing = loadJson(ALERTS_PATH, { updated_at: null, total_alerts: 0, alerts: [] });
  previousHealth = new Map(
    (Array.isArray(existing.source_health) ? existing.source_health : [])
      .map((h) => [h.source, h])
  );
  const seen = new Set((existing.alerts || []).map((a) => a.id));

  const fetched = (await Promise.all([
    checkHibp(watchlist),
    checkRansomwareLive(watchlist),
    checkRssFeeds(watchlist),
    checkCrtSh(watchlist),
    checkCisaKev(),
    checkCaliforniaAg(),
    checkTexasAg(),
    checkMaineAg(),
    checkHhsOcr(),
  ])).flat();

  // Normalize metadata on every record, including older stored alerts
  // (v1.9 quality pass). Values are derived only from what the record
  // already states — never guessed: us_state only on US records (empty
  // elsewhere), source_type from the existing source name, and
  // verification_tier from the existing source (Ransomware.live claims
  // stay claims, HIBP stays Verified, the rest Advisory, matching the
  // app's verification labels).
  const normalizeRecord = (a) => {
    const country = String(a.country || "").toUpperCase();
    const summaryCountry = (String(a.summary || "").match(/Country:\s*([A-Za-z]{2})\b/) || [])[1];
    const code = country.length === 2 ? country : (summaryCountry || "").toUpperCase();
    const isUs = code === "US";
    return {
      ...a,
      country: code || a.country || "Unknown",
      us_state: isUs ? (a.us_state || a.usState || "Nationwide") : "",
      source_type: a.source_type || a.sourceType ||
        (a.source === "Ransomware.live" ? "Ransomware Claim" : a.source),
      verification_tier: a.verification_tier || a.verificationTier ||
        (a.source === "Ransomware.live" ? "Ransomware Claim"
          : a.source === "Have I Been Pwned" ? "Verified" : "Advisory"),
      affected_count: Number(a.affected_count ?? a.affectedCount ?? 0),
    };
  };

  const fresh = fetched.filter((i) => !seen.has(i.id) && (seen.add(i.id), true));
  // Alerts already stored with a homepage link get upgraded in place when
  // this run fetched the exact per-report link for the same alert id
  // (e.g. CISA CVE entry, Texas AG #BR- notice). Nothing else changes.
  const fetchedById = new Map(fetched.map((i) => [i.id, i]));
  const upgradedExisting = (existing.alerts || []).map((a) => {
    const f = fetchedById.get(a.id);
    if (f && isExactSourceLink(f.url) && !isExactSourceLink(a.url || "")) {
      return { ...a, url: f.url };
    }
    return a;
  });
  // Dedup (v1.9): the same normalized title from the same source is one
  // alert reported twice — keep the newest. The same entity filed with
  // two different official sources (e.g. Texas AG and California AG
  // notices for one breach) is NOT a duplicate: each carries its own
  // exact public notice, so both are kept.
  const normalizedTitle = (t) => String(t || "").toLowerCase()
    .replace(/[^a-z0-9 ]/g, "").replace(/\s+/g, " ").trim();
  const deduped = [];
  const seenTitleSource = new Set();
  let duplicatesRemoved = 0;
  for (const a of [...fresh, ...upgradedExisting]
      .sort((x, y) => Date.parse(y.published_at || 0) - Date.parse(x.published_at || 0))) {
    const key = `${normalizedTitle(a.title)}|${String(a.source || "").toLowerCase()}`;
    if (seenTitleSource.has(key)) { duplicatesRemoved++; continue; }
    seenTitleSource.add(key);
    deduped.push(a);
  }
  const sorted = deduped.map(normalizeRecord)
    .map((a) => ({ ...a, exact_source_link: isExactSourceLink(a.url || "") }))
    .sort((a, b) => Date.parse(b.published_at || 0) - Date.parse(a.published_at || 0));
  // Reserved space for official US filings (v1.9): HHS OCR posts HIPAA
  // filings weeks after submission and the state AG lists also lag, so a
  // pure newest-first cap lets high-volume ransomware claims push every
  // official filing out of the stored feed. Keep the newest filings per
  // official source, then fill the rest of the cap newest-first.
  // v2.1 adds Have I Been Pwned: its breaches carry an exact public
  // PwnedWebsites anchor link, but AddedDate can lag, so without reserved
  // space every HIBP record was pushed out (fetched 5, stored 0).
  const cap = watchlist.max_alerts_stored || 250;
  const reservedPerSource = {
    "CISA KEV": 25,
    "HHS OCR HIPAA Breach Portal": 25,
    "Texas Attorney General": 15,
    "California Attorney General": 15,
    "Maine Attorney General": 10,
    "Have I Been Pwned": 10,
  };
  const selected = new Map();
  for (const [source, keep] of Object.entries(reservedPerSource)) {
    for (const a of sorted.filter((x) => x.source === source).slice(0, keep)) {
      selected.set(a.id, a);
    }
  }
  for (const a of sorted) {
    if (selected.size >= cap) break;
    if (!selected.has(a.id)) selected.set(a.id, a);
  }
  const merged = [...selected.values()]
    .sort((a, b) => Date.parse(b.published_at || 0) - Date.parse(a.published_at || 0))
    .slice(0, cap);
  console.log(`Duplicates removed (same title + same source): ${duplicatesRemoved}`);

  const bySource = {};
  for (const a of merged) bySource[a.source] = (bySource[a.source] || 0) + 1;
  // Source health (v2.0): stored_count is how many of this source's
  // records are in the final capped feed. Sources still present in the
  // stored feed but not checked this run are listed as "unknown" so
  // the totals always add up. The extra top-level field is additive:
  // older app versions ignore it and keep reading alerts as before.
  const healthOrder = [
    "CISA KEV", "HHS OCR HIPAA Breach Portal", "Texas Attorney General",
    "California Attorney General", "Maine Attorney General",
    "Have I Been Pwned", "Ransomware.live",
  ];
  for (const h of sourceHealth.values()) h.stored_count = bySource[h.source] || 0;
  for (const source of Object.keys(bySource)) {
    if (!sourceHealth.has(source)) {
      const prev = previousHealth.get(source) || {};
      sourceHealth.set(source, {
        source, status: prev.status || "unknown",
        last_attempt_at: prev.last_attempt_at || null,
        last_success_at: prev.last_success_at || null,
        fetched_this_run: 0, stored_count: bySource[source],
        error: prev.error || "",
      });
    }
  }
  const sourceHealthList = [...sourceHealth.values()].sort((a, b) => {
    const ia = healthOrder.indexOf(a.source), ib = healthOrder.indexOf(b.source);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) ||
      a.source.localeCompare(b.source);
  });
  for (const h of sourceHealthList) {
    console.log(`[health] ${h.source}: ${h.status}, fetched ${h.fetched_this_run}, ` +
      `stored ${h.stored_count}${h.error ? `, error: ${h.error}` : ""}`);
  }
  fs.mkdirSync(path.dirname(ALERTS_PATH), { recursive: true });
  fs.writeFileSync(ALERTS_PATH, JSON.stringify({
    updated_at: new Date().toISOString(),
    total_alerts: merged.length,
    source_health: sourceHealthList,
    alerts: merged,
  }, null, 2) + "\n", "utf8");
  const usCount = merged.filter((a) => a.country === "US").length;
  console.log(`Done. Fetched: ${fetched.length}, New: ${fresh.length}, Total stored: ${merged.length}, US: ${usCount}`);
  console.log("By source:", JSON.stringify(bySource));
  const exactCount = merged.filter((a) => a.exact_source_link).length;
  console.log(`Exact source links: ${exactCount}, homepage/listing links: ${merged.length - exactCount}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
