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
  "BreachWatchMonitor/3.2.3 (Zero-Firebase Defensive Monitor; polite hourly poll)";

// ---- Source health (v2.0) ----
// Every checker records how its run went so the feed (and the app) can
// show which sources worked and which failed, instead of a silent [].
// last_success_at is carried over from the previous alerts.json when a
// source fails this run, so "last worked" stays truthful. Only source
// names, timestamps, counts and short error text are stored.
const sourceHealth = new Map();
let previousHealth = new Map();
// Zero-yield guard + newest_record_at (v2.9): until v2.8 a checker
// whose parser silently returned 0 records (source page layout
// changed) still recorded health "ok" and last_success_at advanced
// every hour, so the app's 48h stale warning could never fire for a
// source that had quietly died. Each checker now also reports
// parsed_this_run (records parsed from the source, before
// relevance/cutoff filters — items 0 can be legitimate, parsed 0
// never is for these list sources) and newest_record_at (the newest
// record date the source itself offered this run, before cutoffs),
// so "source runs" and "source still publishes new records" are
// separate, truthful answers (HHS newest filing was 30 days old
// while health was green). On an error/offline/skipped run both
// last_success_at and newest_record_at carry over from the previous
// feed, so the app can show when the source last really worked and
// how old its newest record is. Additive fields: older app versions
// ignore them.
function healthRecord(source, status, fetched, error, extra = {}) {
  const now = new Date().toISOString();
  const prev = previousHealth.get(source) || {};
  sourceHealth.set(source, {
    source,
    status, // "ok" | "error" | "offline" | "skipped"
    last_attempt_at: now,
    last_success_at: status === "ok" ? now : prev.last_success_at || null,
    fetched_this_run: fetched,
    parsed_this_run: extra.parsed ?? prev.parsed_this_run ?? 0,
    newest_record_at: status === "ok"
      ? (extra.newest ?? prev.newest_record_at ?? null)
      : (prev.newest_record_at ?? null),
    stored_count: 0, // filled in after the merge/cap in main()
    error: error ? String(error).slice(0, 200) : "",
  });
}
const healthOk = (source, fetched, extra) =>
  healthRecord(source, "ok", fetched, "", extra);
function zeroYieldError(what) {
  return new Error(
    `zero-yield: ${what} parsed but 0 records — source layout may ` +
    `have changed; stored records kept`);
}
function newestIso(dates) {
  let best = null;
  for (const d of dates || []) {
    const ms = typeof d === "number" ? d : Date.parse(d || "");
    if (!Number.isNaN(ms) && (best === null || ms > best)) best = ms;
  }
  return best === null ? null : new Date(best).toISOString();
}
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

// Keyword match on word boundaries (v2.8): plain substring matching
// made the watchlist keyword "bank" match "bankruptcy" (and
// "government"/"healthcare" match inside longer words), raising RSS
// severity and HIBP/ransomware watchlist inclusion on a word the
// source never used. A keyword now matches as a whole word, allowing
// a plural s/es ("banks", "telecoms") but never inside a longer word
// — same rule as the app's WatchlistStore.matchesText.
function keywordMatches(text, keyword) {
  const clean = String(keyword || "").trim();
  if (!clean) return false;
  const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `(?<![A-Za-z0-9])${escaped}(?:s|es)?(?![A-Za-z0-9])`, "i"
  ).test(text || "");
}
function matchesKeywords(text, keywords) {
  if (!keywords || keywords.length === 0) return true;
  return keywords.some((kw) => keywordMatches(text, kw));
}
// Severity-raising keyword hit (v2.9): unlike matchesKeywords (whose
// empty-keywords = match-all is inclusion semantics), an empty
// watchlist must never raise severity.
function keywordHit(text, keywords) {
  return Boolean(keywords && keywords.length > 0 &&
    matchesKeywords(text, keywords));
}
let watchlistKeywords = []; // set in main(), used by stored repairs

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
// Decode HTML entities (v2.4): RSS titles arrived with raw numeric
// entities ("VodafoneZiggo&#8217;s vendor") because only a few named
// entities were handled, and the stored record then kept the raw text
// forever. Tags are stripped BEFORE decoding so an encoded "&lt;tag&gt;"
// stays literal text instead of being eaten as markup, and &amp; is
// decoded last so "&amp;#8217;" stays the literal "&#8217;".
function decodeHtml(text) {
  const codePoint = (n) =>
    Number.isInteger(n) && n >= 32 && n <= 0x10ffff &&
    !(n >= 0xd800 && n <= 0xdfff)
      ? String.fromCodePoint(n)
      : " ";
  return String(text || "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#[xX]([0-9a-fA-F]+);/g, (_, h) => codePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => codePoint(parseInt(d, 10)))
    .replace(/&nbsp;/gi, " ")
    .replace(/&rsquo;/gi, "\u2019").replace(/&lsquo;/gi, "\u2018")
    .replace(/&rdquo;/gi, "\u201D").replace(/&ldquo;/gi, "\u201C")
    .replace(/&hellip;/gi, "\u2026")
    .replace(/&mdash;/gi, "\u2014").replace(/&ndash;/gi, "\u2013")
    .replace(/&quot;/gi, '"').replace(/&apos;/gi, "'")
    .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&")
    .replace(/\s+/g, " ").trim();
}

// Jurisdiction stated in the headline itself (v2.4). DataBreaches.net
// prefixes headlines with the jurisdiction: "OH: City of Moraine ..."
// (US state), "KR: Wonju ...", "UK: Alconbury ..." (country). Those
// records were stored as country "Unknown", so a US filing was hidden
// by the app's USA Only filter. Only the explicit "XX:" prefix is read
// — a place name in prose is never guessed. US state codes win over
// country codes (CA = California, IN = Indiana, DE = Delaware),
// matching the source's convention; UK maps to the ISO code GB.
const US_STATE_CODES = new Set((
  "AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI " +
  "MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA PR RI SC SD TN TX UT " +
  "VT VA WA WV WI WY"
).split(" "));
const PREFIX_COUNTRY_CODES = {
  UK: "GB", GB: "GB", KR: "KR", JP: "JP", AU: "AU", NZ: "NZ", FR: "FR",
  ES: "ES", IT: "IT", NL: "NL", BE: "BE", CH: "CH", AT: "AT", SE: "SE",
  NO: "NO", DK: "DK", FI: "FI", IE: "IE", PL: "PL", CZ: "CZ", HU: "HU",
  RO: "RO", BG: "BG", GR: "GR", PT: "PT", BR: "BR", MX: "MX", AR: "AR",
  CL: "CL", CO: "CO", PE: "PE", ZA: "ZA", NG: "NG", KE: "KE", EG: "EG",
  SA: "SA", AE: "AE", IL: "IL", TR: "TR", RU: "RU", UA: "UA", CN: "CN",
  HK: "HK", TW: "TW", SG: "SG", MY: "MY", TH: "TH", VN: "VN", PH: "PH",
  PK: "PK", BD: "BD", LK: "LK", NP: "NP",
};
function titleJurisdiction(title) {
  const t = String(title || "").trim();
  if (/^U\.S\.:\s/.test(t)) return { country: "US", us_state: "Nationwide" };
  const m = t.match(/^([A-Z]{2}):\s/);
  if (!m) {
    // v3.0: two deterministic prose additions, only when there is no
    // explicit prefix. "U.S." spelled with periods in the headline is
    // the source stating the country (state not stated, never
    // "Nationwide"); a named Canadian province likewise states
    // Canada. Adjectives/prose places (Spanish, Dutch, Swiss) are
    // still never guessed and stay Unknown.
    if (/\bU\.S\./.test(t)) return { country: "US", us_state: "" };
    if (/\b(Alberta|Ontario|Quebec|British Columbia|Manitoba|Saskatchewan|New Brunswick|Nova Scotia)\b/.test(t)) {
      return { country: "CA", us_state: "" };
    }
    return null;
  }
  if (m[1] === "US") return { country: "US", us_state: "Nationwide" };
  if (US_STATE_CODES.has(m[1])) return { country: "US", us_state: m[1] };
  const country = PREFIX_COUNTRY_CODES[m[1]];
  return country ? { country, us_state: "" } : null;
}
// Map official filing wording to clean exposed-data category labels.
// Labels only; actual personal values are never fetched or stored.
function usDataCategories(rawTypes) {
  const cats = [];
  const add = (c) => { if (!cats.includes(c)) cats.push(c); };
  for (const raw of rawTypes || []) {
    const t = String(raw).toLowerCase();
    if (/credit|debit|card/.test(t)) add("Payment Card / Financial");
    // v2.6: Texas AG's "Financial Information (e.g. account number,
    // payment card number...)" is split on its inner comma, leaving a
    // fragment label "Financial Information (e.g. account number" that
    // was stored and shown verbatim. Map any financial/account-number
    // wording to the clean category; the v2.6 refresh then repairs
    // already-stored Texas records on the next feed run.
    else if (/bank|financial|account number/.test(t)) add("Payment Card / Financial");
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

// Canonical data-type taxonomy (v3.0): until v2.9 the feed carried
// three label dialects at once — Texas/HHS canonical labels, raw
// HIBP DataClasses ("Email addresses", "Passwords") and invented RSS
// labels ("Data Breach Report") — so app KPIs matched friendly-label
// substrings and "Partial credit card data" / "Health insurance
// information" were overstated. One canonical set now: exact-label
// matching (case-insensitive), never substring, so the partial and
// insurance labels pass through untouched. Invented labels are
// dropped; an unknown real class (Appointments, Support tickets)
// passes through as the source stated it — neither invented nor
// dropped. Idempotent: canonical input returns unchanged, which the
// second-run idempotence check relies on.
const CANONICAL_PASSTHROUGH = {
  "payment card / financial": "Payment Card / Financial",
  "ssn / identity": "SSN / Identity",
  "driver's license / government id": "Driver's License / Government ID",
  "medical / hipaa": "Medical / HIPAA",
  "credentials": "Credentials",
  "date of birth": "Date of Birth",
  "addresses": "Addresses",
  "phone numbers": "Phone Numbers",
  "email addresses": "Email Addresses",
  "names": "Names",
  "other personal information": "Other personal information",
  "vulnerability (cisa kev)": "Vulnerability (CISA KEV)",
  "partial credit card data": "Partial credit card data",
  "health insurance information": "Health insurance information",
};
const CANONICAL_MAP = {
  "email addresses": "Email Addresses",
  "phone numbers": "Phone Numbers",
  "physical addresses": "Addresses",
  "addresses": "Addresses",
  "dates of birth": "Date of Birth",
  "date of birth": "Date of Birth",
  "passwords": "Credentials",
  "usernames": "Credentials",
  "credit cards": "Payment Card / Financial",
  "debit cards": "Payment Card / Financial",
  "social security numbers": "SSN / Identity",
  "driver's licenses": "Driver's License / Government ID",
  "government issued ids": "Driver's License / Government ID",
  "passport numbers": "Driver's License / Government ID",
  "medical records": "Medical / HIPAA",
  "health records": "Medical / HIPAA",
  "names": "Names",
  "other": "Other personal information",
};
const INVENTED_LABELS = new Set([
  "ransomware", "data breach report", "exposed data report",
]);
function canonicalDataTypes(labels) {
  const out = [];
  for (const raw of labels || []) {
    const clean = decodeHtml(String(raw || "")).trim();
    if (!clean) continue;
    const lower = clean.toLowerCase();
    if (INVENTED_LABELS.has(lower)) continue;
    // Canonical casing wins over whatever casing arrived.
    const mapped = CANONICAL_PASSTHROUGH[lower] ||
      CANONICAL_MAP[lower] || clean;
    if (!out.includes(mapped)) out.push(mapped);
  }
  return out;
}

// Entity slug for incident grouping (v3.0): the same breach filed
// with two official sources (Texas AG + California AG) is two
// notices of one incident. incident_key groups them without merging
// records — each official notice keeps its own exact link. Legal
// suffixes are stripped so "Acme, Inc." and "ACME LLC" group; a
// suffix is only stripped while at least one word remains.
const ENTITY_SUFFIXES = new Set([
  "llc", "inc", "incorporated", "company", "corporation", "corp",
  "ltd", "limited", "plc", "gmbh", "holdings",
]);
function entitySlug(name) {
  let words = String(name || "").toLowerCase()
    .replace(/&/g, " and ")
    .replace(/[^a-z0-9 ]/g, " ")
    .split(/\s+/).filter(Boolean);
  while (words.length > 1 && ENTITY_SUFFIXES.has(words[words.length - 1])) {
    words = words.slice(0, -1);
  }
  return words.join("-");
}
function incidentKey(a) {
  if (!a) return "";
  const title = String(a.title || "");
  switch (a.source) {
    case "Texas Attorney General":
    case "California Attorney General":
    case "HHS OCR HIPAA Breach Portal":
      return entitySlug(title);
    case "Have I Been Pwned":
      return entitySlug(title.replace(/\s*\(\d[\d,]* accounts\)\s*$/i, ""));
    case "Ransomware.live":
      return entitySlug(title.split("—")[0]);
    default:
      // RSS/CISA/crt.sh/Maine: the entity is not certain (a Maine
      // title may be truncated), so no grouping is claimed.
      return "";
  }
}

// Stable per-notice identity (v3.0): record ids include dates
// (Texas PublishedDate, HHS submission), so an amended filing whose
// date is corrected arrived as a brand-new id — a duplicate alert
// and a repeat notification for the same official notice. noticeKey
// is the source's own notice identity (Texas BR number, California
// notice path, HIBP anchor name, CISA CVE, HHS entity+state+
// submission date, article/filing URL, ransomware victim+group) and
// lets refresh/dedup recognise the same notice under a new id while
// the stored id (and the app's seen-state) stays put. A half key is
// worse than none: when the identifying part is missing the key is
// "" and the old title+date dedup applies. Note: if an HHS
// submission date itself is corrected the key changes and a new
// record can appear — the date is part of the notice identity, an
// accepted limit. Source prefix prevents cross-source collisions.
function noticeKey(a) {
  if (!a) return "";
  const url = String(a.url || "");
  const title = String(a.title || "");
  switch (a.source) {
    case "Texas Attorney General": {
      const m = url.match(/#(BR-\d+)\b/i) ||
        String(a.summary || "").match(/\b(BR-\d+)\b/i);
      return m ? `tx:${m[1].toUpperCase()}` : "";
    }
    case "California Attorney General": {
      try {
        const path = new URL(url).pathname;
        return path && path !== "/" ? `ca:${path}` : "";
      } catch { return ""; }
    }
    case "Have I Been Pwned": {
      const name = hibpNameFromUrl(url);
      return name ? `hibp:${name}` : "";
    }
    case "CISA KEV": {
      const m = title.match(/CVE-\d{4}-\d+/i) || url.match(/CVE-\d{4}-\d+/i);
      return m ? `cisa:${m[0].toUpperCase()}` : "";
    }
    case "HHS OCR HIPAA Breach Portal": {
      const m = String(a.summary || "")
        .match(/Breach submission date:\s*(\d{1,2}\/\d{1,2}\/\d{4})/i);
      if (!m || !title.trim()) return "";
      return `hhs:${entitySlug(title)}|${String(a.us_state || "").toUpperCase()}|${m[1]}`;
    }
    case "BleepingComputer":
    case "DataBreaches.net":
      return url ? `rss:${url.toLowerCase()}` : "";
    case "Maine Attorney General":
      return url ? `me:${url.toLowerCase()}` : "";
    case "Ransomware.live": {
      const parts = title.split("—").map((p) => entitySlug(p));
      return parts.length >= 2 && parts[0] && parts[1]
        ? `rw:${parts[0]}|${parts[1]}` : "";
    }
    default:
      return "";
  }
}

function normalizedTitle(t) {
  return String(t || "").toLowerCase()
    .replace(/[^a-z0-9 ]/g, "").replace(/\s+/g, " ").trim();
}
// Dedup (v3.0): notice identity first — the same official notice
// under two ids is one record (newest kept). Without a noticeKey,
// same title+source+published date is one record; the same title on
// a different date is a repeat filing and both stay (until v2.9
// title+source dedup silently dropped repeat filings). The same
// entity from two official sources has different noticeKeys, so
// both notices stay, grouped by incident_key.
function dedupRecords(records) {
  const seen = new Set();
  const kept = [];
  let duplicatesRemoved = 0;
  const sorted = [...(records || [])].sort(
    (x, y) => Date.parse(y.published_at || 0) - Date.parse(x.published_at || 0));
  for (const a of sorted) {
    const nk = noticeKey(a);
    const key = nk
      ? `nk:${nk}`
      : `t:${String(a.source || "").toLowerCase()}|${normalizedTitle(a.title)}|` +
        `${String(a.published_at || "").slice(0, 10)}`;
    if (seen.has(key)) { duplicatesRemoved++; continue; }
    seen.add(key);
    kept.push(a);
  }
  return { records: kept, duplicatesRemoved };
}

// HIBP verification truth (v2.7) + kind truth (v2.9): the breaches
// API states IsVerified / IsFabricated / IsRetired per breach, but
// until v2.6 none of them was read — every HIBP alert was stored
// with verification_tier "Verified" and the app labelled it
// Verified, even though HIBP itself has not verified 42 of its
// 1,062 listed breaches (checked 2026-12-18) and marks 3 as
// fabricated (data that was made up, not a real breach). An
// unverified breach over the 1M threshold, or a fabricated one
// matching a watchlist keyword, would have entered the feed as a
// "Verified" HIGH alert and could be carried into a report pack for
// a bank or authority — the same false-claim class as the v2.5 CISA
// "Known ransomware" bug. Fabricated and retired breaches never
// become alerts (and a stored one is removed once the catalog says
// so), hibp_verified is stored explicitly, and the tier says
// "Unverified (HIBP)" unless HIBP itself verified the breach.
//
// v2.9 reads the catalog's three remaining status flags, which were
// still unread (catalog 2026-12-18: IsSpamList 16, IsMalware 10,
// IsStealerLog 6 of 1,062): a spam list is by HIBP's own definition
// not a breach, so like fabricated/retired it never becomes an
// alert and a stored one is removed. Malware-collected data and
// stealer-log collections are a real credential risk but not a
// breach of the named company, so they alert with hibp_kind
// "malware" / "stealer-log", a plain summary sentence, and severity
// capped at HIGH (CRITICAL is reserved for a verified actual
// breach). The full catalog map also repairs already-stored HIBP
// records of any age each run — count, data classes, title, summary
// and severity, not only verification (until v2.8 a stored record
// past the 30-day cutoff kept its first-seen count/classes forever
// even when HIBP corrected them). A catalog count of 0 or empty
// classes never erases a known stored value. If the fetch fails the
// map stays null and stored records are kept untouched, never
// guessed. Metadata labels and counts only, as always.
let hibpStatusByName = null; // null = catalog not loaded this run
function hibpTier(verified) {
  return verified ? "Verified" : "Unverified (HIBP)";
}
function hibpKind(b) {
  if (b && b.IsStealerLog === true) return "stealer-log";
  if (b && b.IsMalware === true) return "malware";
  return "breach";
}
const HIBP_KIND_SENTENCE = {
  "malware":
    " This is malware-collected data listed by Have I Been Pwned, " +
    "not a breach of the named service.",
  "stealer-log":
    " This is a stealer-log collection listed by Have I Been Pwned " +
    "(credentials stolen from many infected devices), not a breach " +
    "of one company.",
};
// One severity table for HIBP (v2.9): a verified actual breach is
// CRITICAL at 10M+ accounts, or 1M+ with sensitive classes
// (passwords/SSN/card/government ID) — until v2.8 HIBP could never
// be CRITICAL, so a verified 273.9M-account breach sat at HIGH
// below a 100k Texas filing. Unverified, malware and stealer-log
// records are capped at HIGH: what HIBP has not verified, or what
// is not one company's breach, never takes the top rank.
function hibpSeverity({ count, classes, verified, kind, isWatch }) {
  const n = Number(count || 0);
  const sensitive = (classes || []).some((c) =>
    /password|social security|credit card|government issued id/i
      .test(String(c)));
  let severity = n >= 1000000 || isWatch ? "HIGH" : "MEDIUM";
  if (verified && kind === "breach" &&
      (n >= 10000000 || (n >= 1000000 && sensitive))) {
    severity = "CRITICAL";
  }
  return severity;
}
function hibpSummary({ classes, breachDate, verified, kind }) {
  return `Exposed: ${(classes || []).slice(0, 6).join(", ")}. ` +
    `Breach date: ${breachDate || "Unknown"}.` +
    (HIBP_KIND_SENTENCE[kind] || "") +
    (verified ? "" :
      " Have I Been Pwned has not verified this breach; treat it with caution.");
}
function hibpNameFromUrl(url) {
  try {
    return decodeURIComponent(String(url || "").split("#")[1] || "").trim();
  } catch {
    return "";
  }
}
function repairHibpRecord(a, byName, keywords = []) {
  if (!a || a.source !== "Have I Been Pwned" || !byName) return a;
  const name = hibpNameFromUrl(a.url);
  const status = name ? byName.get(name) : undefined;
  if (!status) return a; // not in catalog: keep stored statement as-is
  // Degradation guards (v2.6 refresh rule): a catalog count of 0 or
  // empty class list never erases a known stored value.
  const storedCount = Number(a.affected_count ?? a.affectedCount ?? 0);
  const count = status.pwnCount > 0 ? status.pwnCount : storedCount;
  const classes = status.dataClasses.length > 0
    ? status.dataClasses : (a.data_types || []);
  const isWatch = keywordHit(
    `${a.title || ""} ${a.summary || ""} ${classes.join(" ")}`, keywords);
  return {
    ...a,
    hibp_verified: status.verified,
    hibp_kind: status.kind,
    verification_tier: hibpTier(status.verified),
    affected_count: count,
    data_types: classes,
    title: status.title
      ? `${status.title} (${count.toLocaleString()} accounts)` : a.title,
    summary: hibpSummary({
      classes, breachDate: status.breachDate,
      verified: status.verified, kind: status.kind,
    }),
    severity: hibpSeverity({
      count, classes, verified: status.verified,
      kind: status.kind, isWatch,
    }),
  };
}
function hibpRecordRemoved(a, byName) {
  if (!a || a.source !== "Have I Been Pwned" || !byName) return false;
  const name = hibpNameFromUrl(a.url);
  const status = name ? byName.get(name) : undefined;
  return Boolean(status &&
    (status.fabricated || status.retired || status.spamList));
}

async function checkHibp(watchlist) {
  const items = [];
  try {
    const breaches = await fetchJson("https://haveibeenpwned.com/api/v3/breaches");
    if (!Array.isArray(breaches) || breaches.length === 0) {
      throw zeroYieldError("HIBP catalog");
    }
    hibpStatusByName = new Map(
      breaches
        .filter((b) => b && b.Name)
        .map((b) => [String(b.Name), {
          verified: b.IsVerified === true,
          fabricated: b.IsFabricated === true,
          retired: b.IsRetired === true,
          spamList: b.IsSpamList === true,
          kind: hibpKind(b),
          pwnCount: Number(b.PwnCount || 0),
          dataClasses: Array.isArray(b.DataClasses) ? b.DataClasses : [],
          title: b.Title || "",
          breachDate: b.BreachDate || "",
        }])
    );
    const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
    for (const b of breaches) {
      // Fabricated = HIBP determined the data was made up; retired =
      // HIBP withdrew it; spam list = HIBP says it is not a breach
      // at all. None of them is a real breach alert.
      if (b.IsFabricated === true || b.IsRetired === true ||
          b.IsSpamList === true) continue;
      const addedMs = Date.parse(b.AddedDate || "");
      if (Number.isNaN(addedMs) || addedMs < cutoff) continue;
      const summaryText = `${b.Name} ${b.Title} ${b.Domain} ${b.Description || ""} ${(b.DataClasses || []).join(" ")}`;
      const isWatch = matchesKeywords(summaryText, watchlist.keywords);
      const isMajor = (b.PwnCount || 0) >= 1000000;
      if (!isWatch && !isMajor) continue;
      const verified = b.IsVerified === true;
      const kind = hibpKind(b);
      items.push({
        id: makeId(["hibp", b.Name, b.AddedDate]),
        source: "Have I Been Pwned",
        source_type: "Have I Been Pwned",
        verification_tier: hibpTier(verified),
        hibp_verified: verified,
        hibp_kind: kind,
        severity: hibpSeverity({
          count: b.PwnCount, classes: b.DataClasses,
          verified, kind, isWatch: keywordHit(summaryText, watchlist.keywords),
        }),
        title: `${b.Title} (${Number(b.PwnCount || 0).toLocaleString()} accounts)`,
        summary: hibpSummary({
          classes: b.DataClasses, breachDate: b.BreachDate, verified, kind,
        }),
        // Metadata only: labels and counts, never actual leaked values.
        country: "Unknown",
        data_types: b.DataClasses || [],
        affected_count: Number(b.PwnCount || 0),
        url: `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(b.Name || "")}`,
        published_at: b.AddedDate || new Date().toISOString(),
      });
    }
    healthOk("Have I Been Pwned", items.length, {
      parsed: breaches.length, // catalog size, before cutoff/filters
      newest: newestIso(breaches.map((b) => b.AddedDate)),
    });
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
// Ransomware.live v2 free API: documented rate limit is 1 request per
// minute per endpoint, no auth (PRO needs a key, which the zero-key
// guardrail forbids). v2.0-v2.2 retried after 2s/5s, breaking that
// limit. v2.3: at most one retry, and only after a full 60s (or the
// server's Retry-After when longer, capped at 120s; a longer
// Retry-After means no retry this run). A 404 HTML page means the
// endpoint is blocked/filtered from this network (seen locally while
// the GitHub runner succeeds), so retrying cannot help and is skipped.
// Errors are worded distinctly for source_health: 404-HTML blocked,
// 429 rate-limited, non-JSON, or unexpected shape. Stored records are
// kept on any failure by the caller; nothing is fabricated. Only
// victim/group/date metadata labels are read; post_url still passes
// safeSourceUrl so leak links never reach the feed.
const RANSOMWARE_MIN_INTERVAL_MS = 60000;
function ransomwareRecordValid(v) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const victim = typeof v.victim === "string" ? v.victim.trim() : "";
  const group = [v.group_name, v.group].find(
    (g) => typeof g === "string" && g.trim()
  );
  const date = [v.published, v.discovered, v.attackdate].find(
    (d) => typeof d === "string" && d.trim()
  );
  return Boolean(victim && group && date);
}
async function fetchRansomwareVictims() {
  const url = "https://api.ransomware.live/v2/recentvictims";
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
        signal: AbortSignal.timeout(20000),
      });
      const contentType = (res.headers.get("content-type") || "").toLowerCase();
      const retryAfterSec = Number(res.headers.get("retry-after")) || 0;
      if (!res.ok) {
        let err;
        if (res.status === 429) {
          err = new Error(
            `HTTP 429 rate-limited by ransomware.live (limit 1 req/min)` +
              (retryAfterSec ? `; Retry-After ${retryAfterSec}s` : "") +
              `; stored records kept`
          );
          err.retryWaitMs = Math.max(
            RANSOMWARE_MIN_INTERVAL_MS,
            retryAfterSec * 1000
          );
        } else if (contentType.includes("text/html")) {
          err = new Error(
            `HTTP ${res.status} returned HTML, not JSON: endpoint ` +
              `blocked/filtered from this network; stored records kept`
          );
          err.noRetry = true; // retrying a blocked path cannot help
        } else {
          err = new Error(`HTTP ${res.status} for ${url}; stored records kept`);
          err.retryWaitMs = Math.max(
            RANSOMWARE_MIN_INTERVAL_MS,
            retryAfterSec * 1000
          );
        }
        throw err;
      }
      const text = await res.text();
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        const err = new Error(
          contentType.includes("text/html") || text.trimStart().startsWith("<")
            ? "HTTP 200 returned HTML, not JSON: endpoint blocked/filtered " +
              "from this network; stored records kept"
            : "Response was not valid JSON (shape error); stored records kept"
        );
        err.noRetry = contentType.includes("text/html");
        err.retryWaitMs = RANSOMWARE_MIN_INTERVAL_MS;
        throw err;
      }
      if (!Array.isArray(data)) {
        const err = new Error(
          "Unexpected response shape (JSON but not a list); stored records kept"
        );
        err.retryWaitMs = RANSOMWARE_MIN_INTERVAL_MS;
        throw err;
      }
      const valid = data.filter(ransomwareRecordValid);
      if (data.length > 0 && valid.length === 0) {
        const err = new Error(
          `Unexpected response shape (${data.length} records, none with ` +
            `victim/group/date fields); stored records kept`
        );
        err.retryWaitMs = RANSOMWARE_MIN_INTERVAL_MS;
        throw err;
      }
      if (valid.length < data.length) {
        console.warn(
          `[Ransomware.live] dropped ${data.length - valid.length} ` +
            `record(s) missing victim/group/date fields`
        );
      }
      return valid;
    } catch (err) {
      lastErr = err;
      const waitMs = err.retryWaitMs || RANSOMWARE_MIN_INTERVAL_MS;
      // Never retry inside the 1 req/min window, never retry a
      // blocked-HTML response, and never wait out an excessive
      // Retry-After inside an hourly run.
      if (attempt === 0 && !err.noRetry && waitMs <= 120000) {
        console.warn(
          `[Ransomware.live] attempt 1 failed (${err.message}); ` +
            `one polite retry in ${waitMs}ms (rate limit 1 req/min)`
        );
        await new Promise((r) => setTimeout(r, waitMs));
      } else {
        break;
      }
    }
  }
  throw lastErr;
}

// Sector (v3.2.3, Batch B): only Ransomware.live states a sector
// (its `activity` field), and only in the source's own wording.
// Never guessed from a company name, data types or source: an HHS
// filing never gains "Healthcare" here. Not-stated values
// ("Not Found", "N/A", ...) clean to "" — the app label is
// "Sector not stated". A sector is a metadata label, never a
// link: URL-like values clean to "" (hard line).
const SECTOR_NOT_STATED = new Set([
  "", "not found", "n/a", "na", "unknown", "null", "none", "-",
]);
function cleanSectorValue(raw) {
  const clean = String(raw ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ").trim();
  if (SECTOR_NOT_STATED.has(clean.toLowerCase())) return "";
  if (clean.length > 80) return ""; // label, not a sentence
  if (/https?:|www\.|\.onion|\//i.test(clean)) return "";
  return clean;
}
// Stored backfill: the strict summary pattern only. Any other
// summary text is never read as a sector.
function sectorFromSummary(summary) {
  const m = String(summary || "")
    .match(/^Sector:\s*(.+?)\s*\|\s*Country:/);
  return m ? cleanSectorValue(m[1]) : "";
}

async function checkRansomwareLive(watchlist) {
  const items = [];
  const countries = (watchlist.countries || []).map((c) => c.toUpperCase());
  try {
    const victims = await fetchRansomwareVictims();
    if (!Array.isArray(victims) || victims.length === 0) {
      throw zeroYieldError("Ransomware.live victims list");
    }
    for (const v of victims.slice(0, 100)) {
      const country = (v.country || "").toUpperCase();
      const text = `${v.victim || ""} ${v.activity || ""} ${v.description || ""} ${country}`;
      const countryMatch = countries.length > 0 && countries.includes(country);
      const kwMatch = matchesKeywords(text, watchlist.keywords);
      if (!countryMatch && !kwMatch) continue;
      items.push({
        id: makeId(["ransomware", v.victim || "", v.group_name || "", v.published || ""]),
        source: "Ransomware.live",
        // v2.9: country alone no longer makes a claim HIGH (109 US
        // claims were HIGH and 38 non-US claims MEDIUM for the same
        // unverified claim — a country is not a severity). A claim
        // is MEDIUM, HIGH only on a watchlist keyword match; stored
        // records are repaired the same way in normalizeRecord.
        severity: keywordHit(text, watchlist.keywords) ? "HIGH" : "MEDIUM",
        // API has used both group_name and group; id below keeps the
        // original fields so already-stored alerts keep their identity.
        title: `${v.victim || "Unnamed Org"} — ${v.group_name || v.group || "Unknown"}`,
        summary: `Sector: ${v.activity || "N/A"} | Country: ${country || "N/A"}.`,
        // Additive sector field (v3.2.3): source wording only,
        // "" when the source did not state one. Summary unchanged
        // so older apps/search/watchlist keep working.
        sector: cleanSectorValue(v.activity),
        country: country || "Unknown",
        data_types: [],
        affected_count: 0,
        // post_url often points at a leak site: keep it only when it is a
        // verified public report, otherwise link the public source homepage.
        url: safeSourceUrl(v.post_url || "", "https://www.ransomware.live/"),
        published_at: v.published || v.discovered || v.attackdate || new Date().toISOString(),
      });
    }
    healthOk("Ransomware.live", items.length, {
      parsed: victims.length, // shape-valid victims, before filters
      newest: newestIso(victims.map(
        (v) => v.published || v.discovered || v.attackdate)),
    });
  } catch (err) {
    console.warn("[Ransomware.live] Skipped this run:", err.message);
    healthFail("Ransomware.live", err);
  }
  return items;
}

function parseRssItems(xml) {
  const results = [];
  const itemMatches = xml.match(/<item[\s\S]*?<\/item>/gi) || [];
  for (const block of itemMatches.slice(0, 40)) {
    const extract = (tag) => {
      const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i"));
      if (!m) return "";
      return decodeHtml(m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1"));
    };
    const categories = [...block.matchAll(/<category[^>]*>([\s\S]*?)<\/category>/gi)]
      .map((m) => decodeHtml(m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")))
      .filter(Boolean);
    results.push({
      title: extract("title"), link: extract("link"),
      pubDate: extract("pubDate"), description: extract("description"),
      categories,
    });
  }
  return results;
}

// RSS relevance (v2.2). Until v2.1 an item had to match BOTH a generic
// term AND a watchlist keyword (pakistan/bank/telecom/fintech/
// healthcare/government), which was so narrow that BleepingComputer
// fetched 0 run after run while DataBreaches.net scraped 2 — the feed
// was effectively blind to security-press breach reporting. Now a
// strong breach signal in the headline is enough on its own; the
// watchlist keyword only raises severity. Description-only matches
// need two distinct strong signals (or one plus a watchlist keyword),
// so general malware/product news stays out. Only the public article
// link and metadata labels are stored, never article body data.
const RSS_STRONG_TERMS = [
  /\bdata breach\b/i, /\bbreach(?:ed|es)?\b/i, /\bleak(?:ed|s|ing)?\b/i,
  /\bransomware\b/i, /\bextortion\b/i, /\bexposed\b/i, /\bdata theft\b/i,
  /\bstolen (?:data|records|information|files)\b/i, /\bcompromised\b/i,
  /\bcyberattack\b/i, /\bhacked\b/i, /\bthreat actor/i,
  /\brecords? (?:were |was )?(?:stolen|exposed|leaked)\b/i,
];
const RSS_EXCLUDE_TITLE =
  /^(how to|deals?\b|review\b|best\b)|\b(removal guide|discount|coupon|giveaway|black friday|prime day)\b/i;
function rssStrongHits(text) {
  return RSS_STRONG_TERMS.filter((re) => re.test(text || "")).length;
}
// Non-breach RSS headlines (v3.0): until v2.9 a settlement,
// indictment, sentencing or reporting-law proposal about an old
// breach stayed in the feed capped at MEDIUM — advisory context
// still presented as a breach alert, and 4+ of the 21 live RSS
// records were such non-breaches. They are now excluded outright
// (fresh and stored): a settlement headline that also mentions a
// new leak is still excluded — the leak will carry its own
// headline. "Analysis"/"research report" headlines are excluded
// even when they discuss a real breach; that strictness is
// deliberate (a research piece is not a breach report), do not
// loosen it as a bug fix. The regex reads the title only: a
// follow-up word in the description of a real breach headline
// does not exclude it, and the stored-record filter applies only
// to the two RSS sources, never to an official filing whose title
// contains "Settlement".
const RSS_EXCLUDE_FOLLOWUP =
  /\b(settles?|settlement|indicted|indictment|sentenced|sentencing|arrested|pleads? guilty|pleaded guilty|proposes?|proposal|new (law|rule|regulation|guidance)|(law|bill) (signed|passed|enacted)|analysis|research report|threat landscape|exploitation: from|how .{0,60} works)\b/i;
function rssExcludeTitle(title) {
  return RSS_EXCLUDE_FOLLOWUP.test(title || "");
}
// RSS data-type labels (v3.0): until v2.9 the labels were invented
// from topic keywords — a ransomware headline stored
// data_types ["Ransomware"], a breach headline ["Data Breach
// Report", "Exposed Data Report"] — and the app then listed them
// as exposed data. Now a label is stored only when the article
// text explicitly states that data type, in canonical wording;
// otherwise data_types is empty, which is the truth.
// Stored-record form of the same rule: only the two RSS sources
// are ever removed by headline; an official filing whose title
// contains "Settlement" is untouched.
function isRssNonBreach(a) {
  return Boolean(a) &&
    (a.source === "BleepingComputer" || a.source === "DataBreaches.net") &&
    rssExcludeTitle(a.title);
}
function rssDataTypeLabels(text) {
  const t = String(text || "");
  const labels = [];
  const add = (c) => { if (!labels.includes(c)) labels.push(c); };
  if (/\b(credit|debit|bank|payment|gift) cards?\b|\bcard (numbers?|data|details)\b/i.test(t)) {
    add("Payment Card / Financial");
  }
  if (/\bsocial security( numbers?)?\b|\bssn\b/i.test(t)) add("SSN / Identity");
  if (/\bpasswords?\b/i.test(t)) add("Credentials");
  if (/\bpassport numbers?\b|\bdriver'?s licen[cs]es?\b/i.test(t)) {
    add("Driver's License / Government ID");
  }
  if (/\bmedical records?\b|\bhealth (records?|data|information)\b/i.test(t)) {
    add("Medical / HIPAA");
  }
  // Names/email only with an explicit leak/exposure statement, in
  // either order — a bare mention of email addresses in an article
  // is not a statement that they were exposed.
  const emailLeak =
    /\b(names? and email addresses|email addresses)\b[^.]{0,60}\b(leaked|exposed|stolen|breached)\b/i.test(t) ||
    /\b(leaked|exposed|stolen|breached)\b[^.]{0,60}\b(names? and email addresses|email addresses)\b/i.test(t);
  if (emailLeak) {
    if (/\bnames? and email addresses\b/i.test(t)) add("Names");
    add("Email Addresses");
  }
  return labels;
}
// RSS summary trim (v3.0): a raw 220-char slice cut words in half
// and kept the feed's trailing "[...]" marker. Trim to a sentence
// boundary when one is late enough, else to the last whole word
// plus an ellipsis; short summaries pass through unchanged.
function rssSummary(description) {
  let text = String(description || "").replace(/\s+/g, " ").trim()
    .replace(/\s*\[\.\.\.\]\s*$|\s*\[…\]\s*$/, "").trim();
  if (text.length <= 220) return text;
  const window = text.slice(0, 220);
  const sentence = window.lastIndexOf(". ");
  if (sentence > 120) return window.slice(0, sentence + 1);
  const space = window.lastIndexOf(" ");
  return (space > 0 ? window.slice(0, space) : window) + "…";
}

async function checkRssFeeds(watchlist) {
  const items = [];
  for (const feed of watchlist.rss_feeds || []) {
    const before = items.length;
    try {
      const xml = await fetchTextRetry(feed.url,
        "application/rss+xml, application/xml, text/xml");
      const entries = parseRssItems(xml);
      if (entries.length === 0) throw zeroYieldError(`${feed.name} RSS feed`);
      const seenLinks = new Set();
      let watchlistHits = 0;
      for (const entry of entries) {
        if (!entry.title || RSS_EXCLUDE_TITLE.test(entry.title)) continue;
        if (rssExcludeTitle(entry.title)) continue;
        const linkKey = (entry.link || entry.title).toLowerCase();
        if (seenLinks.has(linkKey)) continue;
        const text = `${entry.title} ${entry.description} ${entry.categories.join(" ")}`;
        const isWatch = matchesKeywords(text, watchlist.keywords);
        const titleHits = rssStrongHits(entry.title);
        const bodyHits = rssStrongHits(`${entry.description} ${entry.categories.join(" ")}`);
        const relevant = titleHits >= 1 || bodyHits >= 2 || (bodyHits >= 1 && isWatch);
        if (!relevant) continue;
        seenLinks.add(linkKey);
        if (isWatch) watchlistHits++;
        const highSignal = isWatch ||
          /ransomware|data breach|leak/i.test(entry.title);
        items.push({
          id: makeId(["rss", feed.name, entry.link || entry.title]),
          source: feed.name,
          severity: highSignal ? "HIGH" : "MEDIUM",
          title: entry.title,
          summary: rssSummary(entry.description),
          country: "Unknown",
          data_types: rssDataTypeLabels(text),
          affected_count: 0,
          // Public reporting link only; safeSourceUrl drops anything
          // that is not an allow-listed public host.
          url: safeSourceUrl(entry.link || "", safeSourceUrl(feed.url, "")),
          published_at: entry.pubDate ? new Date(entry.pubDate).toISOString() : new Date().toISOString(),
        });
        if (items.length - before >= 12) break;
      }
      console.log(`[RSS:${feed.name}] raw ${entries.length}, relevant ` +
        `${items.length - before}, watchlist matches ${watchlistHits}`);
      healthOk(feed.name, items.length - before, {
        parsed: entries.length, // <item> count, before relevance
        newest: newestIso(entries.map((e) => e.pubDate)),
      });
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
  let parsedCerts = 0;
  const certDates = [];
  for (const domain of domains) {
    try {
      const certs = await fetchJson(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`);
      if (Array.isArray(certs)) {
        parsedCerts += certs.length;
        for (const c of certs) certDates.push(c.entry_timestamp);
      }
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
  else healthOk("crt.sh SSL Monitor", items.length, {
    parsed: parsedCerts, newest: newestIso(certDates),
  });
  return items;
}

// ---- Official US public feeds (v1.6 USA Breach Intelligence) ----
// Public official sources only, metadata labels and counts only. Actual
// personal data values are never fetched, stored or shown.

// CISA ransomware-use flag (v2.5 bug fix): the KEV field
// knownRansomwareCampaignUse is exactly "Known" or "Unknown". Until
// v2.4 it was tested with /known/i, which also matches "UnKNOWN" — so
// every stored CISA alert was marked CRITICAL and its summary falsely
// claimed "Known ransomware campaign use" (26 of 26 in the live feed;
// CISA itself states Known for only a small minority). That false
// claim could be shared in a report pack to a bank or agency. Now the
// value must be exactly "Known", the boolean is stored explicitly as
// ransomware_known, and already-stored CISA records are repaired from
// the full catalog each run (see repairCisaRecord). If the catalog
// fetch fails, stored records are kept untouched and repaired on the
// next successful run — never guessed.
const CISA_KNOWN_SENTENCE = " Known ransomware campaign use.";
let cisaRansomwareByCve = null; // null = catalog not loaded this run
function cisaRansomwareKnown(value) {
  return String(value || "").trim().toLowerCase() === "known";
}
// v3.1: structured CISA fields. Until v3.0 the due date lived only
// in summary text and requiredAction/vendor/product were thrown
// away, so the app could not badge overdue entries, sort by due
// date or collapse same-product CVE clusters. Fields are additive
// and CISA-only; a malformed/blank catalog value leaves the field
// absent (never guessed), and the summary due sentence is rewritten
// from the same structured value so the two can never disagree
// (validate-feed fails the feed if they do). Due date never changes
// severity: overdue stays HIGH unless CISA itself states known
// ransomware campaign use (v2.5 rule).
function validIsoDate(value) {
  const text = String(value || "").trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) return "";
  const d = new Date(`${text}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) &&
    d.toISOString().slice(0, 10) === text ? text : "";
}
function trimCatalogText(value, max = 1000) {
  const text = String(value || "").replace(/\s+/g, " ").trim();
  if (!text) return "";
  if (text.length <= max) return text;
  const cut = text.slice(0, max - 1);
  const space = cut.lastIndexOf(" ");
  return (space > max / 2 ? cut.slice(0, space) : cut) + "…";
}
function cisaFieldsFromCatalog(v) {
  const fields = {};
  const due = validIsoDate(v && v.dueDate);
  if (due) fields.cisa_due_date = due;
  const action = trimCatalogText(v && v.requiredAction);
  if (action) fields.cisa_required_action = action;
  const vendor = trimCatalogText(v && v.vendorProject, 200);
  if (vendor) fields.cisa_vendor = vendor;
  const product = trimCatalogText(v && v.product, 200);
  if (product) fields.cisa_product = product;
  return fields;
}
function cisaSummaryWithDue(summary, dueDate) {
  const clean = String(summary || "")
    .replace(/\s*CISA due date:\s*[^.]*\./gi, "")
    .replace(/\s*Known ransomware campaign use\./g, "")
    .trim();
  return `${clean} CISA due date: ${dueDate || "Unknown"}.`;
}
function repairCisaRecord(a, byCve) {
  if (!a || a.source !== "CISA KEV" || !byCve) return a;
  const cve = ((String(a.title || "").match(/CVE-\d{4}-\d+/i) ||
    String(a.url || "").match(/CVE-\d{4}-\d+/i) || [])[0] || "").toUpperCase();
  const entry = cve ? byCve.get(cve) : undefined;
  // Map values are catalog entries (v3.1); tolerate the old boolean
  // shape so a stale caller cannot crash the repair.
  const known = entry === true ||
    (entry && typeof entry === "object" &&
      cisaRansomwareKnown(entry.knownRansomwareCampaignUse));
  const out = { ...a };
  if (!out.cisa_due_date) {
    // Backfill from the summary sentence the catalog itself
    // supplied in an earlier run (same stated value, structured
    // shape) so a catalog outage cannot strand the feed.
    const fromSummary = validIsoDate(
      (String(a.summary || "").match(/CISA due date:\s*(\d{4}-\d{2}-\d{2})/) || [])[1]);
    if (fromSummary) out.cisa_due_date = fromSummary;
  }
  if (entry && typeof entry === "object") {
    // Backfill/refresh structured fields from the full catalog.
    // A field the catalog no longer states keeps its stored value
    // rather than being erased on a partial catalog row.
    Object.assign(out, cisaFieldsFromCatalog(entry));
  }
  // No catalog entry this run (fetch failed / CVE absent): keep
  // the stored ransomware statement instead of guessing false.
  const effectiveKnown = entry !== undefined ? known
    : (byCve.size === 0 ? a.ransomware_known === true : false);
  let summary = cisaSummaryWithDue(a.summary, out.cisa_due_date);
  if (effectiveKnown) summary += CISA_KNOWN_SENTENCE;
  out.summary = summary;
  out.severity = effectiveKnown ? "CRITICAL" : "HIGH";
  out.ransomware_known = effectiveKnown;
  return out;
}

async function checkCisaKev() {
  const items = [];
  try {
    const feed = await fetchJsonRetry(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    );
    if (!Array.isArray(feed.vulnerabilities) || feed.vulnerabilities.length === 0) {
      throw zeroYieldError("CISA KEV catalog");
    }
    // Full catalog lookup so stored CISA records of any age can be
    // repaired in normalizeRecord, not only this run's recent slice.
    cisaRansomwareByCve = new Map(
      feed.vulnerabilities
        .filter((v) => v && v.cveID)
        .map((v) => [String(v.cveID).toUpperCase(), v])
    );
    const cutoff = Date.now() - 45 * 24 * 60 * 60 * 1000;
    const recent = feed.vulnerabilities
      .filter((v) => Date.parse(v.dateAdded || "") >= cutoff)
      .sort((a, b) => Date.parse(b.dateAdded) - Date.parse(a.dateAdded))
      .slice(0, 40);
    for (const v of recent) {
      const ransomware = cisaRansomwareKnown(v.knownRansomwareCampaignUse);
      items.push({
        id: makeId(["cisa-kev", v.cveID || "", v.dateAdded || ""]),
        source: "CISA KEV",
        source_type: "CISA KEV",
        verification_tier: "CISA KEV",
        severity: ransomware ? "CRITICAL" : "HIGH",
        ransomware_known: ransomware,
        ...cisaFieldsFromCatalog(v),
        title: `${v.vendorProject || ""} ${v.product || ""} — ${v.cveID || ""}`.trim(),
        summary: cisaSummaryWithDue(
          `${v.vulnerabilityName || ""}. ${(v.shortDescription || "").slice(0, 260)}`,
          validIsoDate(v.dueDate)) +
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
    healthOk("CISA KEV", items.length, {
      parsed: feed.vulnerabilities.length, // full catalog size
      newest: newestIso(feed.vulnerabilities.map((v) => v.dateAdded)),
    });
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
    let parsedRows = 0; // filing rows parsed, before the cutoff
    const reportedDates = [];
    for (const row of rows) {
      const link = row.match(/href="(https:\/\/oag\.ca\.gov\/ecrime\/databreach\/reports\/[^"]+)"/i);
      const org = row.match(/views-field-field-sb24-org-name[^>]*>\s*<a[^>]*>([\s\S]*?)<\/a>/i);
      if (!link || !org) continue;
      parsedRows++;
      const dates = [...row.matchAll(/(\d{2}\/\d{2}\/\d{4})/g)].map((m) => m[1]);
      const reported = dates.length ? usDateToIso(dates[dates.length - 1]) : null;
      if (reported) reportedDates.push(reported);
      if (!reported || Date.parse(reported) < cutoff) continue;
      if (items.length >= 40) continue;
      const breachDates = dates.slice(0, -1).join(", ");
      const caBreachDates = dates.slice(0, -1)
        .map((d) => (usDateToIso(d) || "").slice(0, 10))
        .filter(Boolean);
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
        ...(caBreachDates.length ? { ca_breach_dates: caBreachDates } : {}),
        url: link[1],
        published_at: reported,
      });
    }
    if (parsedRows === 0) throw zeroYieldError("California AG filing list");
    healthOk("California Attorney General", items.length, {
      parsed: parsedRows, newest: newestIso(reportedDates),
    });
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
    if (records.length === 0) throw zeroYieldError("Texas AG filing list");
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
    healthOk("Texas Attorney General", items.length, {
      parsed: records.length, // all filings returned, before cutoff
      newest: newestIso(records.map((r) =>
        Number(r.Published_at_AG_website_Date__c) ||
        Date.parse(r.Published_at_AG_website_Date__c || ""))),
    });
    console.log(`[Texas AG] ${items.length} recent filings`);
  } catch (err) {
    console.warn("[Texas AG] Skipped:", err.message);
    healthFail("Texas Attorney General", err);
  }
  return items;
}

async function checkMaineAg() {
  const items = [];
  const LIST_URL =
    "https://www.maine.gov/agviewer/content/ag/985235c7-cb95-4be2-8792-a1252b4f8318/list.html";
  // Maine AG took its public breach database offline after fake
  // submissions; its official Data Security Breaches page still says
  // "The public-facing database will remain offline until then"
  // (verified 2026-12-18: the list URL redirects browsers to that
  // notice page and answers HTTP 403 to this monitor's honest
  // User-Agent). Until v2.3 that 403 was recorded as a source ERROR
  // with no successful run ever, so the app showed a permanent red
  // STALE warning and sent a stale-source notification for a source
  // that is offline by the AG's own decision — a false alarm that
  // trains the user to ignore real ones. Now: one polite probe per
  // hourly run (no retry storm, no browser-UA spoofing); HTTP 403/404
  // or the offline notice page records status "offline" with the
  // reason; a returned filing table is parsed as before, so the
  // source auto-resumes the hour it comes back. Network/5xx failures
  // stay honest errors. Records are never fabricated.
  const offline = (reason) => {
    console.warn(`[Maine AG] Public database offline, skipped (${reason})`);
    healthRecord("Maine Attorney General", "offline", 0,
      "Official public breach database is offline (Maine AG notice). " +
      "Checked hourly; auto-resumes when it returns.");
    return items;
  };
  try {
    const res = await fetch(LIST_URL, {
      headers: { "User-Agent": USER_AGENT, Accept: "text/html" },
      signal: AbortSignal.timeout(20000),
    });
    if (res.status === 403 || res.status === 404) {
      return offline(`portal HTTP ${res.status}`);
    }
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${LIST_URL}`);
    const html = await res.text();
    if (/database will remain offline|public-facing database/i.test(html) ||
        !/<tr/i.test(html)) {
      return offline("offline notice page");
    }
    const cutoff = Date.now() - 60 * 24 * 60 * 60 * 1000;
    const rows = html.match(/<tr[^>]*>[\s\S]*?<\/tr>/gi) || [];
    let filingRows = 0;
    const reportedDates = [];
    for (const row of rows) {
      const link = row.match(/href="([^"]+\.html)"/i);
      const text = decodeHtml(row);
      const dateMatch = text.match(/(\d{1,2}\/\d{1,2}\/\d{4})/);
      if (!link || !dateMatch) continue;
      filingRows++;
      const reported = usDateToIso(dateMatch[1]);
      if (reported) reportedDates.push(reported);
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
        url: safeSourceUrl(url, "https://www.maine.gov/ag/consumer-protection/data-security-breaches"),
        published_at: reported,
      });
      if (items.length >= 40) break;
    }
    // A table came back but no filing row parsed: the layout
    // changed (v2.9 zero-yield), which is an error to alarm on,
    // not the known-offline state.
    if (filingRows === 0) throw zeroYieldError("Maine AG filing table");
    healthOk("Maine Attorney General", items.length, {
      parsed: filingRows, newest: newestIso(reportedDates),
    });
    console.log(`[Maine AG] ${items.length} recent filings`);
  } catch (err) {
    console.warn("[Maine AG] Skipped (portal unreachable):", err.message);
    healthFail("Maine Attorney General", err);
  }
  return items;
}

async function checkHhsOcr() {
  // HHS OCR HIPAA Breach Portal (v1.9, hardened v2.2): breaches of
  // unsecured PHI affecting 500+ individuals, posted by the US
  // Department of Health and Human Services as required by the HITECH
  // Act. The portal is a session-based JSF app with no plain
  // structured GET: load the frontpage (keeps the session cookie),
  // submit "View HIPAA Breach Reports" with its ViewState, then read
  // the results table the portal itself renders (newest first).
  // Metadata labels and counts only: entity name, state, entity
  // type, individuals affected, submission date, breach type and
  // location labels. No personal data values exist in this table and
  // none are fetched. The portal has no per-record public page, so
  // the official listing URL is used and labelled homepage/listing,
  // never exact.
  //
  // v2.2 hardening, after a run failed with "report table not found"
  // (stored records were kept, but the source would have gone stale):
  //  - every attempt starts from a FRESH session (new frontpage GET,
  //    new cookies/ViewState) instead of re-POSTing a consumed
  //    ViewState through the generic retry helper;
  //  - all hidden form fields from the frontpage are submitted, not
  //    just the ViewState, so a newly added JSF field cannot break
  //    the post;
  //  - two command-link parameter candidates are tried across
  //    attempts: the jsfcljs {'id':'id'} pair and the anchor's own
  //    component id;
  //  - if the POST bounces back to the frontpage (session expired
  //    mid-flow), the session is re-initialised from that response
  //    (merged cookies + fresh ViewState) and posted once more;
  //  - the results table is found by its header labels and columns
  //    are mapped by header text, with the old fixed layout only as
  //    a fallback, so a renamed table id or reordered column does
  //    not stale the source;
  //  - failures carry short stage diagnostics (which step, page
  //    markers, length) into source health — never page content.
  // Diagnosis (same day): the JSF post intermittently lands on the
  // "File a HIPAA Breach" wizard (breach_report_hip.jsf is where the
  // correct post redirects; the wizard is wizard_breach_hip.jsf) —
  // the portal cluster appears to lose the session between the
  // frontpage GET and the POST. A direct GET of the portal's own
  // public report page, breach_report_hip.jsf, renders the same
  // table reliably, so each attempt tries that first and keeps the
  // full JSF flow as fallback if the direct page ever changes.
  // Polite throughout: 30s timeout, 4 attempts max, 2s/5s/10s
  // backoff, clear user-agent. Any persistent failure returns [] and
  // the caller keeps previously stored records; nothing is
  // fabricated.
  const portalUrl = "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf";
  const reportUrl = "https://ocrportal.hhs.gov/ocr/breach/breach_report_hip.jsf";
  const diagnostics = [];

  const mergeCookies = (existing, res) => {
    const jar = new Map();
    for (const part of String(existing || "").split(";")) {
      const eq = part.indexOf("=");
      if (eq > 0) jar.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
    }
    const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const c of setCookies) {
      const first = c.split(";")[0];
      const eq = first.indexOf("=");
      if (eq > 0) jar.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
    }
    return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  };

  const hhsFetch = async (url, options = {}) => {
    const res = await fetch(url, {
      ...options,
      headers: { "User-Agent": USER_AGENT, ...(options.headers || {}) },
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
    return res;
  };

  // Parse the JSF form: ViewState (either attribute order), every
  // hidden input, and the "View HIPAA Breach Reports" command-link
  // parameter candidates.
  const parseHhsForm = (html) => {
    const hidden = {};
    for (const m of html.matchAll(/<input[^>]*type="hidden"[^>]*>/gi)) {
      const name = (m[0].match(/name="([^"]+)"/i) || [])[1];
      const value = (m[0].match(/value="([^"]*)"/i) || [])[1];
      if (name) hidden[name] = value || "";
    }
    const viewState = hidden["javax.faces.ViewState"] ||
      (html.match(/name="javax\.faces\.ViewState"[^>]*value="([^"]*)"/) || [])[1] ||
      (html.match(/value="([^"]*)"[^>]*name="javax\.faces\.ViewState"/) || [])[1];
    const candidates = [];
    const labelAt = html.indexOf("View HIPAA Breach Reports");
    if (labelAt >= 0) {
      const before = html.slice(Math.max(0, labelAt - 900), labelAt);
      const jsf = [...before.matchAll(/\{'([^']+)':'([^']+)'\}/g)].pop();
      if (jsf) candidates.push([jsf[1], jsf[2]]);
      const anchorId = [...before.matchAll(/<a[^>]*\bid="([^"]+)"/gi)].pop();
      if (anchorId && !candidates.some(([k]) => k === anchorId[1])) {
        candidates.push([anchorId[1], anchorId[1]]);
      }
    }
    return { viewState, hidden, candidates };
  };

  // Find the results table by header labels (any table id), map
  // columns by header text, fall back to the v1.9 fixed layout.
  // Returns { rows, rawRowCount } or null when no such table exists.
  const parseHhsTable = (html) => {
    const tables = html.match(/<table[^>]*>[\s\S]*?<\/table>/gi) || [];
    const table = tables.find((t) =>
      /covered entity/i.test(t) && /individuals affected/i.test(t)) ||
      tables.find((t) => /reportResultTable/i.test(t));
    if (!table) return null;
    const headers = [...table.matchAll(/<th[^>]*>([\s\S]*?)<\/th>/gi)]
      .map((m) => decodeHtml(m[1]).toLowerCase());
    const col = (re, fallback) => {
      const i = headers.findIndex((h) => re.test(h));
      return i >= 0 ? i : fallback;
    };
    // Fixed-layout fallbacks include the leading expand column.
    const idx = {
      name: col(/covered entity/, 1),
      state: col(/^state/, 2),
      entityType: col(/entity type/, 3),
      affected: col(/individuals affected/, 4),
      submitted: col(/submission date|date.*submission/, 5),
      breachType: col(/type of breach/, 6),
      location: col(/location/, 7),
      baPresent: col(/business associate/, 8),
    };
    const tbody = (table.match(/<tbody[^>]*>([\s\S]*?)<\/tbody>/i) || [])[1] || table;
    const rawRows = tbody.match(/<tr[^>]*>[\s\S]*?<\/tr>/gi) || [];
    const rows = [];
    for (const row of rawRows) {
      const cells = [...row.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)]
        .map((m) => decodeHtml(m[1]));
      if (cells.length < 6) continue;
      const get = (i) => (i >= 0 && i < cells.length ? cells[i] : "");
      const name = get(idx.name);
      if (!name || /covered entity/i.test(name)) continue;
      rows.push({
        name,
        state: get(idx.state),
        entityType: get(idx.entityType),
        affectedRaw: get(idx.affected),
        submitted: get(idx.submitted),
        breachType: get(idx.breachType),
        location: get(idx.location),
        baPresent: get(idx.baPresent),
      });
    }
    return { rows, rawRowCount: rawRows.length };
  };

  const postForm = async (form, candidate, cookies, referer) => {
    const body = new URLSearchParams({
      ocrForm: "ocrForm",
      ...form.hidden,
      [candidate[0]]: candidate[1],
      "javax.faces.ViewState": form.viewState,
    });
    const res = await hhsFetch(referer || portalUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "text/html",
        Referer: referer || portalUrl,
        ...(cookies ? { Cookie: cookies } : {}),
      },
      body: body.toString(),
    });
    return { html: await res.text(), cookies: mergeCookies(cookies, res), url: res.url };
  };

  const itemsFromParsed = (parsed) => {
    if (parsed.rawRowCount > 0 && parsed.rows.length === 0) {
      throw new Error(
        `results table present but no rows parsed (${parsed.rawRowCount} raw rows)`);
    }
    if (parsed.rawRowCount === 0) {
      throw new Error("results table present but empty");
    }
    const cutoff = Date.now() - 60 * 24 * 60 * 60 * 1000;
    const items = [];
    // Newest submission the portal offered, before the cutoff, so
    // health can say how old the newest HHS filing really is.
    const newest = newestIso(parsed.rows.map((r) => usDateToIso(r.submitted)));
    for (const r of parsed.rows) {
      const reported = usDateToIso(r.submitted);
      if (!reported || Date.parse(reported) < cutoff) continue;
      const affected = Number(String(r.affectedRaw).replace(/[^0-9]/g, "")) || 0;
      items.push({
        id: makeId(["hhs-ocr", r.name, r.state, r.submitted, r.breachType, r.location]),
        source: "HHS OCR HIPAA Breach Portal",
        source_type: "Official US Filing",
        verification_tier: "Official US Filing",
        severity: affected >= 100000 ? "CRITICAL" : affected >= 10000 ? "HIGH" : "MEDIUM",
        title: r.name,
        summary: `Official HHS OCR HIPAA breach filing. Entity type: ${r.entityType || "Not listed"}. ` +
          `${affected.toLocaleString()} individuals affected. ` +
          `Type of breach: ${r.breachType || "Not listed"}. ` +
          `Location of breached information: ${r.location || "Not listed"}. ` +
          `Business associate present: ${r.baPresent || "Not listed"}. ` +
          `Breach submission date: ${r.submitted}.`,
        country: "US",
        us_state: /^[A-Z]{2}$/.test(r.state) ? r.state : "",
        data_types: ["Medical / HIPAA"],
        affected_count: affected,
        url: portalUrl,
        published_at: reported,
      });
      if (items.length >= 40) break;
    }
    return { items, parsed: parsed.rows.length, newest };
  };

  let lastErr;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      // Direct public report page first (see diagnosis above).
      try {
        const directRes = await hhsFetch(reportUrl, { headers: { Accept: "text/html" } });
        const directHtml = await directRes.text();
        const directParsed = parseHhsTable(directHtml);
        if (directParsed) {
          const { items, parsed: parsedCount, newest } =
            itemsFromParsed(directParsed);
          healthOk("HHS OCR HIPAA Breach Portal", items.length, {
            parsed: parsedCount, newest,
          });
          console.log(`[HHS OCR] ${items.length} recent HIPAA filings ` +
            `(direct report page, attempt ${attempt + 1}` +
            `${diagnostics.length ? "; " + diagnostics.join("; ") : ""})`);
          return items;
        }
        diagnostics.push(
          `attempt ${attempt + 1} direct: no table (len ${directHtml.length})`);
      } catch (directErr) {
        diagnostics.push(`attempt ${attempt + 1} direct: ${directErr.message}`);
      }
      // JSF fallback, fresh session every attempt.
      const frontRes = await hhsFetch(portalUrl, { headers: { Accept: "text/html" } });
      const front = await frontRes.text();
      let cookies = mergeCookies("", frontRes);
      const form = parseHhsForm(front);
      if (!form.viewState || form.candidates.length === 0) {
        throw new Error(
          `frontpage layout changed (viewState ${form.viewState ? "yes" : "no"}, ` +
          `candidates ${form.candidates.length}, len ${front.length})`);
      }
      const candidate = form.candidates[attempt % form.candidates.length];
      let { html, cookies: postCookies, url } =
        await postForm(form, candidate, cookies, frontRes.url || portalUrl);
      cookies = postCookies;
      let parsed = parseHhsTable(html);
      if (!parsed && /View HIPAA Breach Reports/i.test(html)) {
        // Bounced back to the frontpage: session re-init from this
        // very response (fresh ViewState + merged cookies), post once
        // more within the same attempt.
        diagnostics.push(`attempt ${attempt + 1}: post returned frontpage, re-init`);
        const form2 = parseHhsForm(html);
        if (form2.viewState && form2.candidates.length > 0) {
          const retry = await postForm(
            form2, form2.candidates[0], cookies, url || portalUrl);
          html = retry.html;
          parsed = parseHhsTable(html);
        }
      }
      if (!parsed) {
        throw new Error(
          `report table not found (len ${html.length}, ` +
          `path ${(url || "").split("?")[0].split("/").pop()}, ` +
          `frontpage ${/View HIPAA Breach Reports/i.test(html) ? "yes" : "no"}, ` +
          `entity header ${/covered entity/i.test(html) ? "yes" : "no"})`);
      }
      const { items, parsed: parsedCount, newest } = itemsFromParsed(parsed);
      healthOk("HHS OCR HIPAA Breach Portal", items.length, {
        parsed: parsedCount, newest,
      });
      console.log(`[HHS OCR] ${items.length} recent HIPAA filings ` +
        `(JSF flow, attempt ${attempt + 1}${diagnostics.length ? "; " + diagnostics.join("; ") : ""})`);
      return items;
    } catch (err) {
      lastErr = err;
      diagnostics.push(`attempt ${attempt + 1}: ${err.message}`);
      if (attempt < 3) {
        await new Promise((r) => setTimeout(r, [2000, 5000, 10000][attempt]));
      }
    }
  }
  const finalErr = new Error(
    `HHS OCR failed after 4 attempts: ${diagnostics.join("; ")}`.slice(0, 200));
  console.warn("[HHS OCR] Skipped:", finalErr.message);
  healthFail("HHS OCR HIPAA Breach Portal", finalErr);
  return [];
}

// Amended-record refresh (v2.6): until v2.5 a stored alert was kept
// verbatim forever once its id was seen — only its URL could be
// upgraded to an exact link. Official filings get amended (Texas AG /
// HHS affected counts and information types, HIBP account counts,
// California AG breach dates), and the feed then kept serving the old
// count/summary/severity indefinitely, so a report pack could carry a
// figure the source itself had already corrected. Now a fetched
// record with the same id replaces the stored one: the source's
// current public statement wins. Two degradation guards: a fetched
// record with no title/source is ignored, and a fetched affected
// count of 0 never erases a known stored count (a partial parse must
// not wipe a real figure; the whole stored record is kept instead).
// Fields a fetcher does not carry (source_type / verification_tier /
// us_state on some sources) are preserved from the stored record;
// normalizeRecord re-derives the rest. Nothing is fabricated: every
// refreshed field comes from this run's fetched public record.
function refreshStoredRecords(existingAlerts, fetched) {
  const fetchedById = new Map();
  const fetchedByNoticeKey = new Map();
  for (const f of fetched || []) {
    if (f && f.id && !fetchedById.has(f.id)) fetchedById.set(f.id, f);
    const nk = f ? noticeKey(f) : "";
    if (nk && !fetchedByNoticeKey.has(nk)) fetchedByNoticeKey.set(nk, f);
  }
  let refreshed = 0;
  const records = (existingAlerts || []).map((a) => {
    // v3.0: fall back to the notice identity when the fetched
    // record carries a new id (amended filing, corrected date).
    const nk = noticeKey(a);
    const f = fetchedById.get(a.id) ||
      (nk ? fetchedByNoticeKey.get(nk) : undefined);
    if (!f) return a;
    if (!String(f.title || "").trim() || !String(f.source || "").trim()) return a;
    const storedAffected = Number(a.affected_count ?? a.affectedCount ?? 0);
    const fetchedAffected = Number(f.affected_count ?? f.affectedCount ?? 0);
    if (storedAffected > 0 && !(fetchedAffected > 0)) return a;
    // The stored id always survives a refresh, so the app's
    // seen-state and notifications do not fire again for the same
    // official notice under a corrected-date id.
    const merged = { ...a, ...f, id: a.id };
    if (!f.source_type && a.source_type) merged.source_type = a.source_type;
    if (!f.verification_tier && a.verification_tier) {
      merged.verification_tier = a.verification_tier;
    }
    if (!f.us_state && a.us_state) merged.us_state = a.us_state;
    const changed = ["title", "summary", "severity", "url", "published_at",
      "country", "sector"].some((k) => String(merged[k] || "") !== String(a[k] || "")) ||
      fetchedAffected !== storedAffected ||
      JSON.stringify(merged.data_types || []) !==
        JSON.stringify(a.data_types || []);
    if (changed) refreshed++;
    return merged;
  });
  return { records, refreshed };
}

// Normalize metadata on every record, including older stored
// alerts (v1.9 quality pass; module level since v3.0 so it is
// testable). Values are derived only from what the record already
// states — never guessed: us_state only on US records (empty
// elsewhere), source_type from the existing source name, and
// verification_tier from the existing source (Ransomware.live
// claims stay claims, HIBP stays Verified, the rest Advisory,
// matching the app's verification labels).
function normalizeRecord(a) {
  // v3.0 finish: every return path (CISA/HIBP early returns
  // included) carries incident_key and canonical data_types.
  // Canonical must run after the HIBP catalog repair, which
  // overwrites data_types with raw classes, or every HIBP record
  // would fall back to raw labels. The HIBP summary keeps the
  // raw "Exposed:" wording — only data_types is canonicalised.
  const finish = (record) => ({
    ...record,
    incident_key: incidentKey(record),
    data_types: canonicalDataTypes(record.data_types || []),
  });
  // v2.4 cleanup on every record, stored ones included: decode any
  // raw HTML entities left in title/summary, and read the explicit
  // "XX:" jurisdiction prefix when the country is still unknown, so
  // a US filing (e.g. "OH: ...") is no longer hidden by USA Only.
  const title = decodeHtml(a.title || "");
  const summary = decodeHtml(a.summary || "");
  const country = String(a.country || "").toUpperCase();
  const summaryCountry = (summary.match(/Country:\s*([A-Za-z]{2})\b/) || [])[1];
  let code = country.length === 2 ? country : (summaryCountry || "").toUpperCase();
  let prefixState = "";
  if (!code) {
    const jurisdiction = titleJurisdiction(title);
    if (jurisdiction) {
      code = jurisdiction.country;
      prefixState = jurisdiction.us_state;
    }
  }
  const isUs = code === "US";
  // Truthful us_state (v2.8): until v2.7 every US record without a
  // stated state was stored as us_state "Nationwide" — 109 of 192
  // US records in the live feed, all ransomware claims whose state
  // the source never stated. The app relabelled them "State not
  // stated" (v2.7), but the feed data itself still claimed a
  // nationwide scope. Now an unstated state is stored empty; only
  // the federal CISA KEV catalog and an explicit "US:"/"U.S.:"
  // jurisdiction prefix in the source headline keep "Nationwide".
  const statedState = a.us_state || a.usState || prefixState || "";
  const usState = !isUs ? ""
    : statedState === "Nationwide" && a.source !== "CISA KEV" && !prefixState
      ? "" : statedState;
  const base = {
    ...a,
    title,
    summary,
    country: code || a.country || "Unknown",
    us_state: usState,
    source_type: a.source_type || a.sourceType ||
      (a.source === "Ransomware.live" ? "Ransomware Claim" : a.source),
    verification_tier: a.verification_tier || a.verificationTier ||
      (a.source === "Ransomware.live" ? "Ransomware Claim"
        : a.source === "Have I Been Pwned" ? "Verified" : "Advisory"),
    affected_count: Number(a.affected_count ?? a.affectedCount ?? 0),
  };
  // v2.9 claim severity cap + ransomware severity repair: an
  // unconfirmed record (ransomware claim, HIBP-unverified, news
  // advisory) never stores CRITICAL, and a ransomware claim is
  // HIGH only on a watchlist keyword match — until v2.8 every US
  // claim was HIGH on country alone (109 of 147 claims), which
  // also made each one VIP-eligible in the app. Repair is
  // idempotent: the same title/summary/keywords give the same
  // severity every run.
  // Sector (v3.2.3): ransomware-only. A stated field wins over
  // the summary (fresh refresh may carry newer source wording);
  // a missing/blank field backfills from the strict summary
  // pattern, idempotently. Every other source: field stripped,
  // so a hand-edited or stale sector cannot survive.
  if (base.source === "Ransomware.live") {
    base.sector = cleanSectorValue(a.sector) ||
      sectorFromSummary(summary);
    // M18: keyword text includes the sector field, pinning the
    // match the summary line already gave, so a future summary
    // wording change cannot silently end sector keyword matches.
    base.severity = keywordHit(
      `${base.title} ${base.summary} ${base.sector}`,
      watchlistKeywords)
      ? "HIGH" : "MEDIUM";
  } else {
    delete base.sector;
  }
  if (["Ransomware Claim", "Unverified (HIBP)", "Advisory"]
        .includes(base.verification_tier) &&
      base.severity === "CRITICAL") {
    base.severity = "HIGH";
  }
  // v2.5: repair stored CISA severity/summary from the live catalog
  // (false "Known ransomware campaign use" claims from the old
  // /known/i bug). ransomware_known is a CISA-only field.
  if (base.source === "CISA KEV") {
    delete base.hibp_verified;
    delete base.hibp_kind;
    delete base.ca_breach_dates;
    delete base.ca_detail_status;
    delete base.ca_notice_count;
    // Catalog fetch failed this run: stored structured fields stay
    // exactly as they were; only the summary due sentence is kept
    // in step with the stored structured date.
    if (!cisaRansomwareByCve) {
      const kept = repairCisaRecord(base, new Map());
      let summary = cisaSummaryWithDue(kept.summary, kept.cisa_due_date);
      if (kept.ransomware_known === true) summary += CISA_KNOWN_SENTENCE;
      kept.summary = summary;
      return finish(kept);
    }
    return finish(repairCisaRecord(base, cisaRansomwareByCve));
  }
  delete base.ransomware_known;
  delete base.cisa_due_date;
  delete base.cisa_required_action;
  delete base.cisa_vendor;
  delete base.cisa_product;
  if (base.source === "California Attorney General") {
    // Structured breach dates from the list row / summary the
    // source itself stated (v3.1). The notice detail itself is
    // PDF-only (structure gate 2026-12-19), so no count/types are
    // fetched or invented; ca_* detail fields stay absent.
    // Strip any stale detail field a stored record may carry:
    // the gate is PDF-only, so these can never be truthful here.
    delete base.ca_detail_status;
    delete base.ca_notice_count;
    if (!Array.isArray(base.ca_breach_dates) ||
        base.ca_breach_dates.length === 0) {
      const listed = (summary.match(/Breach date\(s\):\s*([^.]+)\./) || [])[1] || "";
      const dates = [...listed.matchAll(/(\d{1,2}\/\d{1,2}\/\d{4})/g)]
        .map((m) => (usDateToIso(m[1]) || "").slice(0, 10)).filter(Boolean);
      if (dates.length) base.ca_breach_dates = dates;
      else delete base.ca_breach_dates;
    } else {
      base.ca_breach_dates = base.ca_breach_dates
        .map((d) => validIsoDate(d)).filter(Boolean);
      if (base.ca_breach_dates.length === 0) delete base.ca_breach_dates;
    }
  } else {
    delete base.ca_breach_dates;
    delete base.ca_detail_status;
    delete base.ca_notice_count;
  }
  // v2.7/v2.9: repair stored HIBP verification, kind, count,
  // classes and severity from the live catalog (every HIBP alert
  // used to be labelled Verified whether HIBP had verified it or
  // not, and spam-list/malware/stealer-log flags were unread).
  // hibp_verified / hibp_kind are HIBP-only fields.
  if (base.source === "Have I Been Pwned") {
    const repaired = repairHibpRecord(
      base, hibpStatusByName, watchlistKeywords);
    if (repaired.severity === "CRITICAL" &&
        repaired.verification_tier === "Unverified (HIBP)") {
      repaired.severity = "HIGH"; // claim cap, belt and braces
    }
    return finish(repaired);
  }
  delete base.hibp_verified;
  delete base.hibp_kind;
  return finish(base);
}

// Feed-quality counts (v3.1, Q37-Q52 app satar): exact counts over
// the final capped feed, computed by the backend so the app never
// has to claim a backend check it cannot run. Count-not-stated is
// per official source and never summed across scopes; CISA is not
// a people-count source and is excluded from that list. Warnings
// are plain sentences with counts, never a green tick: these are
// feed-file counts, not verification of the news itself.
function feedQuality(alerts, updatedAt) {
  const list = alerts || [];
  const by = (fn) => {
    const out = {};
    for (const a of list) { const k = fn(a); if (k) out[k] = (out[k] || 0) + 1; }
    return out;
  };
  const ids = new Set(); let duplicateIds = 0;
  const noticeKeys = new Set(); let duplicateNoticeKeys = 0;
  let inventedRecords = 0, inventedOccurrences = 0;
  const groupCounts = {};
  const countNotStated = {};
  const official = new Set([
    "Texas Attorney General", "California Attorney General",
    "HHS OCR HIPAA Breach Portal", "Maine Attorney General",
  ]);
  const duplicateRecords = new Set();
  list.forEach((a, index) => {
    if (ids.has(a.id)) { duplicateIds++; duplicateRecords.add(index); }
    else ids.add(a.id);
    const nk = noticeKey(a);
    if (nk) {
      if (noticeKeys.has(nk)) {
        duplicateNoticeKeys++; duplicateRecords.add(index);
      } else noticeKeys.add(nk);
    }
    const invented = (a.data_types || [])
      .filter((t) => INVENTED_LABELS.has(String(t).toLowerCase())).length;
    if (invented) { inventedRecords++; inventedOccurrences += invented; }
    if (a.incident_key) {
      groupCounts[a.incident_key] = (groupCounts[a.incident_key] || 0) + 1;
    }
    if (official.has(a.source) && !(Number(a.affected_count) > 0)) {
      countNotStated[a.source] = (countNotStated[a.source] || 0) + 1;
    }
  });
  const groups = Object.values(groupCounts).filter((n) => n >= 2);
  const exact = list.filter((a) => a.exact_source_link).length;
  const quality = {
    counted_at: updatedAt || null,
    total: list.length,
    us: list.filter((a) => a.country === "US").length,
    country_not_stated: list.filter((a) => a.country === "Unknown").length,
    known_non_us: list.filter(
      (a) => a.country && a.country !== "US" && a.country !== "Unknown").length,
    severity: by((a) => a.severity),
    exact_links: exact,
    listing_links: list.length - exact,
    by_source: by((a) => a.source),
    duplicate_id_extra: duplicateIds,
    duplicate_notice_key_extra: duplicateNoticeKeys,
    invented_label_records: inventedRecords,
    invented_label_occurrences: inventedOccurrences,
    incident_groups: groups.length,
    incident_group_records: groups.reduce((x, y) => x + y, 0),
    count_not_stated_official: countNotStated,
    warnings: [],
  };
  if (duplicateIds || duplicateNoticeKeys) {
    quality.warnings.push(
      `${duplicateRecords.size} duplicate record(s) in feed`);
  }
  if (inventedRecords) {
    quality.warnings.push(
      `${inventedRecords} record(s) with invented data-type labels`);
  }
  const caMissing = countNotStated["California Attorney General"] || 0;
  if (caMissing) {
    quality.warnings.push(
      `${caMissing} California AG notice(s) do not state an affected count`);
  }
  return quality;
}

async function main() {
  const watchlist = loadJson(WATCHLIST_PATH, { keywords: [], countries: [], authorized_domains: [] });
  const existing = loadJson(ALERTS_PATH, { updated_at: null, total_alerts: 0, alerts: [] });
  previousHealth = new Map(
    (Array.isArray(existing.source_health) ? existing.source_health : [])
      .map((h) => [h.source, h])
  );
  const seen = new Set((existing.alerts || []).map((a) => a.id));
  watchlistKeywords = watchlist.keywords || [];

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

  // v3.0: a fetched record whose notice identity is already stored
  // is not fresh even under a new id — refreshStoredRecords applies
  // the amendment to the stored record instead of duplicating it.
  const storedNoticeKeys = new Set(
    (existing.alerts || []).map((a) => noticeKey(a)).filter(Boolean));
  const fresh = fetched.filter((i) => {
    if (seen.has(i.id)) return false;
    const nk = noticeKey(i);
    if (nk && storedNoticeKeys.has(nk)) return false;
    seen.add(i.id);
    return true;
  });
  // Amended-record refresh (v2.6, see refreshStoredRecords): a stored
  // alert fetched again under the same id takes the source's current
  // title/summary/severity/count/types/link, instead of serving the
  // first-seen version forever.
  const { records: upgradedExisting, refreshed: refreshedCount } =
    refreshStoredRecords(existing.alerts || [], fetched);
  console.log(`Stored records refreshed from amended source records: ${refreshedCount}`);
  // Dedup (v3.0, see dedupRecords): notice identity first, else
  // title+source+date. The same entity filed with two different
  // official sources is NOT a duplicate: each carries its own exact
  // public notice, so both are kept, grouped by incident_key.
  const { records: deduped, duplicatesRemoved } =
    dedupRecords([...fresh, ...upgradedExisting]);
  // v2.7/v2.9: a stored HIBP record the catalog now marks
  // fabricated, retired or spam-list is not a real breach and
  // leaves the feed; when the HIBP fetch failed (map null) nothing
  // is removed on a guess.
  const hibpRemoved = deduped.filter((a) => hibpRecordRemoved(a, hibpStatusByName));
  if (hibpRemoved.length > 0) {
    console.log(`HIBP fabricated/retired/spam-list records removed: ` +
      `${hibpRemoved.length} (${hibpRemoved.map((a) => a.title).join("; ")})`);
  }
  // v3.0: stored RSS non-breach headlines (settlement/indictment/
  // policy/analysis) leave the feed; only the two RSS sources are
  // filtered, an official filing is never removed by its title.
  const rssRemoved = deduped.filter(isRssNonBreach);
  if (rssRemoved.length > 0) {
    console.log(`RSS non-breach headlines removed: ${rssRemoved.length} ` +
      `(${rssRemoved.map((a) => a.title).join("; ")})`);
  }
  const sorted = deduped
    .filter((a) => !hibpRecordRemoved(a, hibpStatusByName))
    .filter((a) => !rssRemoved.includes(a))
    .map(normalizeRecord)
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
  console.log(`Duplicates removed (notice identity / title+source+date): ${duplicatesRemoved}`);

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
        parsed_this_run: prev.parsed_this_run ?? 0,
        newest_record_at: prev.newest_record_at ?? null,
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
  const updatedAt = new Date().toISOString();
  fs.writeFileSync(ALERTS_PATH, JSON.stringify({
    updated_at: updatedAt,
    total_alerts: merged.length,
    source_health: sourceHealthList,
    feed_quality: feedQuality(merged, updatedAt),
    alerts: merged,
  }, null, 2) + "\n", "utf8");
  const usCount = merged.filter((a) => a.country === "US").length;
  console.log(`Done. Fetched: ${fetched.length}, New: ${fresh.length}, Total stored: ${merged.length}, US: ${usCount}`);
  console.log("By source:", JSON.stringify(bySource));
  const exactCount = merged.filter((a) => a.exact_source_link).length;
  console.log(`Exact source links: ${exactCount}, homepage/listing links: ${merged.length - exactCount}`);
}

// Run only when invoked directly (the hourly workflow); importing the
// module for local unit tests must not start a feed run.
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
export { decodeHtml, titleJurisdiction, checkMaineAg, sourceHealth,
  cisaRansomwareKnown, repairCisaRecord, refreshStoredRecords,
  usDataCategories, hibpTier, hibpKind, hibpSeverity, hibpSummary,
  repairHibpRecord, hibpRecordRemoved, keywordMatches, keywordHit,
  rssExcludeTitle, isRssNonBreach, rssDataTypeLabels, rssSummary, noticeKey,
  incidentKey, dedupRecords, canonicalDataTypes, normalizeRecord,
  isExactSourceLink, SAFE_SOURCE_HOSTS,
  healthRecord, zeroYieldError, newestIso,
  validIsoDate, trimCatalogText, cisaFieldsFromCatalog,
  cisaSummaryWithDue, feedQuality,
  cleanSectorValue, sectorFromSummary };
