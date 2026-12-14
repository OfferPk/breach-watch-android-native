import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const WATCHLIST_PATH = path.join(ROOT_DIR, "watchlist.json");
const ALERTS_PATH = path.join(ROOT_DIR, "docs", "alerts.json");
const USER_AGENT = "BreachWatchMonitor/1.0 (Zero-Firebase Defensive Monitor)";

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
  } catch (err) {
    console.warn("[HIBP] Skipped:", err.message);
  }
  return items;
}

async function checkRansomwareLive(watchlist) {
  const items = [];
  const countries = (watchlist.countries || []).map((c) => c.toUpperCase());
  try {
    const victims = await fetchJson("https://api.ransomware.live/v2/recentvictims");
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
        title: `${v.victim || "Unnamed Org"} — ${v.group_name || "Unknown"}`,
        summary: `Sector: ${v.activity || "N/A"} | Country: ${country || "N/A"}.`,
        country: country || "Unknown",
        data_types: [],
        affected_count: 0,
        // post_url often points at a leak site: keep it only when it is a
        // verified public report, otherwise link the public source homepage.
        url: safeSourceUrl(v.post_url || "", "https://www.ransomware.live/"),
        published_at: v.published || v.discovered || new Date().toISOString(),
      });
    }
  } catch (err) {
    console.warn("[Ransomware.live] Skipped:", err.message);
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
    } catch (err) {
      console.warn(`[RSS:${feed.name}] Skipped:`, err.message);
    }
  }
  return items;
}

async function checkCrtSh(watchlist) {
  const items = [];
  const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
  for (const domain of watchlist.authorized_domains || []) {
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
      console.warn(`[crt.sh:${domain}] Skipped:`, err.message);
    }
  }
  return items;
}

async function main() {
  const watchlist = loadJson(WATCHLIST_PATH, { keywords: [], countries: [], authorized_domains: [] });
  const existing = loadJson(ALERTS_PATH, { updated_at: null, total_alerts: 0, alerts: [] });
  const seen = new Set((existing.alerts || []).map((a) => a.id));

  const fetched = (await Promise.all([
    checkHibp(watchlist),
    checkRansomwareLive(watchlist),
    checkRssFeeds(watchlist),
    checkCrtSh(watchlist),
  ])).flat();

  const fresh = fetched.filter((i) => !seen.has(i.id) && (seen.add(i.id), true));
  const merged = [...fresh, ...(existing.alerts || [])]
    .sort((a, b) => Date.parse(b.published_at || 0) - Date.parse(a.published_at || 0))
    .slice(0, watchlist.max_alerts_stored || 250);

  fs.mkdirSync(path.dirname(ALERTS_PATH), { recursive: true });
  fs.writeFileSync(ALERTS_PATH, JSON.stringify({
    updated_at: new Date().toISOString(),
    total_alerts: merged.length,
    alerts: merged,
  }, null, 2) + "\n", "utf8");
  console.log(`Done. Fetched: ${fetched.length}, New: ${fresh.length}, Total stored: ${merged.length}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
