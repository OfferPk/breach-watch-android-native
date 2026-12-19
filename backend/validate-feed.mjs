// Feed validation gate (v3.0): until v2.9 the hourly workflow
// committed whatever monitor.js produced — a parser change that
// invented labels, duplicated notices, kept a non-breach headline
// or mislabelled a homepage link as the exact report would go live
// unchecked. This gate re-checks the written feed independently
// (sharing monitor.js's own allow-list and exact-link rule so the
// two cannot drift) and fails the workflow before the commit step,
// so the previous good feed stays live. It only fails on backend
// falsehoods, never on real-world state: a CRITICAL spike or an
// old HHS filing is news, not an error.
//
// Usage: node backend/validate-feed.mjs [path-to-alerts.json]
// Exit 0 = valid, exit 1 = invalid (reasons printed).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  isExactSourceLink, SAFE_SOURCE_HOSTS, noticeKey, isRssNonBreach,
} from "./monitor.js";

const SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "INFO"]);
const INVENTED_LABELS = new Set([
  "Ransomware", "Data Breach Report", "Exposed Data Report",
]);
const UNCONFIRMED_TIERS = new Set([
  "Ransomware Claim", "Unverified (HIBP)", "Advisory",
]);

export function validateFeed(feed, cap = 250) {
  const errors = [];
  const fail = (msg) => errors.push(msg);
  if (!feed || typeof feed !== "object") return ["feed is not an object"];
  const alerts = feed.alerts;
  if (!Array.isArray(alerts)) return ["alerts is not an array"];
  if (feed.total_alerts !== alerts.length) {
    fail(`total_alerts ${feed.total_alerts} != alerts.length ${alerts.length}`);
  }
  if (alerts.length > cap) fail(`alerts.length ${alerts.length} > cap ${cap}`);
  if (alerts.length === 0) fail("alerts is empty");

  const ids = new Set();
  const noticeKeys = new Set();
  const bySource = {};
  for (const [i, a] of alerts.entries()) {
    const where = `alerts[${i}] (${a && a.id ? a.id : "no id"})`;
    if (!a || typeof a !== "object") { fail(`${where}: not an object`); continue; }
    if (!String(a.id || "").trim()) fail(`${where}: empty id`);
    else if (ids.has(a.id)) fail(`${where}: duplicate id`);
    else ids.add(a.id);
    const nk = noticeKey(a);
    if (nk) {
      if (noticeKeys.has(nk)) fail(`${where}: duplicate notice identity ${nk}`);
      else noticeKeys.add(nk);
    }
    if (!String(a.title || "").trim()) fail(`${where}: empty title`);
    if (!String(a.source || "").trim()) fail(`${where}: empty source`);
    else bySource[a.source] = (bySource[a.source] || 0) + 1;
    if (!SEVERITIES.has(a.severity)) {
      fail(`${where}: severity ${JSON.stringify(a.severity)} not in enum`);
    }
    if (a.severity === "CRITICAL" && UNCONFIRMED_TIERS.has(a.verification_tier)) {
      fail(`${where}: unconfirmed ${a.verification_tier} stored CRITICAL`);
    }
    if (Number.isNaN(Date.parse(a.published_at || ""))) {
      fail(`${where}: published_at not a valid date`);
    }
    if (!(/^[A-Z]{2}$/.test(a.country || "") || a.country === "Unknown")) {
      fail(`${where}: country ${JSON.stringify(a.country)} invalid`);
    }
    // Link safety: https, allow-listed public host, never a leak
    // file or onion address, exact flag telling the truth.
    let url = null;
    try { url = new URL(a.url || ""); } catch { /* handled below */ }
    if (!url) fail(`${where}: url not parseable`);
    else {
      const host = url.hostname.toLowerCase();
      if (url.protocol !== "https:") fail(`${where}: url not https`);
      if (host.endsWith(".onion")) fail(`${where}: onion url`);
      if (/\.(zip|rar|7z|tar|gz|sql|csv|dump)$/i.test(url.pathname)) {
        fail(`${where}: file-download url`);
      }
      const allowed = SAFE_SOURCE_HOSTS.some(
        (h) => host === h || host.endsWith("." + h));
      if (!allowed) fail(`${where}: host ${host} not allow-listed`);
    }
    if (a.exact_source_link !== isExactSourceLink(a.url || "")) {
      fail(`${where}: exact_source_link flag does not match the link`);
    }
    if (!Array.isArray(a.data_types) ||
        a.data_types.some((t) => typeof t !== "string")) {
      fail(`${where}: data_types not an array of strings`);
    } else {
      for (const t of a.data_types) {
        if (INVENTED_LABELS.has(t)) fail(`${where}: invented label ${t}`);
      }
    }
    if (typeof a.incident_key !== "string") {
      fail(`${where}: incident_key missing or not a string`);
    }
    if (isRssNonBreach(a)) {
      fail(`${where}: stored RSS non-breach headline`);
    }
  }

  if (!Array.isArray(feed.source_health) || feed.source_health.length === 0) {
    fail("source_health missing or empty");
  } else {
    for (const h of feed.source_health) {
      if (!h || !String(h.source || "").trim() ||
          !String(h.status || "").trim()) {
        fail("source_health entry without source/status");
        continue;
      }
      if (typeof h.stored_count === "number" &&
          h.stored_count !== (bySource[h.source] || 0)) {
        fail(`source_health ${h.source}: stored_count ${h.stored_count} ` +
          `!= actual ${bySource[h.source] || 0}`);
      }
    }
  }
  return errors;
}

function main() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const alertsPath = process.argv[2] ||
    path.resolve(here, "..", "docs", "alerts.json");
  // Cap from watchlist.json so validator and monitor always agree.
  let cap = 250;
  try {
    const watchlist = JSON.parse(fs.readFileSync(
      path.resolve(here, "..", "watchlist.json"), "utf8"));
    if (Number(watchlist.max_alerts_stored) > 0) {
      cap = Number(watchlist.max_alerts_stored);
    }
  } catch { /* keep default cap */ }
  let feed;
  try {
    feed = JSON.parse(fs.readFileSync(alertsPath, "utf8"));
  } catch (err) {
    console.error(`validate-feed: cannot read ${alertsPath}: ${err.message}`);
    process.exit(1);
  }
  const errors = validateFeed(feed, cap);
  if (errors.length > 0) {
    console.error(`validate-feed: INVALID (${errors.length} problem(s))`);
    for (const e of errors.slice(0, 50)) console.error(` - ${e}`);
    process.exit(1);
  }
  console.log(`validate-feed: OK (${feed.alerts.length} alerts, cap ${cap})`);
}

if (process.argv[1] &&
    path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
