# Breach Watch — Zero-Firebase Native Android App + GitHub Monitor

100% **zero-Firebase**, **zero-server**, **zero-Telegram/Discord** defensive public breach monitor built in **Native Kotlin + Jetpack Compose**, modeled after clean GitHub-powered self-updating Android architecture.

## How It Works Without Firebase
1. **Live Breach Feed (`docs/alerts.json`):** GitHub Actions runs `backend/monitor.js` every hour (zero npm packages required — pure Node.js 20) and commits public breach metadata from Have I Been Pwned, Ransomware.live, Security RSS, and `crt.sh` to GitHub Pages.
2. **Background Android Notifications (`AlertSyncWorker.kt`):** Uses Android **WorkManager** to quietly sync `alerts.json` about every 15 minutes and trigger native high-priority Android notifications when a brand-new alert appears — no Firebase SDK or Google Play Services needed.
3. **In-App Self-Updater (`UpdateChecker.kt`):** Checks `docs/version.json` on GitHub Pages (with fallback to GitHub Releases API) every 6 hours and downloads new APKs via Android `DownloadManager`.

## Quick Setup
1. Upload this folder to your GitHub repo and enable **GitHub Pages** on `main` -> `/docs`.
2. Edit `app/src/main/java/com/breachwatch/app/Config.kt` and `docs/version.json` with your GitHub username and repo name.
3. Edit `watchlist.json` with your target keywords, countries (`PK`, `US`), and authorized domains.
4. Go to GitHub **Actions**:
   - Run **Breach Watch Feed Updater** to populate `docs/alerts.json`.
   - Run **Build Native Android APK** to auto-compile `app-debug.apk` in the cloud and download it from Artifacts.

## v3.2.3 — Sector (Batch B)

Ransomware.live records carry an additive `sector` field in the
source's own activity wording only — never guessed, and never
on official filings (an HHS filing never gains "Healthcare").
`Not Found`/`N/A`/blank become "Sector not stated"; stored
records backfill from the strict summary pattern on the next
feed run, idempotently, and `validate-feed` gates the field
(ransomware-only, trimmed, ≤80 chars, never a placeholder or
link). In the app: sector chips inside the Ransomware
sub-filter with faceted counts summing to the ransomware base
("Sector not stated" pinned last; Saved mode counts saved
alerts), a Sector detail row with the unverified-claim
caution, sector search (including "sector not stated"), sector
lines in the report pack / copy advisory / share caption
(stated only in the caption), and backup round-trip with
schema still 2. Watchlist M18: sector is part of keyword
matching through one shared match text, pinning the match the
summary already gave. Summary wording, severity, KPI and sort
are unchanged. Metadata labels and exact public source links
only; no stolen data, no leak links, zero Firebase.

## v3.2.2 — ARTEX Urdu research-paper article

The Feed shows an awareness-article card (آگاہی مضمون · Article),
clearly separate from alerts: no severity badge, no affected
count, no breach date, and no notification. Tapping it opens
the full Urdu ARTEX paper inside the app, offline from the APK
asset `assets/articles/artex_urdu_v1.md` (SHA-256
`231b04d2…f8292f`, hu-ba-hu), right-to-left at 17sp with a
contents sheet, citation taps to the 10 exact public source
links (opened in the system browser), resume-where-you-left-off,
and share/copy of title + summary + source links. The card
shows in the default Feed and on article search
(ARTEX/آرٹیکس/مضمون/article/research/تحقیق), and hides under
triage filters; dismissing it keeps a permanent Watchlist >
Articles entry with a show-in-Feed toggle. Read/dismissed
state is local and rides the backup as additive
`articlePreferences` (schema stays 2); paper text and scroll
position are never in the backup. Defence/awareness only: no
ARTEX download/setup/use instructions, no stolen data, no
leak links. Feed, backend, cap and alert counts unchanged.

## v3.2.1 — C-Token: light mode, theme tokens, strings foundation

The app now follows the phone theme by default (System), with
Light and Dark pins in Watchlist > Appearance that apply at
once without restart. Every screen colour comes from one
measured dark/light token table (`BreachWatchTheme` +
`BreachColors`): no hard-coded colours on screens, no
alpha-tint badges, CRITICAL filled vs HIGH outlined, NEW as a
yellow badge in both themes, reviewed cards on a readable
reviewed surface instead of whole-card fading, and the share
card (always dark branded) using the same measured badge
pairs. Backups carry `appearancePreferences.themeMode`
(schema stays 2; an older backup without the field keeps the
current theme). `values/strings.xml` foundation started with
English unchanged for the coming Urdu UI batch. Contrast for
every text/border token pair is pinned by JVM tests.

## v3.2 — Tools safety, Batch A tests, retention guard

Link Scan never says "SAFE" any more: a link that cannot be
read, a domain whose age could not be verified, or a
shortener hiding its destination is shown as an incomplete
check with the real registrable domain stated plainly, in
English and salees Urdu. Pass Check validates the HIBP range
answer's shape before trusting it — an empty, truncated or
malformed answer is a failed check, never "not found" — and
keeps the k-anonymity rule (only the first 5 SHA-1 characters
leave the phone; the password is never saved). Batch A JVM
tests pin severity, filter, KPI, taxonomy and escalation
logic in CI. The retention re-baseline guard ships ahead of
the backend cap widening so old official filings returning to
a wider feed baseline silently with at most one summary
instead of flooding notifications; the backend cap is still
250 in this release. HHS filings state their portal
submission age everywhere the alarm travels.

## v3.1 — USA + country-not-stated scope, incident grouping, CISA due dates

Card Breach's default scope is now **USA + country not stated** (chip
shows its count): breaches whose country the source never stated —
including every Have I Been Pwned alert — are no longer hidden, known
non-US stays hidden, country is never guessed, and every KPI/chip
count matches the list it opens. The same breach filed with two
official sources shows as one **incident card** with each notice
separate (own severity, own count with its scope, own exact link,
counts never added), a possible-related-report hint that never merges
anything, same-product **CISA KEV clusters**, and an
`[UPDATED incident]` notification when a new filing joins a known
incident. CISA entries carry structured **due date / required action /
vendor / product** with overdue and due-soon badges and due-date sort;
the due date never changes severity. California AG notice pages were
checked at the source: they hold organisation, breach dates and a
sample-notice PDF only, so no CA count/categories are fetched or
invented — breach dates are structured and related filings are shown.
Also: feed-age line (amber past 3 hours, red past 12), feed-quality
counts, share-card caution and exact-link truth, safer backup restore
(schema stays v2), app unit tests in CI, and the hourly feed cron
moved to minute 17.

## v3.0 — Feed truth: non-breach headlines out, canonical labels, [UPDATED] alerts

**RSS non-breach headlines excluded:** settlement, indictment, sentencing,
arrest, guilty-plea, proposed-law and research/analysis headlines about an
old breach no longer enter the feed as breach alerts (until v2.9 they
stayed, capped at MEDIUM), and stored ones are removed. Only the two RSS
sources are filtered by headline — an official filing is never removed by
its title. A headline stating "U.S." or a Canadian province now records
that country; prose place names are still never guessed.

**No invented data-type labels, one taxonomy:** RSS labels are stored only
when the article explicitly states the data type (card numbers, SSN,
passwords, medical records…), otherwise the label list is honestly empty.
All sources now share one canonical label set, so "Partial credit card
data" and "Health insurance information" say exactly that instead of
being overstated, and the Card Breach / SSN / HIPAA counts check exact
labels (older saved alerts keep their counts via an alias map).

**Amended filings update, repeat filings stay:** each official notice has
a stable identity (Texas BR number, California notice path, HIBP anchor,
CISA CVE, HHS entity+state+submission date), so a corrected filing
updates its existing alert — same id, no duplicate, no repeat
notification — while a genuine repeat filing on a different date stays
as its own alert. The same breach filed with two official sources keeps
both exact notices, grouped by a new `incident_key` in the feed.

**[UPDATED] escalation notification:** when a filing already in the feed
is amended upward — severity rises, affected count at least doubles
(jump over 10,000) or crosses 100k/1M — one "[UPDATED]" notification
states the change. Watchlist matches use the priority channel and sound
in quiet hours; several escalations in one sync arrive as one summary.
No notification permission means the snapshot is untouched, so a pending
update still arrives after permission is granted; the first sync only
baselines, never floods.

**Tests + validation gate:** `backend/monitor.test.mjs` (zero-dependency
node:test) and `backend/validate-feed.mjs` now gate the hourly feed —
tests, then monitor, then independent validation, then commit; a failed
gate keeps the previous good feed live. Both workflows use concurrency
groups, and pull requests build without publishing a release.

(Note: README version sections for v2.3–v2.9 were not written at the
time; see CHANGELOG.md for the short confirmed history.)

## v2.2 — HHS hardening, BleepingComputer fix, stale-source notification

**HHS OCR fetcher hardening:** after a feed run failed with "report
table not found" (stored records kept, source at risk of going
stale), the HHS fetcher now starts every attempt from a fresh
session, submits all hidden JSF form fields, tries both command-link
parameter forms, re-initialises the session if the post bounces back
to the frontpage, and finds the results table by its header labels
with columns mapped by header text. Five polite attempts with
backoff; failures record short stage diagnostics in source health.
Stored records are never lost and nothing is fabricated. Diagnosis
found the portal intermittently loses the session between frontpage
and post (landing on the "File a HIPAA Breach" wizard), while its
own public report page `breach_report_hip.jsf` renders the same
table reliably — each attempt now tries that direct page first and
keeps the full JSF flow as fallback.

**BleepingComputer fetched 0 — fixed:** RSS items previously had to
match both a generic term and a watchlist keyword
(pakistan/bank/telecom/fintech/healthcare/government), so
BleepingComputer fetched 0 run after run. Now a strong breach signal
in the headline (breach, leak, ransomware, extortion, exposed,
stolen data…) is enough; a watchlist keyword only raises severity.
Description-only matches need two strong signals, guides/deals are
excluded, max 12 items per feed. Only public article links and
metadata labels are stored.

**Stale-source local notification:** when a source crosses 48 hours
without a successful run (or has none recorded, like Maine AG), the
background worker posts one local notification naming it — then
silence for that source until it recovers and goes stale again, so
never spam. Several sources crossing together get one summary.
Toggle in Watchlist ("Stale source notification (48h)", on by
default, included in backup); quiet hours silence it; tapping opens
Watchlist > Feed Sources. Zero Firebase, WorkManager only.

## v2.1 — HIBP records kept in feed, stale-source warning

**Have I Been Pwned reserved feed space:** HIBP breaches carry an exact
public `PwnedWebsites#Name` anchor link, but their added date can lag,
so the newest-first 250 cap pushed every HIBP record out (fetched 5,
stored 0). The backend now reserves 10 slots for HIBP alongside the
official US sources, so those exact-link records stay in the feed.
Metadata labels and counts only — never actual leaked values.

**Stale-source warning:** Source health now flags a source as stale
when it has no recorded successful run (and was not deliberately
skipped — e.g. Maine AG, whose portal returns HTTP 403) or when its
last success is older than about 48 hours. The section header shows a
stale count, and each stale source gets an amber (over 48h) or red
(no success recorded / over 7 days) warning line with how long ago it
last succeeded. A skipped source such as crt.sh (no authorized
domains configured) never warns.

## v2.0 — Source health, US state filter, resilient Ransomware.live

The hourly backend now writes **source health** into `docs/alerts.json`
(additive `source_health` field; older app versions ignore it): for
every source — CISA KEV, HHS OCR HIPAA, Texas/California/Maine AG,
Have I Been Pwned, Ransomware.live and the RSS feeds — its status
(ok / failed / offline / skipped), last attempt and last success time,
records fetched this run, records stored in the feed, and a clear
error when it fails. `last_success_at` is carried over across failed
runs, and a failed source keeps its previously stored alerts. The app
shows this on the **Feed** (tap "Source health") and expanded in
**Watchlist > Feed Sources**.

**US state filter with counts** in Feed and Card Breach — e.g.
`CA (15)`, `TX (15)`, `Nationwide (n)` — combining with USA Only,
category chips, KPI triage, search and sort. Saved/bookmarked alerts
are never hidden by the state filter.

**Ransomware.live resilience:** after the API returned HTTP 404 on a
previous run, fetching now retries politely (3 attempts, 2s/5s
backoff, `Retry-After` honoured, 20s timeout, clear user-agent) and
validates the response shape. Persistent failure is recorded in
source health, previously stored records are kept, and no record is
ever fabricated.

## v1.9 — Alert detail view and HHS OCR HIPAA source

Tapping any alert card — **Feed**, **Card Breach** or **Saved** — now opens
a **detail sheet** with everything in one place: severity and why it is
critical, country/state, reported and breach dates, affected count,
data-type labels, source name with its exact public link (or an honest
homepage/listing label), verification badge, the Immediate Actions
playbook, and every action together — Open Source, Victim Warning (with
language picker), Report Pack, Share Card, Copy Advisory, Bookmark/Save
and Reviewed. Card buttons keep working as before.

New official source: the **HHS OCR HIPAA Breach Portal** (breaches of
unsecured protected health information affecting 500+ individuals, posted
by the US Department of Health and Human Services). The fetcher reads the
portal's own public results table — entity name, state, entity type,
individuals affected, submission date, breach type and location labels
only, never personal data values — with timeout, polite retry and
graceful fallback. The portal has no per-record public page, so its
official listing link is labelled homepage/listing, never exact.
Official US filings (CISA KEV, HHS OCR, Texas/California/Maine AG) now
have reserved space in the stored feed so lagging official filings are
not pushed out by high-volume ransomware claims. Feed quality pass:
same-title duplicates from the same source are deduplicated (the same
entity filed with two different official sources is kept, each with its
own exact notice), and every record carries `source_type` and
`verification_tier` derived from its existing source, with `us_state`
only on US records. Metadata labels only, still zero-Firebase.

## v1.8 — Saved Alerts view and search

Bookmarked alerts now have a dedicated home: the **Saved** mode in
**Card Breach** (with count) and a **Saved Alerts** section in the
**Watchlist** tab. Saved cards render from the full on-device copies, so
they remain visible — with victim warning, report pack and share card
working — even after the alert rotates out of the live feed; removing a
bookmark removes it from Saved immediately. **Search** is now in both
Feed and Card Breach: company, source, country (name or code), US state
(name or code) and data-type labels, every word must match (try
"texas card"), with a clear (✕) button, combined with USA Only, category
chips, KPI triage and sort. Metadata labels only, still zero-Firebase.

## v1.7 — Urdu warnings, report history, exact source links

The victim warning can now be shared in **English, Roman Urdu or Urdu
script** — pick the language when sharing; every version carries company/
source, country, date, data-type labels, words to say to the bank, an
OTP/PIN/CVV warning and the public source link. Sharing a **report pack**
keeps an on-device record in **Watchlist > Report History** (date/time,
alert title, source) where a note can be added for who it was sent to and
records can be deleted; history is included in Backup & Restore (backup
schema v2, older v1 backups still restore). Source links now point at the
**exact public report** where one exists — HIBP breach anchor, California
and Texas AG official notices, CISA KEV catalog entry for the CVE — and
cards label links "exact report" vs "source homepage" honestly.
Ransomware.live alerts keep the homepage link because its victim pages
embed leak/magnet links. Metadata labels only, still zero-Firebase.

## v1.5 — Critical triage view

The Card Breach tab is now an actionable triage view: a clickable KPI strip
(New 24h, Unreviewed, Watchlist / Priority Country, Card / Financial),
sub-filter chips (All, Card/Payment, Credentials/PII, Ransomware,
Unreviewed), sorting (Newest, Largest Impact, Unreviewed First),
verification badges (Verified / Ransomware Claim / Advisory) with a NEW
highlight for alerts from the last 24 hours, a deterministic local
"Immediate Actions" playbook per data class, and a 1-tap Copy Advisory
plain-text brief. Metadata labels only, public source links only, still
zero-Firebase.

## v1.4 — Faster feed, VIP alerts, triage and shareable cards

The feed updater now runs hourly, and the Android background worker polls
`alerts.json` conditionally with ETag / Last-Modified headers, skipping
parsing and notifications on HTTP 304. New High or Critical alerts matching
the watchlist or the selected Priority Country (default Pakistan) get a
high-priority "[WATCHLIST]" notification. The Watchlist screen gains a
"Send test alert" button, quiet hours (23:00-07:00, watchlist matches still
sound), and a battery-optimization shortcut. Breach cards can be marked
Reviewed locally and shared as a dark 1080x1350 PNG alert card (metadata
labels only, never personal data values or leak links). On launch, at most
once every 6 hours, the app checks `docs/version.json` and shows a
dismissible update banner when a newer release exists. Still zero-Firebase.

## v1.3 — Immediate critical breach notifications

New critical personal-data breaches now get their own high-importance
**Critical Breach Alerts** notification channel with vibration as soon as the
background check sees them. The background check runs about every 15 minutes,
the shortest interval Android allows for periodic work (Android may still
delay it to save battery; there is no Firebase or paid push service). The
notification shows company/source, country and exposed data-type labels only,
never personal data values, and tapping it opens Card Breach with the
Critical filter and the alert highlighted. The same alert is never notified
twice, and alerts already in the feed when the feature first arrives produce
at most one summary notification instead of a flood. The toggle lives on the
Watchlist screen (on by default), with a clear warning and a permission
button if notification permission is off.

## v1.2 — Card Breach Alerts (metadata only)

New **Card Breach** tab: breach reports grouped with a **country filter**, exposed
data shown as labels only (for example "Card numbers exposed", "SSN exposed") with
safety advice, and a link to the public source report so an authority such as
NCCIA can trace where the information came from. Actual card numbers, CVVs, SSNs,
names and addresses are never fetched, stored or shown, and links to leak sites,
onion addresses or data files are dropped — only verified public reporting links
(Have I Been Pwned, DataBreaches.net, Ransomware.live, news/official sources) open.

**Critical filter:** personal-data breaches where scammers can target people are
marked CRITICAL from metadata only — exposed data-type labels (card/financial,
government ID/SSN, passwords, contact details), affected count and recency.
Each critical alert has a Share/Report button that shares breach metadata, the
public source link and safety advice (for an authority such as NCCIA), with no
personal data values included.

**Victim warning + report pack:** critical/card alerts have a Victim warning
button (ready public warning with words to say to the bank: block the card and
issue a new one) and a Report pack button (metadata, public source link and
safety advice for NCCIA or the bank/company). Neither contains any victim name,
mobile, email, card number, CVV, SSN or address.
