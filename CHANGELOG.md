# Changelog

Short confirmed history. Entries before v3.0 are summarised from the
project ledger and README only; where a detail was not recorded it is
not invented here.

## v3.2.3 / versionCode 26 — 2026-12-19

- Batch B sector: additive `sector` field on Ransomware.live
  records only, source activity wording verbatim, never
  guessed (HHS never gains "Healthcare"); `Not Found`/`N/A`/
  blank/URL-like/over-80 clean to empty = "Sector not stated".
  Stored backfill from the strict `Sector: X | Country:`
  summary pattern in `normalizeRecord`, idempotent, stated
  field wins over summary; non-ransomware sector stripped.
  Summary unchanged. `validate-feed` sector gate; refresh
  changed-count includes sector; backend UA 3.2.3.
- App: model + parse clean guard, `cleanSector`/`sectorLabel`
  helpers, sector chips only inside the Ransomware sub-filter
  (faceted counts sum to the ransomware base, "Sector not
  stated" pinned last, Saved counts saved alerts, old feed
  hides the row, leaving Ransomware resets the chip), Sector
  detail row with unverified-claim caution, sector search +
  "sector not stated" token, placeholders name sector, report
  pack / copy advisory sector line, caption stated-only,
  backup additive sector round-trip (schema stays 2, damaged
  type rejected, hand-edited values cleaned).
- Watchlist M18 decision: sector IS in keyword matching, via
  one shared `WatchlistStore.matchText` at all four call sites
  (notification/VIP, KPI, feed filter, card badge) and backend
  severity text — pinning today's summary-based match, no new
  flood, whole-word rule unchanged.
- Tests: backend 94 -> 102 (8 sector), app 322 -> 371
  (9 sector + 40 second-wave net after duplicate recount of
  the planned 46; 6 already covered). Stale/newest rules
  extracted pure to `BreachMetadata`, screen delegates,
  behaviour unchanged. Signing key unchanged.

## v3.2.2 / versionCode 25 — 2026-12-19

- ARTEX Urdu research-paper article version (babar order
  2026-12-19): Feed article card (آگاہی مضمون · Article, book
  icon, primary accent) below search/filters and before the
  first alert, default view + article search only, hidden
  under severity/state triage filters and after dismiss.
  No severity/affected/breach-date/verification claim and no
  notification — it is not an alert and never enters feed
  counts, KPI, dedup or retention.
- Full paper offline in the APK asset
  `assets/articles/artex_urdu_v1.md`, hu-ba-hu (31,428 bytes,
  SHA-256 231b04d2db098f28a8641268425643e6302eddb56147ed96b
  19920e55fe8292f), pure Kotlin parser (H1/H2/H3, joined
  sentence lines, 10 source rows), full-screen RTL screen,
  17sp/29sp body, 360px padding 16dp, 768px max width 680dp,
  C-Token colours only (no new hard-coded colour), heading
  semantics, SelectionContainer copy.
- Contents sheet (H2/H3), citation chips scroll to the
  source row, source rows open the exact public URL in the
  system browser (source 6 stays labelled as the published
  FBI-alert summary, never FBI-official), resume scroll
  index local only, share/copy = title + summary +
  "کوئی الرٹ نہیں" + 10 exact links, never the whole paper.
- Read/dismissed local state; Watchlist > Articles permanent
  entry with show-in-Feed toggle; backup additive
  `articlePreferences {artexUrduV1Read, artexUrduV1Dismissed}`,
  schema stays 2, absent/damaged values keep current state,
  wrong-type object rejected before apply. Paper text and
  scroll position never in the backup.
- Defence/awareness only: no ARTEX download/setup/use/prompt
  instructions anywhere (hard-line scan pinned in tests), no
  stolen data or leak links. Backend/feed/cap unchanged.
  Signing key unchanged.

## v3.2.1 / versionCode 24 — 2026-12-19

- C-Token batch (light blueprint C1 + Urdu blueprint C1
  foundation): `BreachWatchTheme` dark/light colour schemes
  with full roles, `BreachColors` CompositionLocal from one
  pure-ARGB palette table (blueprint §2), no dynamic colour.
- Appearance preference System/Light/Dark (default System,
  unknown value reads as System), Watchlist > Appearance
  section with English + salees Urdu explanation, theme
  hoisted so a change recomposes without restart; status and
  navigation bar icon state follows the theme.
- Screen hard-coded colours removed: `Color(0x` on screens
  76 -> 0 (MainActivity 41, LinkScanner 15,
  PasswordLeakChecker 5, token seed 15), fixed white/grey
  text and hint grey gone, alpha-tint badges (9 sites)
  replaced by solid measured TokenBadge pairs, single
  severity rule (CRITICAL filled, HIGH/MEDIUM/INFO outlined)
  and single verification rule, NEW yellow badge both
  themes, reviewed whole-card alpha replaced by reviewed
  surface tokens, highlight border primary instead of red,
  KPI/banner/navigation selected-state tokens.
- Share card stays dark branded but reads the same token
  table; severity badge contrast fixed (old red badge with
  white text was 3.76:1).
- Backup `appearancePreferences.themeMode` additive field,
  schema stays 2: stated valid theme wins on restore, absent
  field (older backup) keeps current theme, damaged value
  ignored without failing restore; auto-backup included.
- Strings foundation: `values/strings.xml` (app name, tabs,
  appearance labels; English unchanged), `values/themes.xml`
  + `values-night/themes.xml`, manifest theme +
  `supportsRtl` + `@string/app_name`. Remaining screen
  strings and Urdu translation are the C-Layout-Urdu batch.
- 44 new JVM tests: theme parse 6, backup theme decision 6,
  severity/verification mapping 8, contrast groups 24
  (every text pair >= 4.5:1, meaning borders >= 3:1, both
  themes). Signing key unchanged.

## v3.2 / versionCode 23 — 2026-12-19

- Tools safety batch (deferred from v3.1, now shipped): Link
  Scan "SAFE" verdict removed — parse failure, RDAP age
  failure and hidden shortener destinations are an explicit
  incomplete check, never a clean pass; registrable domain
  (public-suffix aware), decoded punycode, expanded shortener
  list, whole-token bait words, IP shapes, dangerous schemes,
  multi-link counting, race guard, salees Urdu warnings.
- Pass Check false-zero removed: empty/truncated/malformed
  HIBP range answers are a failed check, never "not found";
  "Good news" wording removed; 429/offline/server/invalid
  stated separately; race guard, password keyboard options,
  background/auto hide. K-anonymity unchanged (5-char prefix
  only, password never stored/logged/cached).
- Batch A test foundation: clock injection, Feed predicate +
  group sort extracted to the one pure filter place
  (CardBreachFilter), first-wave JVM tests for severity,
  filters, KPI counts, taxonomy labels and escalation
  thresholds in CI.
- Retention re-baseline guard (app side, before the backend
  cap 300 / floor / fetch-slice batch): one-time silent
  baseline of unseen reports older than 7 days (HHS/HIBP
  exempt) across seen/critical/escalation state, at most one
  summary, permission-pending deferral. Backend feed cap is
  still 250 in this release.
- HHS submission-age truth on card/detail/report pack/copy
  advisory/critical notification; RSS headline-count fields
  parse + display labelled unverified (backend parse lands
  with the retention batch; absent fields show nothing);
  "Last sync" label corrected to "Feed updated"; damaged
  feed cache self-heals instead of crashing.
- Signing key unchanged (committed app/debug.keystore).

## v3.1 / versionCode 22 — 2026-12-19

- P1-1: Card Breach default scope is "USA + country not stated"
  with label count; known non-US hidden; KPI/chip/country/state
  counts faceted to the exact list each tap opens; country never
  guessed; deep-link session relax for non-US notifications.
- Incident grouping UI on `incident_key` (group card/detail,
  joint per-notice filter, incidents/notices header), possible-
  match hint (never merges), CISA same-product cluster collapse,
  [UPDATED incident] notification with handled-id rule.
- CISA structured `cisa_due_date` / `cisa_required_action` /
  `cisa_vendor` / `cisa_product` with catalog backfill, summary
  due sentence rewritten from the structured value, overdue/
  due-soon badge (severity unchanged), KEV due line/filter,
  due-date sort.
- CA structure gate: notice HTML holds organisation, breach
  dates and a sample-notice PDF link only (no labeled count/
  types), so CA detail fetch/PDF parse did not ship; structured
  `ca_breach_dates` from the list row and related-filing notes
  shipped instead. No count invented.
- Feed-age line amber >3h / red >12h; feed cron minute 17.
- App JVM unit-test infra (junit, `testDebugUnitTest` in CI
  before build) for the new logic.
- Backup additive fields round-trip (schema stays 2),
  validate-before-apply for damaged files, pre-restore snapshot,
  auto-backup `.prev` generation and write-failure line.
- Share maujooda-khaami batch: caption exactness + full caution,
  image verification badge/caution strip on every record, scoped
  affected pill, CISA/CA/related lines; feed-quality counts
  (`feed_quality`) with app quality line (Q37-Q52).
- Tools hifazati batch deferred to v3.2 (this release was full);
  recorded here so it is not lost.

## v3.0 / versionCode 21 — 2026-12-19

- RSS non-breach headlines (settlement, indictment, sentencing,
  proposed law, research/analysis) excluded fresh and stored;
  invented RSS data-type labels replaced by explicit-phrase labels.
- Stable notice identity (`noticeKey`) for refresh/dedup: amended
  filings update the stored alert under its original id, repeat
  filings on different dates both stay; `incident_key` groups the
  same breach across official sources without merging notices.
- Canonical data-type taxonomy on every backend return path; app
  KPI exact-label sets with an alias map for older saved alerts;
  Partial credit card / Health insurance labels stated exactly;
  Credentials checks kept after the label rename.
- `backend/monitor.test.mjs` + `backend/validate-feed.mjs` gate in
  the hourly workflow (test -> monitor -> validate -> commit);
  concurrency on both workflows; pull requests build without
  publishing a release.
- App [UPDATED] escalation notification for amended filings
  (severity rise, count doubling, 100k/1M crossing), quiet-hours
  and watchlist rules respected, snapshot untouched without
  notification permission.

## Earlier versions (confirmed, brief)

- v2.9 / code 20 — 2026-12-18: one display severity everywhere,
  VIP only on watchlist keyword, ransomware claims MEDIUM unless
  keyword-matched, verified HIBP can be CRITICAL, HIBP
  spam/malware/stealer-log flags, zero-yield source-health guard.
- v2.8 / code 19 — 2026-12-18: share-text verification truth,
  Card Breach false positives removed, feed Nationwide truth,
  whole-word watchlist keywords, legal/policy headline cap.
- v2.7 / code 18 — 2026-12-18: truthful HIBP verification
  (fabricated/retired never alert), affected-count units in
  why-critical, no invented exposed labels, state-not-stated.
- v2.6 / code 17 — 2026-12-18: truthful breach dates,
  amended-filing refresh, Texas label cleanup, count units.
- v2.5 / code 16 — 2026-12-18: CISA KEV false "Known ransomware"
  claim fixed with exact match and catalog repair.
- v2.4 / code 15 — 2026-12-18: Maine AG known-offline handling,
  headline HTML-entity cleanup, jurisdiction prefix reading.
- v2.3 / code 14 — 2026-12-18: Ransomware.live rate-limit
  handling, test stale-source notification button.
- v2.2 / code 13 — 2026-12-17: HHS OCR hardening,
  BleepingComputer relevance fix, stale-source notification.
  (README has full v2.2 and earlier sections.)
- v2.1 / code 12 — 2026-12-17: HIBP reserved feed space,
  stale-source warning.
- v2.0 / code 11 — 2026-12-17: source health, US state filter,
  Ransomware.live resilience.
- v1.9 / code 10 — 2026-12-17: alert detail sheet, HHS OCR
  HIPAA source, feed-quality dedup and reserved space.
- v1.8 / code 9 — 2026-12-17: saved/bookmarked alerts, search.
- v1.7 / code 8 — 2026-12-17: Urdu/Roman Urdu/English victim
  warning, report history, exact per-alert source links.
- v1.6 / code 7: USA Breach Intelligence + Backup & Restore
  (baseline recorded in the ledger).
