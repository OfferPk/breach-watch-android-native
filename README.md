# Breach Watch — Zero-Firebase Native Android App + GitHub Monitor

100% **zero-Firebase**, **zero-server**, **zero-Telegram/Discord** defensive public breach monitor built in **Native Kotlin + Jetpack Compose**, modeled after clean GitHub-powered self-updating Android architecture.

## How It Works Without Firebase
1. **Live Breach Feed (`docs/alerts.json`):** GitHub Actions runs `backend/monitor.js` every 6 hours (zero npm packages required — pure Node.js 20) and commits public breach metadata from Have I Been Pwned, Ransomware.live, Security RSS, and `crt.sh` to GitHub Pages.
2. **Background Android Notifications (`AlertSyncWorker.kt`):** Uses Android **WorkManager** to quietly sync `alerts.json` every hour and trigger native high-priority Android notifications when a brand-new alert appears — no Firebase SDK or Google Play Services needed.
3. **In-App Self-Updater (`UpdateChecker.kt`):** Checks `docs/version.json` on GitHub Pages (with fallback to GitHub Releases API) every 6 hours and downloads new APKs via Android `DownloadManager`.

## Quick Setup
1. Upload this folder to your GitHub repo and enable **GitHub Pages** on `main` -> `/docs`.
2. Edit `app/src/main/java/com/breachwatch/app/Config.kt` and `docs/version.json` with your GitHub username and repo name.
3. Edit `watchlist.json` with your target keywords, countries (`PK`, `US`), and authorized domains.
4. Go to GitHub **Actions**:
   - Run **Breach Watch Feed Updater** to populate `docs/alerts.json`.
   - Run **Build Native Android APK** to auto-compile `app-debug.apk` in the cloud and download it from Artifacts.
