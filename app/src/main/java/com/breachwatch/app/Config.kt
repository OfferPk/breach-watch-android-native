package com.breachwatch.app

object Config {
    // Replace with your GitHub username and repo name after enabling GitHub Pages on /docs
    const val GITHUB_USER = "OfferPk"
    const val GITHUB_REPO = "breach-watch-android-native"

    const val ALERTS_JSON_URL = "https://$GITHUB_USER.github.io/$GITHUB_REPO/alerts.json"
    const val VERSION_JSON_URL = "https://$GITHUB_USER.github.io/$GITHUB_REPO/version.json"
    const val RELEASES_API_URL = "https://api.github.com/repos/$GITHUB_USER/$GITHUB_REPO/releases/tags/latest"

    const val NOTIFICATION_CHANNEL_ID = "breach_watch_alerts"
    const val AUTO_CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L // 6 hours
}
