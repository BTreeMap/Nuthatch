package com.x8bit.bitwarden.data.platform.datasource.disk.legacy

interface LegacySecureStorageMigrator {
    fun migrateIfNecessary()
}
