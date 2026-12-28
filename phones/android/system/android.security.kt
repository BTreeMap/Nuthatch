package android.security

class KeyStoreException : Exception() {
    val numericErrorCode = 0

    companion object {
        const val ERROR_USER_AUTHENTICATION_REQUIRED = 1
    }
}
