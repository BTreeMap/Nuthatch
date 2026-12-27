package android.net

data class Uri(val text: String) {
    fun getQueryParameter(name: String) = Regex("[?&]$name=([^&]*)").find(text)?.groupValues?.get(1)
}
