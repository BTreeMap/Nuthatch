package com.bitwarden.ui.util

data class Text(val value: Any)

fun String.asText() = Text(this)
fun Int.asText() = Text(this)
