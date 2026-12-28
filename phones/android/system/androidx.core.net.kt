package androidx.core.net

import android.net.Uri
import java.io.File

fun String.toUri() = Uri(this)
fun File.toUri() = Uri(path)
