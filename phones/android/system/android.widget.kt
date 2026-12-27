package android.widget

class Toast {
    fun show() = Unit

    companion object {
        const val LENGTH_SHORT = 0
        fun makeText(context: android.content.Context, text: Any, duration: Int) = Toast()
    }
}
