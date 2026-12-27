package timber.log

object Timber {
    open class Tree {
        protected open fun log(priority: Int, tag: String?, message: String, t: Throwable?) = Unit
    }
    open class DebugTree : Tree()

    fun plant(tree: Tree) = Unit
    fun uproot(tree: Tree) = Unit
    fun tag(tag: String) = this
    fun d(message: String?, vararg with: Any?) = Unit
    fun d(t: Throwable?, message: String? = null) = Unit
    fun i(message: String?, vararg with: Any?) = Unit
    fun i(t: Throwable?, message: String? = null) = Unit
    fun w(message: String?, vararg with: Any?) = Unit
    fun w(t: Throwable?, message: String? = null) = Unit
    fun e(message: String?, vararg with: Any?) = Unit
    fun e(t: Throwable?, message: String? = null) = Unit
}
