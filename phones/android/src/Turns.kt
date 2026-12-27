@file:OptIn(ExperimentalCoroutinesApi::class, InternalCoroutinesApi::class)

package phone

import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import java.lang.management.ManagementFactory
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.MainCoroutineDispatcher
import kotlinx.coroutines.Runnable

/** All coroutines of app run here, piece by piece, in order they were asked for: same commands = same run. */
class Turns(private val now: () -> Long) : MainCoroutineDispatcher(), Delay, DispatcherManager {
    private class Later(val at: Long, val piece: Runnable)

    private val pieces = ArrayDeque<Runnable>()
    private var later = listOf<Later>()
    private var calls = 0
    private var asks = 0
    private val callers = HashSet<Thread>()

    override val immediate get() = this
    override val default get() = this
    override val main get() = this
    override val io get() = this
    override val unconfined: CoroutineDispatcher = object : CoroutineDispatcher(), Delay by this@Turns {
        override fun isDispatchNeeded(context: CoroutineContext) = false
        override fun dispatch(context: CoroutineContext, block: Runnable) = Dispatchers.Unconfined.dispatch(context, block)
    }

    @Synchronized
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        pieces += block
    }

    @Synchronized
    override fun invokeOnTimeout(timeMillis: Long, block: Runnable, context: CoroutineContext): DisposableHandle {
        val one = Later(now() + timeMillis, block)
        later += one
        return DisposableHandle { synchronized(this) { later -= one } }
    }

    override fun scheduleResumeAfterDelay(timeMillis: Long, continuation: CancellableContinuation<Unit>) {
        invokeOnTimeout(timeMillis, { with(continuation) { resumeUndispatched(Unit) } }, this)
    }

    /** OkHttp calls server on threads of its own. */
    val pool = object : ThreadPoolExecutor(0, Int.MAX_VALUE, 1, TimeUnit.SECONDS, SynchronousQueue()) {
        override fun execute(call: Runnable) {
            synchronized(this@Turns) { calls++ }
            super.execute {
                val me = Thread.currentThread()
                synchronized(this@Turns) { callers += me }
                try {
                    call.run()
                } finally {
                    synchronized(this@Turns) {
                        callers -= me
                        calls--
                    }
                }
            }
        }
    }

    /** Calls that wait for server. */
    @Synchronized
    fun asked(more: Int) {
        asks += more
    }

    /** Until whatever app does waits: for server, for later, or for a call that waits. */
    fun settle() {
        synchronized(this) {
            val due = later.filter { it.at <= now() }.sortedBy { it.at }
            later -= due.toSet()
            pieces += due.map { it.piece }
        }
        while (true) {
            val piece = synchronized(this) { pieces.removeFirstOrNull() }
            if (piece != null) piece.run() else if (still()) return else Thread.sleep(0, 20_000)
        }
    }

    @Synchronized
    private fun still() = pieces.isEmpty() && calls == asks + callers.count(::held)

    /** One call renews token, others wait at that lock. */
    private fun held(caller: Thread): Boolean {
        if (caller.state != Thread.State.BLOCKED) return false
        val owner = ManagementFactory.getThreadMXBean().getThreadInfo(caller.threadId())?.lockOwnerId
        return callers.any { it.threadId() == owner }
    }
}
