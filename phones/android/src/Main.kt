package phone

import android.content.Context
import android.content.SharedPreferences
import androidx.room3.Room
import androidx.sqlite.driver.bundled.BundledSQLiteDriver
import com.bitwarden.core.data.manager.realtime.RealtimeManager
import com.bitwarden.core.di.CoreModule
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.manager.appstate.AppStateManager
import com.bitwarden.data.manager.appstate.model.AppCreationState
import com.bitwarden.data.manager.appstate.model.AppForegroundState
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.network.BitwardenServiceClient
import com.bitwarden.vault.CipherView
import com.bitwarden.vault.FolderView
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.network.di.AuthNetworkModule
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.datasource.network.di.PlatformNetworkModule
import com.x8bit.bitwarden.data.platform.manager.PushManager
import com.x8bit.bitwarden.data.platform.manager.network.NetworkConfigManager
import com.x8bit.bitwarden.data.platform.repository.EnvironmentRepository
import com.x8bit.bitwarden.data.platform.repository.SettingsRepository
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeout
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.data.vault.datasource.disk.convertor.InstantTypeConverter
import com.x8bit.bitwarden.data.vault.datasource.disk.database.VaultDatabase
import com.x8bit.bitwarden.data.vault.datasource.network.di.VaultNetworkModule
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.manager.CipherManager
import com.x8bit.bitwarden.data.vault.manager.FolderManager
import com.x8bit.bitwarden.data.vault.manager.VaultSyncManager
import com.x8bit.bitwarden.data.vault.manager.model.GetCipherResult
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.file.Files
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.CoroutineContext
import kotlin.system.exitProcess
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.double
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Dispatcher
import okhttp3.OkHttpClient

fun say(vararg what: Pair<String, Any>) {
    val line = what.associate { (key, value) -> key to if (value is JsonElement) value else if (value is Number) JsonPrimitive(value) else JsonPrimitive("$value") }
    println(JsonObject(line))
}

/** On the wall, and since phone was switched on. */
var wall = 0L
var forward = 0L

/** Requests on their way: each waits here for its answer. Header [CALLER] = thread that made it. */
object Wire {
    const val CALLER = "Caller"
    private val open = ConcurrentHashMap<Int, HttpExchange>()
    private val server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    val address = "http://127.0.0.1:${server.address.port}"

    init {
        server.createContext("/") {
            val at = next()
            val head = (it.requestHeaders - CALLER).mapValues { (_, values) -> JsonPrimitive(values.first()) }
            say("ask" to "${it.requestMethod} ${it.requestURI}", "at" to at, "head" to JsonObject(head), "body" to it.requestBody.readBytes().decodeToString())
            open[at] = it
            app.turns.asked(at, it.requestHeaders.getFirst(CALLER).toLong())
        }
        server.start()
    }

    fun answer(at: Int, status: Int?, body: String) {
        val it = open.remove(at)!!
        app.turns.answered(at)
        if (status != null) {
            val bytes = body.toByteArray()
            it.sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
            if (bytes.isNotEmpty()) it.responseBody.write(bytes)
        }
        it.close()
    }

    fun cut() = open.keys.toList().forEach { open.remove(it)!!.close() }
}

private var last = 0
@Synchronized fun next() = ++last

/** Work on database waits here for leave to go on: system may end app before. */
class Disk(private val turns: Turns) : CoroutineDispatcher() {
    private val waits = HashMap<Int, Runnable>()
    var free = false

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        if (free) return turns.dispatch(context, block)
        val at = next()
        waits[at] = block
        say("kept" to "database", "at" to at)
    }

    fun go(at: Int) = waits.remove(at)?.let { turns.dispatch(turns, it) }
}

/** App from its start to its end. [settings] and [folder] outlive it. */
class App(private val settings: SharedPreferences, private val folder: File) {
    val turns = Turns { forward }
    val disk = Disk(turns)
    val context = Context(folder)
    val clock = object : Clock() {
        override fun instant() = Instant.ofEpochMilli(wall)
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: ZoneId) = this
    }
    val realtime = object : RealtimeManager {
        override val elapsedRealtimeMs get() = forward
    }
    val screen = object : AppStateManager {
        override val appCreatedStateFlow = MutableStateFlow<AppCreationState>(AppCreationState.Created(isAutoFill = false))
        override val appForegroundStateFlow = MutableStateFlow(AppForegroundState.FOREGROUNDED)
    }
    val database = Room.databaseBuilder<VaultDatabase>(File(folder, "vault").path)
        .setDriver(BundledSQLiteDriver())
        .setQueryCoroutineContext(disk)
        .addColumnTypeConverter(InstantTypeConverter())
        .build()
    val graph = Graph(this, turns, context, settings, clock, realtime, screen, database, CoreModule, PlatformNetworkModule, AuthNetworkModule, VaultNetworkModule)
    val scope = CoroutineScope(turns + SupervisorJob())
    private val calls = Dispatcher(turns.pool)
    @Volatile private var ended = false

    fun sdk(): VaultSdkSource = Sdk(graph.idle(VaultSdkSource::class.java) as VaultSdkSource)
    /** After it is signed out, app still knows user. */
    val me get() = graph.get<AuthDiskSource>().run { userState?.activeUserId?.takeIf { getAccountTokens(it)?.isLoggedIn == true } }

    init {
        val client = graph.get<BitwardenServiceClient>()
        val retrofits = client.javaClass.getDeclaredMethod("getRetrofits").apply { isAccessible = true }(client)
        for (field in retrofits.javaClass.declaredFields.filter { it.type == OkHttpClient::class.java }) {
            field.isAccessible = true
            field[retrofits] = (field[retrofits] as OkHttpClient).newBuilder()
                .dispatcher(calls)
                .dns { name -> throw IOException("nothing here asks $name") }
                .addInterceptor {
                    if (ended) throw IOException("ended")
                    it.proceed(it.request().newBuilder().header(Wire.CALLER, "${Thread.currentThread().threadId()}").build())
                }
                .build()
        }
        graph.get<EnvironmentRepository>().environment = Environment.SelfHosted(EnvironmentUrlDataJson(Wire.address))
        graph.get<NetworkConfigManager>()
    }

    fun end() {
        ended = true
        calls.cancelAll()
        Wire.cut()
    }

    /** Same phone, app starts again. Old one may still hold its files. */
    fun again() = App(SharedPreferences(settings.all), newFolder().also { folder.copyRecursively(it, overwrite = true) })

    suspend fun state(): JsonObject {
        val me = me ?: return buildJsonObject { put("signedIn", false) }
        return buildJsonObject {
            put("signedIn", true)
            put("ciphers", JsonObject(database.cipherDao().getAllCiphers(me).associate { it.id to Json.parseToJsonElement(it.cipherJson) }))
            put("folders", JsonObject(database.folderDao().getAllFolders(me).associate { it.id to JsonPrimitive(it.name) }))
            put("synced", (graph.get<SettingsDiskSource>().getLastSyncTime(me)?.toEpochMilli() ?: 0) / 1000.0)
        }
    }

    /** What person or push message wants. */
    suspend fun act(c: JsonObject): Any {
        val ciphers = graph.get<CipherManager>()
        val folders = graph.get<FolderManager>()
        val sync = graph.get<VaultSyncManager>()
        suspend fun item() = (ciphers.getCipher(c("id")) as GetCipherResult.Success).cipherView
        return when (c("do")) {
            "sign in" -> {
                val result = graph.get<AuthRepository>().login(c("email"), c("request"), c("code"), "key", "key", null)
                // without another way to open vault, app signs out when it starts again
                graph.get<SettingsRepository>().run {
                    vaultTimeout = VaultTimeout.Never
                    vaultTimeoutAction = VaultTimeoutAction.LOCK
                }
                result
            }
            "open" -> sync.syncIfNecessary()
            "pull" -> sync.syncForResult(forced = false)
            "sync" -> sync.syncForResult(forced = true)
            "push" -> graph.get<PushManager>().onMessageReceived(c["data"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content })
            "add" -> ciphers.createCipher(same<CipherView>(item()).copy(id = null, name = c("data")))
            "edit" -> ciphers.updateCipher(c("id"), item().copy(name = c("data")))
            "trash" -> ciphers.softDeleteCipher(c("id"), item())
            "restore" -> ciphers.restoreCipher(c("id"), item())
            "archive" -> ciphers.archiveCipher(c("id"), item())
            "unarchive" -> ciphers.unarchiveCipher(c("id"), item())
            "delete" -> ciphers.hardDeleteCipher(c("id"))
            "add folder" -> folders.createFolder(FolderView(null, c("name"), clock.instant()))
            "rename folder" -> folders.updateFolder(c("id"), FolderView(c("id"), c("name"), clock.instant()))
            "delete folder" -> folders.deleteFolder(c("id"))
            else -> error("no such thing: $c")
        }
    }
}

lateinit var app: App
val disks: File = Files.createTempDirectory("phone").toFile()
fun newFolder() = File(disks, "${next()}").apply { mkdir() }

operator fun JsonObject.invoke(name: String) = this[name]!!.jsonPrimitive.content

fun main() {
    Thread.setDefaultUncaughtExceptionHandler { _, e ->
        e.printStackTrace()
        exitProcess(1)
    }
    for (line in generateSequence(::readlnOrNull)) {
        val c = Json.parseToJsonElement(line).jsonObject
        fun number(name: String) = c[name]?.jsonPrimitive?.double
        when (c("do")) {
            "new" -> {
                if (::app.isInitialized) app.end()
                app = App(SharedPreferences(mapOf("bwPreferencesStorage:appId" to c("device"))), newFolder())
            }
            "clock" -> {
                wall = (number("wall")!! * 1000).toLong()
                forward = (number("forward")!! * 1000).toLong()
            }
            "go" -> {
                val at = number("at")!!.toInt()
                app.disk.go(at) ?: Wire.answer(at, number("status")?.toInt(), c["body"]?.jsonPrimitive?.content ?: "")
            }
            "end" -> {
                app.end()
                app = app.again()
            }
            "state" -> app.scope.launch {
                app.disk.free = true
                say("state" to app.state())
                app.disk.free = false
            }
            else -> app.scope.launch {
                val n = number("n")!!.toInt()
                val result = runCatching { "${app.act(c)}" }.getOrElse { "Error($it)" }
                if (result.startsWith("Error")) say("failed" to n, "why" to result) else say("done" to n)
            }
        }
        app.turns.settle()
        say("idle" to 1)
    }
    disks.deleteRecursively()
    exitProcess(0)
}
