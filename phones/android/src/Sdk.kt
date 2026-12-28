package phone

import com.bitwarden.collections.Collection
import com.bitwarden.collections.CollectionView
import com.bitwarden.core.InitOrgCryptoRequest
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.send.Send
import com.bitwarden.send.SendView
import com.bitwarden.vault.Cipher
import com.bitwarden.vault.CipherView
import com.bitwarden.vault.DecryptCipherListResult
import com.bitwarden.vault.EncryptionContext
import com.bitwarden.vault.Folder
import com.bitwarden.vault.FolderView
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.InitializeCryptoResult
import kotlin.Result.Companion.success
import kotlin.reflect.KClass
import kotlin.reflect.KType
import kotlin.reflect.full.memberProperties
import kotlin.reflect.full.primaryConstructor

/** In place of encryption: blob of an item is its name. Lists feed screens, which nobody looks at. */
class Sdk(idle: VaultSdkSource) : VaultSdkSource by idle {
    override fun getKeyId(userKey: String) = success("")
    override suspend fun getUserEncryptionKey(userId: String) = success("")
    override suspend fun initializeCrypto(userId: String, request: InitUserCryptoRequest) = success(InitializeCryptoResult.Success)
    override suspend fun initializeOrganizationCrypto(userId: String, request: InitOrgCryptoRequest) = success(InitializeCryptoResult.Success)
    override suspend fun encryptCipher(userId: String, cipherView: CipherView) =
        success(EncryptionContext(encryptedFor = userId, cipher = same<Cipher>(cipherView).copy(name = null, data = cipherView.name)))
    override suspend fun decryptCipher(userId: String, cipher: Cipher) = success(same<CipherView>(cipher.copy(name = cipher.data)))
    override suspend fun decryptCipherListWithFailures(userId: String, cipherList: List<Cipher>) = success(DecryptCipherListResult(emptyList(), emptyList()))
    override suspend fun encryptFolder(userId: String, folder: FolderView) = success(same<Folder>(folder))
    override suspend fun decryptFolder(userId: String, folder: Folder) = success(same<FolderView>(folder))
    override suspend fun decryptFolderList(userId: String, folderList: List<Folder>) = success(emptyList<FolderView>())
    override suspend fun decryptCollectionList(userId: String, collectionList: List<Collection>) = success(emptyList<CollectionView>())
    override suspend fun decryptSendList(userId: String, sendList: List<Send>) = success(emptyList<SendView>())
}

/** Same fields in other type: item as its view, and back. */
inline fun <reified T : Any> same(x: Any) = same(x, T::class) as T

fun same(x: Any, to: KClass<*>): Any {
    val fields = x::class.memberProperties.associateBy { it.name }
    val make = to.primaryConstructor!!
    return make.callBy(make.parameters.associateWith { fit(fields[it.name]?.getter?.call(x), it.type) })
}

private fun fit(x: Any?, type: KType): Any? {
    val to = type.classifier as KClass<*>
    return when {
        x == null -> nothing(type) { "$type" }
        x is List<*> -> x.map { fit(it, type.arguments[0].type!!) }
        to.isInstance(x) -> x
        else -> same(x, to)
    }
}
