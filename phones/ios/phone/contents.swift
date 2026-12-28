// What person sees and changes of an item: app's own SDK opens and seals it.
import BitwardenKit
@testable import BitwardenSdk
@testable import BitwardenShared
import Foundation

/// App's SDK, as DefaultClientService hands it out.
struct Sdk: ClientService {
    let client: BitwardenSdkClient
    init(_ client: BitwardenSdkClient) { self.client = client }
    func auth(for userId: String?, isPreAuth: Bool) async throws -> AuthClientService { client.auth() }
    func crypto(for userId: String?) async throws -> CryptoClientProtocol { client.crypto() }
    func exporters(for userId: String?) async throws -> ExporterClientProtocol { client.exporters() }
    func generators(for userId: String?, isPreAuth: Bool) async throws -> GeneratorClientsProtocol { client.generators() }
    func platform(for userId: String?, isPreAuth: Bool) async throws -> PlatformClientService { client.platform() }
    func policies(for userId: String?) async throws -> PoliciesClientProtocol { client.policies() }
    func removeClient(for userId: String?) async throws {}
    func sends(for userId: String?) async throws -> SendClientProtocol { client.sends() }
    func userCryptoManagement(for userId: String?) async throws -> UserCryptoManagementClientService { client.userCryptoManagement() }
    func vault(for userId: String?) async throws -> VaultClientService { client.vault() }
}

extension App {
    /// As screens get them.
    func items() async throws -> [CipherView] {
        var all: [CipherView] = []
        for item in try await ciphers.fetchAllCiphers() { all.append(try await sdk.vault().ciphers().decrypt(cipher: item)) }
        return all
    }

    /// Wishes for which contents matter, not only bytes.
    func reads(_ c: Words) async throws -> Any {
        switch c["do"] as! String {
        case "ask": // as AuthService
            let email = c["email"] as! String, mine = try await sdk.auth(isPreAuth: true).newAuthRequest(email: email)
            asked = (mine, try await api.initiateLoginWithDevice(LoginWithDeviceRequestModel(
                email: email, publicKey: mine.publicKey, deviceIdentifier: await ids.getOrCreateAppID(), accessCode: mine.accessCode,
                type: .authenticateAndUnlock, fingerprintPhrase: mine.fingerprint)).id)
            return mine.fingerprint
        case "enter": // as AuthRepository
            let (mine, request) = asked!, key = try await api.checkPendingLoginRequest(withId: request, accessCode: mine.accessCode).key!
            let answer = try await signIn(c["email"] as! String, code: mine.accessCode, request: request)
            try await sdk.crypto().initializeUserCrypto(
                account: disk.account!, cryptographicState: WrappedAccountCryptographicState(responseModel: answer)!,
                method: .authRequest(requestPrivateKey: mine.privateKey, method: .userKey(protectedUserKey: key)), upgradeToken: nil)
            try await sync.fetchSync(forceSync: true, isPeriodic: false)
        case "show all": return try await items().map(plain)
        case "clone all": for old in try await items() { _ = try await vault.addCipher(old.with(id: nil, name: "\(old.name) - Clone")) }
        case "rename all": for old in try await items() { try await vault.updateCipher(old.with(id: old.id, name: "\(old.name), changed")) }
        case "import": // as DefaultImportCiphersRepository, which has `account` from iOS
            let new = try await sdk.exporters().importCxf(payload: c["account"] as! String)
            try await DefaultImportCiphersService(importCiphersAPIService: api).importCiphers(encryptionContexts: new, folders: [], folderRelationships: [])
            try await sync.fetchSync(forceSync: true)
        case "save password": // as AppProcessor, for prompt of iOS
            _ = try await vault.addCipher(CipherView(username: c["username"] as! String, password: c["password"] as! String, uri: "https://\(c["site"]!)", name: nil))
        case "create passkey":
            _ = try await sdk.platform().fido2().vaultAuthenticator(userInterface: Person(), credentialStore: passkeys).makeCredential(request: MakeCredentialRequest(
                clientDataHash: Data(count: 32), rp: .init(id: c["site"] as! String, name: "Shop"), user: .init(id: Data([7]), displayName: "Joe", name: "joe"),
                pubKeyCredParams: [.init(ty: "public-key", alg: -7)], excludeList: nil, options: .init(rk: true, uv: .preferred), extensions: nil))
        case "use passkey":
            _ = try await sdk.platform().fido2().vaultAuthenticator(userInterface: Person(), credentialStore: passkeys).getAssertion(request: GetAssertionRequest(
                rpId: c["site"] as! String, clientDataHash: Data(count: 32), allowList: nil, options: .init(rk: true, uv: .preferred), extensions: nil))
        default: fatalError("no such thing: \(c)")
        }
        return NSNull()
    }
}

/// All that a value of SDK holds, for JSON.
func plain(_ value: Any) -> Any {
    let mirror = Mirror(reflecting: value)
    return switch mirror.displayStyle {
    case .optional: mirror.children.first.map { plain($0.value) } ?? NSNull()
    case .collection: mirror.children.map { plain($0.value) }
    case .struct where !(value is Date || value is Data): Dictionary(uniqueKeysWithValues: mirror.children.map { ($0.label!, plain($0.value)) })
    default: "\(value)"
    }
}

/// Says yes to everything, and wants a new login for a new passkey.
final class Person: Fido2UserInterface {
    let yes = CheckUserResult(userPresent: true, userVerified: true)
    func isVerificationEnabled() -> Bool { true }
    func checkUser(options: CheckUserOptions, hint: UiHint) async throws -> CheckUserResult { yes }
    func pickCredentialForAuthentication(availableCredentials all: [CipherView]) async throws -> CipherViewWrapper { CipherViewWrapper(cipher: all[0]) }
    func checkUserAndPickCredentialForCreation(options: CheckUserOptions, newCredential new: Fido2CredentialNewView) async throws -> CheckUserAndPickCredentialForCreationResult {
        .init(cipher: CipherViewWrapper(cipher: CipherView(fido2CredentialNewView: new, timeProvider: clock)), checkUserResult: yes)
    }
}

extension CipherView {
    func with(id: String?, name: String) -> CipherView {
        CipherView(
            id: id, organizationId: organizationId, folderId: folderId, collectionIds: collectionIds, key: id == nil ? nil : key, name: name, notes: notes,
            type: type, login: login, identity: identity, card: card, secureNote: secureNote, sshKey: sshKey, bankAccount: bankAccount,
            driversLicense: driversLicense, passport: passport, favorite: favorite, reprompt: reprompt, organizationUseTotp: organizationUseTotp, edit: edit,
            permissions: permissions, viewPassword: viewPassword, localData: localData, attachments: id == nil ? nil : attachments,
            attachmentDecryptionFailures: attachmentDecryptionFailures, fields: fields, passwordHistory: passwordHistory, creationDate: creationDate,
            deletedDate: deletedDate, revisionDate: revisionDate, archivedDate: archivedDate, partial: partial)
    }
}
