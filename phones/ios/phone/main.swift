// App's own code as one phone. Commands come line by line on stdin, what app does goes out the same way.
import BitwardenKit
@testable import BitwardenSdk
@testable import BitwardenShared
import Combine
import Foundation
import Networking
import UIKit

typealias Words = [String: Any]
setvbuf(stdout, nil, _IOLBF, 0)
// SDK's log goes there too
initLogger(callback: nil, level: nil, platformLogger: false)
func say(_ what: Words) {
    print(String(decoding: try! JSONSerialization.data(withJSONObject: what, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self))
}
func open(_ json: Data) -> Any { try! JSONSerialization.jsonObject(with: json) }

/// All tasks of app run here, piece by piece, in order they were asked for: same commands = same run.
nonisolated(unsafe) var pieces: [UnownedJob] = []
typealias Hook = @convention(thin) (UnownedJob, @convention(thin) (UnownedJob) -> Void) -> Void
dlsym(dlopen(nil, 0), "swift_task_enqueueGlobal_hook")!.assumingMemoryBound(to: Hook?.self).pointee = { job, _ in pieces.append(job) }
func settle() { while !pieces.isEmpty { pieces.removeFirst().runSynchronously(on: MainActor.sharedUnownedExecutor) } }

/// Places where app waits for leave to go on. System freezes app = none comes. System ends app = none ever will.
nonisolated(unsafe) var waits: [Int: UnsafeContinuation<Words, Never>] = [:]
nonisolated(unsafe) var last = 0
func wait(_ what: Words) async -> Words {
    await withUnsafeContinuation {
        last += 1
        waits[last] = $0
        say(what.merging(["at": last]) { old, _ in old })
    }
}
func kept(_ what: String) async { _ = await wait(["kept": what]) }

final class Wire: HTTPClient {
    func send(_ r: HTTPRequest) async throws -> HTTPResponse {
        let path = r.url.absoluteString.dropFirst(home.absoluteString.count - 1)
        let answer = await wait(["ask": "\(r.method.rawValue) \(path)", "head": r.headers, "body": String(decoding: r.body ?? Data(), as: UTF8.self)])
        guard let status = answer["status"] as? Int else { throw URLError(.networkConnectionLost) }
        return HTTPResponse(url: r.url, statusCode: status, headers: [:], body: Data((answer["body"] as! String).utf8), requestID: r.requestID)
    }
    func download(from r: URLRequest) async throws -> URL { throw URLError(.networkConnectionLost) }
}

struct Missing: Error {}
let home = URL(string: "http://server/")!

/// What app keeps, and services that a personal vault never uses. Each write waits: system may end app before next one.
final class Disk: StateService, KeychainRepository, CipherDataStore, FolderDataStore, AppIDSettingsStore, ActiveAccountStateProvider,
    EnvironmentService, ErrorReporter, FlightRecorder, AppContextHelper, ClientManagedTokens, FillAssistRepository, OrganizationService, CollectionService,
    KeyConnectorService, PolicyService, SettingsService, SendService, UserSessionStateService, VaultTimeoutService, AuthRepository, AuthService,
    BillingService, ConfigService, SyncServiceDelegate, @unchecked Sendable
{
    var appID: String?
    var account: BitwardenShared.Account?, access: String?, refresh: String?, expires: Date?, synced: Date?, forward: TimeInterval?
    // Core Data keeps items as JSON that app makes of them
    var ciphers: [String: Data] = [:], folders: [String: Data] = [:]
    init(_ device: String) { appID = device }

    let apiURL = home.appendingPathComponent("api"), identityURL = home.appendingPathComponent("identity")
    let eventsURL = home.appendingPathComponent("events"), fillAssistRulesURL = home
    func log(error: Error) {}

    func isAuthenticated() async throws -> Bool { access != nil }
    func getAccount(userId: String?) async throws -> BitwardenShared.Account { guard let account else { throw StateServiceError.noAccounts }; return account }
    func getActiveAccount() async throws -> BitwardenShared.Account { guard let account else { throw StateServiceError.noActiveAccount }; return account }
    func getActiveAccountId() async throws -> String { try await getActiveAccount().profile.userId }
    func setLoginRequest(_ value: LoginRequestNotification?) async {}
    func setNotificationsLastRegistrationDate(_ date: Date?) async throws {}
    func getAccessTokenExpirationDate() async throws -> Date? { expires }
    func setAccessTokenExpirationDate(_ date: Date?, userId: String) async { expires = date; await kept("expiration") }
    func getLastSyncTime(userId: String) async throws -> Date? { synced }
    func setLastSyncTime(_ date: Date?, userId: String) async throws { synced = date; await kept("last sync") }
    func getLastSyncMonotonicTime(userId: String) async throws -> TimeInterval? { forward }
    func setLastSyncMonotonicTime(_ time: TimeInterval?, userId: String) async throws { forward = time; await kept("last sync") }
    func doesActiveAccountHavePremium() async -> Bool { true }
    func getTimeoutAction() async throws -> SessionTimeoutAction { .lock }
    func setTimeoutAction(action: SessionTimeoutAction) async throws {}
    func setAccountCryptographicState(_ state: WrappedAccountCryptographicState, userId: String) async throws {}
    func setAccountMasterPasswordUnlock(_ unlock: MasterPasswordUnlockResponseModel, userId: String) async {}
    func setUsesKeyConnector(_ uses: Bool, userId: String) async throws {}
    func setV2UpgradeToken(_ token: V2UpgradeToken?, userId: String) async {}
    func updateProfile(from profile: ProfileResponseModel, userId: String) async { account?.profile.stamp = profile.securityStamp; await kept("profile") }

    func getAccessToken() async -> String? { access }
    func getAccessToken(userId: String) async throws -> String { guard let access else { throw Missing() }; return access }
    func getRefreshToken(userId: String) async throws -> String { guard let refresh else { throw Missing() }; return refresh }
    func setAccessToken(_ value: String, userId: String) async throws { access = value; await kept("access token") }
    func setRefreshToken(_ value: String, userId: String) async throws { refresh = value; await kept("refresh token") }

    func pack(_ c: Cipher) throws -> Data { try JSONEncoder().encode(CipherDetailsResponseModel(cipher: c)) }
    func unpack(_ json: Data) throws -> Cipher { try Cipher(responseModel: JSONDecoder().decode(CipherDetailsResponseModel.self, from: json)) }
    func cipherCount(userId: String) async throws -> Int { ciphers.count }
    func deleteCipher(id: String, userId: String) async throws { ciphers[id] = nil; await kept("item") }
    func fetchAllCiphers(userId: String) async throws -> [Cipher] { try ciphers.sorted { $0.key < $1.key }.map { try unpack($0.value) } }
    func fetchCipher(withId id: String, userId: String) async throws -> Cipher? { try ciphers[id].map(unpack) }
    func hasPersonalCiphers(userId: String) async throws -> Bool { !ciphers.isEmpty }
    func replaceCiphers(_ all: [Cipher], userId: String) async throws { ciphers = try Dictionary(uniqueKeysWithValues: all.map { ($0.id!, try pack($0)) }); await kept("items") }
    func upsertCipher(_ c: Cipher, userId: String) async throws { ciphers[c.id!] = try pack(c); await kept("item") }
    func cipherPublisher(userId: String) -> AnyPublisher<[Cipher], Error> { AnyPublisher() }
    func cipherChangesPublisher(userId: String) -> AnyPublisher<CipherChange, Never> { AnyPublisher() }

    func pack(_ f: Folder) throws -> Data { try JSONEncoder().encode(FolderResponseModel(id: f.id!, name: f.name, revisionDate: f.revisionDate)) }
    func unpack(_ json: Data) throws -> Folder { try Folder(folderResponseModel: JSONDecoder().decode(FolderResponseModel.self, from: json)) }
    func deleteFolder(id: String, userId: String) async throws { folders[id] = nil; await kept("folder") }
    func fetchAllFolders(userId: String) async throws -> [Folder] { try folders.sorted { $0.key < $1.key }.map { try unpack($0.value) } }
    func fetchFolder(id: String, userId: String) async throws -> Folder? { try folders[id].map(unpack) }
    func replaceFolders(_ all: [Folder], userId: String) async throws { folders = try Dictionary(uniqueKeysWithValues: all.map { ($0.id!, try pack($0)) }); await kept("folders") }
    func upsertFolder(_ f: Folder, userId: String) async throws { folders[f.id!] = try pack(f); await kept("folder") }
    func folderPublisher(userId: String) -> AnyPublisher<[Folder], Error> { AnyPublisher() }

    func syncRules() async {}
    func initializeOrganizationCrypto(organizations: [Organization]) async throws {}
    func replaceOrganizations(_ organizations: [ProfileOrganizationResponseModel], userId: String) async throws {}
    func fetchAllCollections(includeReadOnly: Bool) async throws -> [Collection] { [] }
    func replaceCollections(_ collections: [CollectionDetailsResponseModel], userId: String) async throws {}
    func userNeedsMigration() async throws -> Bool { false }
    func getManagingOrganization() async throws -> Organization? { nil }
    func fetchTimeoutPolicyValues() async throws -> SessionTimeoutPolicy? { nil }
    func getEarliestOrganizationApplyingPolicy(_ policy: BitwardenShared.PolicyType) async -> String? { nil }
    func replacePolicies(_ policies: [PolicyResponseModel], userId: String) async throws {}
    func replaceEquivalentDomains(_ domains: DomainsResponseModel?, userId: String) async throws {}
    func deleteSendWithLocalStorage(id: String) async throws {}
    func fetchSend(id: String) async throws -> Kept? { nil }
    func replaceSends(_ sends: [SendResponseModel], userId: String) async throws {}
    func syncSendWithServer(id: String) async throws {}
    func getVaultTimeout() async throws -> SessionTimeoutValue { .fifteenMinutes }
    func setVaultTimeout(_ value: SessionTimeoutValue) async throws {}
    func isLocked(userId: String) async -> Bool { false }
    func getPendingLoginRequest(withId id: String?) async throws -> [BitwardenShared.LoginRequest] { [] }
    func premiumStatusChanged() async {}
    func getFeatureFlag(_ flag: Flag) async -> Bool { false }
    func logout(userId: String?, userInitiated: Bool) async throws {
        (account, access, refresh, expires, synced, forward, ciphers, folders) = (nil, nil, nil, nil, nil, nil, [:], [:])
    }
    func migrateVaultToMyItems(organizationId: String) {}
    func onFetchSyncSucceeded(userId: String) async {}
    func removeMasterPassword(organizationName: String, organizationId: String, keyConnectorUrl: String) {}
    func securityStampChanged(userId: String) async { try? await logout(userId: userId, userInitiated: true) }
    func setMasterPassword(orgIdentifier: String) async {}
}

/// As `AppProcessor.onRefreshTokenError`, which needs all of app's screens.
final class SignOut: AccountTokenProviderDelegate {
    func onRefreshTokenError(error: Error) async throws {
        if case IdentityTokenRefreshRequestError.invalidGrant = error {
            try await disk.logout(userId: nil, userInitiated: true)
        } else if let error = error as? ResponseValidationError, [401, 403].contains(error.response.statusCode) {
            try await disk.logout(userId: nil, userInitiated: true)
        }
    }
}
struct Refresh: RefreshableAPIService {
    let tokens: DefaultAccountTokenProvider
    func refreshAccessToken() async throws { _ = try await tokens.refreshToken() }
}

let clock = Clock()
var disk: Disk!

/// App from its start to its end. `disk` outlives it.
final class App {
    let api: APIService, ciphers: DefaultCipherService, folders: DefaultFolderService, sync: DefaultSyncService, news: DefaultNotificationService
    let ids: AppIDService, tokens: DefaultTokenService, signOut = SignOut()
    let sdk: Sdk, vault: DefaultVaultRepository, passkeys: Fido2CredentialStoreService
    var asked: (AuthRequestResponse, id: String)?

    init() async {
        let (wire, version) = (Wire(), Bundle.main.appVersion)
        let agent = UserAgentBuilder(appName: "Bitwarden_Mobile", appVersion: version, systemDevice: UIDevice.current)
        ids = AppIDService(appIDSettingsStore: disk)
        sdk = Sdk(await DefaultClientBuilder(appIDService: ids, environmentService: disk, tokenProvider: disk, userAgentBuilder: agent).buildClient())
        tokens = DefaultTokenService(errorReporter: disk, keychainRepository: disk, stateService: disk)
        let identity = HTTPServiceBuilder(
            client: wire, defaultHeadersRequestHandler: DefaultHeadersRequestHandler(appVersion: version, userAgentBuilder: agent),
            deviceIdentifierRequestHandler: DeviceIdentifierRequestHandler(appIDService: ids), loggers: [],
            ssoCookieVendorRequestHandler: SSOCookieVendorRequestHandler { nil }, ssoCookieVendorResponseHandler: SSOCookieVendorResponseHandler { nil }
        ).makeService(baseURLGetter: { disk.identityURL }, includeDeviceIdentifier: true)
        let provider = DefaultAccountTokenProvider(
            activeAccountStateProvider: disk, errorReporter: disk, httpService: identity, timeProvider: clock, tokenService: tokens)
        api = APIService(
            accountTokenProvider: provider, activeAccountStateProvider: disk, appIDService: ids, client: wire, environmentService: disk, errorReporter: disk,
            flightRecorder: disk, serverCommunicationConfigClientSingleton: { nil }, stateService: disk, tokenService: tokens, userAgentBuilder: agent)
        ciphers = DefaultCipherService(cipherAPIService: api, cipherDataStore: disk, fileAPIService: api, stateService: disk)
        folders = DefaultFolderService(folderAPIService: api, folderDataStore: disk, stateService: disk)
        sync = DefaultSyncService(
            accountAPIService: api, appContextHelper: disk, cipherService: ciphers, clientService: sdk, collectionService: disk, fillAssistRepository: disk,
            flightRecorder: disk, folderService: folders, keyConnectorService: disk, organizationService: disk, policyService: disk, sendService: disk,
            settingsService: disk, stateService: disk, syncAPIService: api, timeProvider: clock, userSessionStateService: disk, vaultTimeoutService: disk)
        sync.delegate = disk
        news = DefaultNotificationService(
            appIDService: ids, authRepository: disk, authService: disk, billingService: disk, configService: disk, errorReporter: disk, flightRecorder: disk,
            notificationAPIService: api, refreshableApiService: Refresh(tokens: provider), stateService: disk, syncService: sync)
        vault = DefaultVaultRepository(sdk, ciphers, disk)
        passkeys = Fido2CredentialStoreService(cipherService: ciphers, clientService: sdk, errorReporter: disk, stateService: disk, syncService: sync)
        await provider.setDelegate(delegate: signOut)
    }

    func signIn(_ email: String, code: String, request: String?) async throws -> IdentityTokenResponseModel {
        let answer = try await api.getIdentityToken(IdentityTokenRequestModel(
            authenticationMethod: .password(username: email, password: code), deeplinkScheme: "https",
            deviceInfo: DeviceInfo(identifier: await ids.getOrCreateAppID(), name: "iPhone"), loginRequestId: request))
        disk.account = try BitwardenShared.Account(identityTokenResponseModel: answer, environmentURLs: nil)
        let end = clock.presentTime.addingTimeInterval(TimeInterval(answer.expiresIn))
        try await tokens.setTokens(accessToken: answer.accessToken, refreshToken: answer.refreshToken, expirationDate: end)
        return answer
    }

    /// What person or push message wants. Returns what person sees of it.
    func act(_ c: Words) async throws -> Any {
        let id = c["id"] as? String ?? "", me = disk.account?.profile.userId ?? ""
        func own() throws -> Cipher { guard let item = disk.ciphers[id] else { throw Missing() }; return try disk.unpack(item) }
        // screens change a copy
        func with(_ name: String, _ value: Any) throws -> Cipher {
            let copy = (open(try disk.pack(own())) as! Words).merging([name: value]) { $1 }
            return try disk.unpack(JSONSerialization.data(withJSONObject: copy))
        }
        switch c["do"] as! String {
        case "sign in":
            _ = try await signIn(c["email"] as! String, code: c["code"] as! String, request: c["request"] as? String)
        case "open": try await sync.fetchSync(forceSync: false, isPeriodic: true)
        case "pull": try await sync.fetchSync(forceSync: false, isPeriodic: false)
        case "sync": try await sync.fetchSync(forceSync: true, isPeriodic: false)
        case "push": await news.messageReceived(["data": c["data"]!], notificationDismissed: nil, notificationTapped: nil)
        case "add": _ = try await ciphers.addCipherWithServer(with("data", c["data"]!), encryptedByKeyId: nil, encryptedFor: me)
        case "edit": try await ciphers.updateCipherWithServer(with("data", c["data"]!), encryptedByKeyId: nil, encryptedFor: me)
        // VaultRepository hands these on with date it sets itself
        case "trash": try await ciphers.softDeleteCipherWithServer(id: id, with("deletedDate", clock.presentTime.timeIntervalSinceReferenceDate))
        case "restore": try await ciphers.restoreCipherWithServer(id: id, with("deletedDate", NSNull()))
        case "archive": try await ciphers.archiveCipherWithServer(id: id, own())
        case "unarchive": try await ciphers.unarchiveCipherWithServer(id: id, own())
        case "delete": try await ciphers.deleteCipherWithServer(id: id)
        case "add folder": _ = try await folders.addFolderWithServer(name: c["name"] as! String)
        case "rename folder": try await folders.editFolderWithServer(id: id, name: c["name"] as! String)
        case "delete folder": try await folders.deleteFolderWithServer(id: id)
        default: return try await reads(c)
        }
        return NSNull()
    }
}

nonisolated(unsafe) var app: App!
func start() { Task { app = await App() }; settle() }
while let line = readLine() {
    let c = open(Data(line.utf8)) as! Words
    switch c["do"] as! String {
    case "new": (waits, disk) = ([:], Disk(c["device"] as! String)); start()
    case "clock": (clock.wall, clock.forward) = (c["wall"] as! Double, c["forward"] as! Double)
    case "go": waits.removeValue(forKey: c["at"] as! Int)!.resume(returning: c)
    case "end": waits = [:]; start()
    case "state":
        let names = disk.folders.mapValues { (open($0) as! Words)["name"]! }
        let state: Words = ["signedIn": disk.account != nil, "ciphers": disk.ciphers.mapValues(open), "folders": names, "synced": disk.synced?.timeIntervalSince1970 ?? 0]
        say(["state": state])
    default:
        let n = c["n"]!, now = app!
        Task { do { say(["done": n, "what": try await now.act(c)]) } catch { say(["failed": n, "why": "\(error)"]) } }
    }
    settle()
    say(["idle": 1])
}
