// What a personal vault never uses of the app: the few functions that sync and saves call, and nothing behind them.
import BitwardenKit
import BitwardenSdk
import Combine
import Foundation
import Networking
import UserNotifications

protocol AppContextHelper {}
protocol Fido2UserVerifiableCipherView {}
enum VaultListGroup: Equatable, Hashable { case archive, bankAccount, card, collection(id: String, name: String, organizationId: String), driversLicense, folder(id: String, name: String), identity, login, noFolder, passport, secureNote, sshKey, totp, trash }
class ServerCommunicationConfigClientSingleton {}
struct SSOCookieVendorRequestHandler: RequestHandler {
    init(serverCommunicationConfigClientSingleton: @escaping () -> ServerCommunicationConfigClientSingleton?) {}
    func handle(_ request: inout HTTPRequest) async throws -> HTTPRequest { request }
}
struct SSOCookieVendorResponseHandler: ResponseHandler {
    init(serverCommunicationConfigClientSingleton: @escaping () -> ServerCommunicationConfigClientSingleton?) {}
    func handle(_ response: inout HTTPResponse, for request: HTTPRequest, retryWith: ((HTTPRequest) async throws -> HTTPResponse)?) async throws -> HTTPResponse { response }
}
protocol FillAssistRepository { func syncRules() async }
protocol OrganizationService {
    func initializeOrganizationCrypto(organizations: [Organization]) async throws
    func replaceOrganizations(_ organizations: [ProfileOrganizationResponseModel], userId: String) async throws
}
protocol CollectionService {
    func fetchAllCollections(includeReadOnly: Bool) async throws -> [Collection]
    func replaceCollections(_ collections: [CollectionDetailsResponseModel], userId: String) async throws
}
protocol KeyConnectorService { func userNeedsMigration() async throws -> Bool; func getManagingOrganization() async throws -> Organization? }
struct SessionTimeoutPolicy { var timeoutAction: SessionTimeoutAction?; var timeoutType: SessionTimeoutType?; var timeoutValue: SessionTimeoutValue? }
protocol PolicyService {
    func fetchTimeoutPolicyValues() async throws -> SessionTimeoutPolicy?
    func getEarliestOrganizationApplyingPolicy(_ policy: PolicyType) async -> String?
    func replacePolicies(_ policies: [PolicyResponseModel], userId: String) async throws
}
protocol SettingsService { func replaceEquivalentDomains(_ domains: DomainsResponseModel?, userId: String) async throws }
struct Kept { var revisionDate: Date }
protocol SendService {
    func deleteSendWithLocalStorage(id: String) async throws
    func fetchSend(id: String) async throws -> Kept?
    func replaceSends(_ sends: [SendResponseModel], userId: String) async throws
    func syncSendWithServer(id: String) async throws
}
protocol UserSessionStateService { func getVaultTimeout() async throws -> SessionTimeoutValue; func setVaultTimeout(_ value: SessionTimeoutValue) async throws }
protocol VaultTimeoutService { func isLocked(userId: String) async -> Bool }
struct PasswordHistoryData { var password: String?; var lastUsedDate: Date? }
// Core Data keeps an item as the JSON that the app makes of it
struct CipherData { var model: CipherDetailsResponseModel? }
struct FolderData { var id: String?; var model: FolderResponseModel? }

protocol CipherDataStore {
    func cipherCount(userId: String) async throws -> Int
    func deleteCipher(id: String, userId: String) async throws
    func fetchAllCiphers(userId: String) async throws -> [Cipher]
    func fetchCipher(withId id: String, userId: String) async throws -> Cipher?
    func hasPersonalCiphers(userId: String) async throws -> Bool
    func replaceCiphers(_ ciphers: [Cipher], userId: String) async throws
    func upsertCipher(_ cipher: Cipher, userId: String) async throws
    func cipherPublisher(userId: String) -> AnyPublisher<[Cipher], Error>
    func cipherChangesPublisher(userId: String) -> AnyPublisher<CipherChange, Never>
}
protocol FolderDataStore {
    func deleteFolder(id: String, userId: String) async throws
    func fetchAllFolders(userId: String) async throws -> [Folder]
    func fetchFolder(id: String, userId: String) async throws -> Folder?
    func replaceFolders(_ folders: [Folder], userId: String) async throws
    func upsertFolder(_ folder: Folder, userId: String) async throws
    func folderPublisher(userId: String) -> AnyPublisher<[Folder], Error>
}
protocol KeychainRepository {
    func getAccessToken(userId: String) async throws -> String
    func getRefreshToken(userId: String) async throws -> String
    func setAccessToken(_ value: String, userId: String) async throws
    func setRefreshToken(_ value: String, userId: String) async throws
}
protocol StateService {
    func doesActiveAccountHavePremium() async -> Bool
    func isAuthenticated() async throws -> Bool
    func getAccount(userId: String?) async throws -> Account
    func setLoginRequest(_ value: LoginRequestNotification?) async
    func setNotificationsLastRegistrationDate(_ date: Date?) async throws
    func getActiveAccount() async throws -> Account
    func getActiveAccountId() async throws -> String
    func getAccessTokenExpirationDate() async throws -> Date?
    func setAccessTokenExpirationDate(_ date: Date?, userId: String) async
    func getLastSyncTime(userId: String) async throws -> Date?
    func setLastSyncTime(_ date: Date?, userId: String) async throws
    func getLastSyncMonotonicTime(userId: String) async throws -> TimeInterval?
    func setLastSyncMonotonicTime(_ time: TimeInterval?, userId: String) async throws
    func getTimeoutAction() async throws -> SessionTimeoutAction
    func setTimeoutAction(action: SessionTimeoutAction) async throws
    func setAccountCryptographicState(_ state: WrappedAccountCryptographicState, userId: String) async throws
    func setAccountMasterPasswordUnlock(_ unlock: MasterPasswordUnlockResponseModel, userId: String) async
    func setUsesKeyConnector(_ uses: Bool, userId: String) async throws
    func setV2UpgradeToken(_ token: V2UpgradeToken?, userId: String) async
    func updateProfile(from profile: ProfileResponseModel, userId: String) async
}
/// Class of app with that name, without what feeds screens.
final class DefaultVaultRepository {
    let clientService: ClientService, cipherService: CipherService, stateService: StateService
    init(_ client: ClientService, _ ciphers: CipherService, _ state: StateService) { (clientService, cipherService, stateService) = (client, ciphers, state) }
    // app's: addCipher, updateCipher, shouldUnarchiveCipherOnUpdate
}
struct OrganizationData { var model: ProfileOrganizationResponseModel? }
protocol AuthRepository { func logout(userId: String?, userInitiated: Bool) async throws }
protocol AuthService { func getPendingLoginRequest(withId id: String?) async throws -> [LoginRequest] }
protocol BillingService { func premiumStatusChanged() async }
enum Flag { case noLogoutOnKdfChange }
protocol ConfigService { func getFeatureFlag(_ flag: Flag) async -> Bool }
protocol RefreshableAPIService { func refreshAccessToken() async throws }
enum StateServiceError: Error { case noAccounts, noActiveAccount }
