@_exported import Foundation
public enum UNAuthorizationStatus { case notDetermined, denied, authorized }
public struct UNAuthorizationOptions: OptionSet { public let rawValue: Int; public init(rawValue: Int) { self.rawValue = rawValue } }
public struct UNNotificationSettings { public var authorizationStatus = UNAuthorizationStatus.authorized }
public class UNMutableNotificationContent { public var title = "", body = "", categoryIdentifier = "", userInfo: [AnyHashable: Any] = [:]; public init() {} }
public struct UNNotificationActionOptions: OptionSet { public let rawValue: Int; public init(rawValue: Int) { self.rawValue = rawValue }; public static let foreground = UNNotificationActionOptions(rawValue: 1) }
public struct UNNotificationAction { public init(identifier: String, title: String, options: UNNotificationActionOptions) {} }
public struct UNNotificationCategoryOptions: OptionSet { public let rawValue: Int; public init(rawValue: Int) { self.rawValue = rawValue }; public static let customDismissAction = UNNotificationCategoryOptions(rawValue: 1) }
public struct UNNotificationCategory: Hashable { public init(identifier: String, actions: [UNNotificationAction], intentIdentifiers: [String], options: UNNotificationCategoryOptions) {} }
public class UNNotificationRequest { public init(identifier: String, content: UNMutableNotificationContent, trigger: Int?) {} }
public class UNUserNotificationCenter {
    public static func current() -> UNUserNotificationCenter { UNUserNotificationCenter() }
    public func notificationSettings() async -> UNNotificationSettings { UNNotificationSettings() }
    public func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool { true }
    public func setNotificationCategories(_ categories: Set<UNNotificationCategory>) {}
    public func add(_ request: UNNotificationRequest) async throws {}
}
