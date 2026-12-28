@_exported import Foundation
public struct Color { public init(hex: String) {} }
// Newer Foundation of iOS
public struct URLStrategy { public static let url = URLStrategy() }
extension URL { public init(_ text: String, strategy: URLStrategy) throws { guard let url = URL(string: text) else { throw URLError(.badURL) }; self = url } }
