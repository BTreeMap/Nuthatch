@_exported import Foundation
// Nothing that we run hashes.
public struct Digest: Sequence { public func makeIterator() -> IndexingIterator<[UInt8]> { [].makeIterator() } }
public protocol HashFunction { associatedtype Digest: Sequence where Digest.Element == UInt8; init(); static func hash<D: DataProtocol>(data: D) -> Digest }
extension HashFunction { public static func hash<D: DataProtocol>(data: D) -> CryptoKit.Digest { fatalError("no hash here") } }
public struct SHA256: HashFunction { public typealias Digest = CryptoKit.Digest; public init() {} }
public enum Insecure {
    public struct SHA1: HashFunction { public typealias Digest = CryptoKit.Digest; public init() {} }
    public struct MD5: HashFunction { public typealias Digest = CryptoKit.Digest; public init() {} }
}
