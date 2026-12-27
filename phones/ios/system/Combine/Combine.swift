// What the app names of Combine. Nothing here is awaited in what we run: publishers feed screens.
@_exported import Foundation
public protocol Publisher<Output, Failure> { associatedtype Output; associatedtype Failure: Error }
public struct AnyPublisher<Output, Failure: Error>: Publisher { public init() {} }
extension Publisher { public func eraseToAnyPublisher() -> AnyPublisher<Output, Failure> { AnyPublisher() } }
extension Publisher where Failure == Never { public var values: AsyncPublisher<Self> { AsyncPublisher() } }
extension Publisher { public var values: AsyncThrowingPublisher<Self> { AsyncThrowingPublisher() } }
public struct AsyncPublisher<P: Publisher>: AsyncSequence {
    public typealias Element = P.Output
    public init() {}
    public struct Iterator: AsyncIteratorProtocol { public mutating func next() async -> P.Output? { nil } }
    public func makeAsyncIterator() -> Iterator { Iterator() }
}
public struct AsyncThrowingPublisher<P: Publisher>: AsyncSequence {
    public typealias Element = P.Output
    public init() {}
    public struct Iterator: AsyncIteratorProtocol { public mutating func next() async throws -> P.Output? { nil } }
    public func makeAsyncIterator() -> Iterator { Iterator() }
}
public final class PassthroughSubject<Output, Failure: Error>: Publisher { public init() {}; public func send(_ value: Output) {} }
public final class CurrentValueSubject<Output, Failure: Error>: Publisher { public var value: Output; public init(_ value: Output) { self.value = value }; public func send(_ value: Output) { self.value = value } }
public final class AnyCancellable { public init() {} }
extension DispatchQueue { public struct SchedulerTimeType { public typealias Stride = DispatchTimeInterval } }
