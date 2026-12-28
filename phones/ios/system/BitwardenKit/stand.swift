import Foundation
import Networking
public protocol ErrorReporter: AnyObject { func log(error: Error) }
public protocol FlightRecorder: Sendable {}
extension FlightRecorder { public func log(_ message: String, file: String = #file, line: UInt = #line) async {} }
public protocol EnvironmentService { var apiURL: URL { get }; var eventsURL: URL { get }; var identityURL: URL { get }; var fillAssistRulesURL: URL { get } }
public protocol Menuable: Equatable, Hashable { var localizedName: String { get }; static var defaultValueLocalizedName: String { get } }
extension Menuable { public static var defaultValueLocalizedName: String { "" } }
func clock_gettime_nsec_np(_ clock: Int32) -> UInt64 { fatalError("the test's clock is used") }
let CLOCK_MONOTONIC_RAW: Int32 = 4
/// Both of the phone's clocks: the one on the wall, which people set, and the one that only runs forward.
public final class Clock: CurrentTime {
    public var wall = 0.0, forward = 0.0
    public override var presentTime: Date { Date(timeIntervalSince1970: wall) }
    public override var monotonicTime: TimeInterval { forward }
}
