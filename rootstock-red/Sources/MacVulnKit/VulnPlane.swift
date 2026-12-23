import Foundation
import MacEnumKit
import RootstockCore

func remoteAccessEnabled(_ state: CollectedState) -> Bool {
    state.network?.remoteLoginSSH == true || state.network?.screenSharingARD == true
}

/// What the sensor collectors actually saw. Only `none` may raise a rating.
enum SensorPresence {
    case present, none, unknown
}

/// "None" needs both sources collected and empty; a source that failed, was skipped or was denied
/// leaves it unknown, and so does a system extension alone, which may be a camera or a VPN.
func sensorPresence(_ state: CollectedState) -> SensorPresence {
    if sensorSeen(state) { return .present }
    let unexplained =
        (state.esf?.systemExtensionCount ?? 0) > 0
        || state.systemExtensionPaths.contains { !ESFEndpointSecurityCollector.isAppleOwnedSysext($0) }
    let denied = state.deniedCollectors.contains(ESFEndpointSecurityCollector.id)
    return state.esf != nil && productListWasRead(state) && !denied && !unexplained ? .none : .unknown
}

private func sensorSeen(_ state: CollectedState) -> Bool {
    let clientPaths = state.esf?.clientPaths ?? []
    return state.securityProducts.contains { $0.present && SecurityProductsCollector.isSensor(product: $0.name) }
        || state.esf?.edrHints.contains(where: SecurityProductsCollector.isSensor) == true
        || clientPaths.contains {
            !$0.hasSuffix(".systemextension") && !SecurityProductsCollector.isNonSensorPath($0)
        }
}

/// The product list holds hits only, so the collector's note is what shows that it ran.
func productListWasRead(_ state: CollectedState) -> Bool {
    let note = state.collectorNotes[SecurityProductsCollector.id]
    return note?.hasPrefix(SecurityProductsCollector.readNotePrefix) == true
        && !state.deniedCollectors.contains(SecurityProductsCollector.id)
}

/// Shared posture signals used by remote-compound vectors.
///
/// These vectors are assessment-only: the signals rank observed local surfaces and never
/// enable a service, access protected data, or simulate a remote session.
struct RemoteCompoundSignals: Sendable {
    let remote: Bool
    /// The assessing process's own access: evidence only, never a rating.
    let fullDiskAccess: Bool
    let sensorThin: Bool

    init(state: CollectedState) {
        remote = remoteAccessEnabled(state)
        fullDiskAccess = state.tcc?.fullDiskAccessLikely == true
        sensorThin = sensorPresence(state) == .none
    }
}

struct PlaneSignal: Sendable {
    let name: String
    let isPresent: Bool
}

func presentPlaneNames(_ signals: [PlaneSignal]) -> [String] {
    signals.compactMap { $0.isPresent ? $0.name : nil }
}

func clusterAmplifierLabels(state: CollectedState) -> [String] {
    var labels: [String] = []
    if remoteAccessEnabled(state) { labels.append("remote") }
    if state.tcc?.fullDiskAccessLikely == true { labels.append("fda") }
    if state.protections?.sipEnabled == false { labels.append("sip_off") }
    if state.protections?.gatekeeperEnabled == false { labels.append("gk_off") }
    if sensorPresence(state) == .none { labels.append("sensor_gap") }
    return labels
}

func hasPlaneSurface<T>(
    _ surface: T?,
    isPresent: (T) -> Bool?,
    primaryCount: (T) -> Int,
    secondaryCount: (T) -> Int
) -> Bool {
    guard let surface else { return false }
    return isPresent(surface) == true || primaryCount(surface) > 0 || secondaryCount(surface) > 0
}

enum VectorEvidence {
    static func paths(_ paths: [String], type: String, detail: String, limit: Int) -> [Evidence] {
        paths.prefix(limit).map { path in
            Evidence(type: type, path: path, detail: detail)
        }
    }

    static func notes(_ notes: [String], type: String, limit: Int) -> [Evidence] {
        notes.prefix(limit).map { note in
            Evidence(type: type, detail: note)
        }
    }
}
