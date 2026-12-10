import Foundation

/// Compile-time documentation of product non-goals.
/// These are not APIs to implement.
public enum NonGoals {
    /// AUTH/block mode as default.
    public static let authBlockDefaultOn = false

    public static let messagingForbidden: [String] = [
        "undetectable agent",
        "bypass TCC",
        "defeat SIP",
        "crack FileVault",
        "replace CrowdStrike",
        "AI SOC auto-remediates everything",
        "complete Mac forensics - all artifacts",
    ]
}

/// Product version string for manifests and CLI.
public enum RootstockBlueVersion {
    public static let string = "0.4.0-dfir"
    public static let casePackageFormat = 0
}
