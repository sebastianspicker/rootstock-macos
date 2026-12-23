import Darwin
import Foundation

/// A root run cannot see a user's session state: keychain, trust settings and preferences
/// answer for root instead.
public enum SudoSession {
    /// The user whose session state is out of reach when running as root, else nil: the one
    /// behind `sudo`, or, without `SUDO_UID` (`sudo su -`, MDM, LaunchDaemon), the logged-in user.
    public static func invokingUser(
        effectiveUID: uid_t = geteuid(),
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String? {
        guard effectiveUID == 0 else { return nil }
        guard let text = environment["SUDO_UID"], let uid = uid_t(text), uid != 0 else {
            return "the logged-in user"
        }
        return environment["SUDO_USER"] ?? "uid \(uid)"
    }

    public static func notCollected(_ what: String, for user: String) -> String {
        "\(what) not collected for \(user): as root it would be read from root instead"
    }
}
