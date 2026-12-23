import Foundation
import Models
import RootstockMacFacts
import HostCommand

/// Scans installed MDM configuration profiles and extracts TCC policy payloads.
///
/// Uses `/usr/bin/profiles -C -o stdout-xml` (computer-level) and
/// `/usr/bin/profiles -L -o stdout-xml` (user-level).
/// Neither command requires root privileges for listing.
struct MDMProfileScanner {
    var invokingUser = SudoSession.invokingUser()
    var run: ShellCommand = ShellCommandRunner.run

    func scan() -> (profiles: [MDMProfile], errors: [String]) {
        var profiles: [MDMProfile] = []
        var errors: [String] = []

        // Computer-level profiles
        let (computerProfiles, computerErrors) = runProfiles(args: ["-C", "-o", "stdout-xml"])
        profiles.append(contentsOf: computerProfiles)
        errors.append(contentsOf: computerErrors)

        // User-level profiles (typically empty unless user profiles are installed)
        if let invokingUser {
            errors.append(SudoSession.notCollected("User configuration profiles", for: invokingUser))
        } else {
            let (userProfiles, userErrors) = runProfiles(args: ["-L", "-o", "stdout-xml"])
            profiles.append(contentsOf: userProfiles)
            errors.append(contentsOf: userErrors)
        }

        return (profiles, errors)
    }

    // MARK: - Private

    private func runProfiles(args: [String]) -> ([MDMProfile], [String]) {
        let profilesPath = "/usr/bin/profiles"
        guard FileManager.default.isExecutableFile(atPath: profilesPath) else {
            return ([], ["profiles command not available at \(profilesPath)"])
        }

        let outcome = run(profilesPath, args, 15)
        guard case .success(let result) = outcome else {
            return (
                [],
                ["profiles \(args.joined(separator: " ")) failed: \(outcome.failureDescription ?? "command failure")"]
            )
        }

        let data = Data(result.stdout.utf8)

        // Empty output = no profiles installed for this scope
        guard !data.isEmpty else { return ([], []) }

        return parseProfilesXML(data)
    }

    /// Parse the XML plist output from `profiles -C -o stdout-xml`.
    /// Internal (not private) so tests can call it directly with fixture data.
    func parseProfilesXML(_ data: Data) -> ([MDMProfile], [String]) {
        var format = PropertyListSerialization.PropertyListFormat.xml
        guard let plist = try? PropertyListSerialization.propertyList(
            from: data, options: [], format: &format
        ), let dict = plist as? [String: Any] else {
            return ([], ["Failed to parse profiles plist output"])
        }

        // `_computerlevel` holds the computer profiles; user profiles are keyed by account name.
        let entries = dict.keys.sorted().flatMap { dict[$0] as? [[String: Any]] ?? [] }
        let profiles = entries.compactMap(parseProfile)
        let empty = dict.values.allSatisfy { ($0 as? [Any])?.isEmpty == true }
        if profiles.isEmpty, !empty {
            return ([], ["No configuration profile recognized in profiles plist output"])
        }

        return (profiles, [])
    }

    // MARK: - Profile parsing

    private func parseProfile(from dict: [String: Any]) -> MDMProfile? {
        guard let identifier = dict["ProfileIdentifier"] as? String,
              !identifier.isEmpty else { return nil }

        let displayName  = (dict["ProfileDisplayName"] as? String)?.nonBlank ?? identifier
        let organization = dict["ProfileOrganization"] as? String
        let installDate  = dict["ProfileInstallDate"] as? String

        let tccPolicies = parseTCCPolicies(from: dict)

        return MDMProfile(
            identifier: identifier,
            displayName: displayName,
            organization: organization,
            installDate: installDate,
            tccPolicies: tccPolicies
        )
    }

    /// Extract TCC policies from a profile's PayloadItems array.
    private func parseTCCPolicies(from profileDict: [String: Any]) -> [TCCPolicy] {
        guard let payloadItems = profileDict["ProfileItems"] as? [[String: Any]] else {
            return []
        }

        return payloadItems.flatMap { item in
            tccServices(from: item).flatMap { service, entriesAny in
                policiesByService(service: service, entriesAny: entriesAny)
            }
        }
    }

    private func tccServices(from item: [String: Any]) -> [String: Any] {
        guard let payloadType = item["PayloadType"] as? String,
              payloadType == MacSecurityPaths.pppcPayloadType,
              let payloadContent = item["PayloadContent"] as? [String: Any],
              let services = payloadContent["Services"] as? [String: Any] else {
            return [:]
        }
        return services
    }

    private func policiesByService(service: String, entriesAny: Any) -> [TCCPolicy] {
        guard let entries = entriesAny as? [[String: Any]] else { return [] }
        return entries.compactMap { policy(service: service, entry: $0) }
    }

    /// Builds a policy from a PPPC entry. `IdentifierType` may be `bundleID` or
    /// `path`; the identifier is kept as given. Entries whose decision cannot be
    /// determined are skipped, because `TCCPolicy.allowed` has no unknown state
    /// and defaulting to "denied" would misreport the profile.
    private func policy(service: String, entry: [String: Any]) -> TCCPolicy? {
        guard service.nonBlank != nil,
              let identifier = (entry["Identifier"] as? String)?.nonBlank,
              let identifierType = entry["IdentifierType"] as? String,
              identifierType == "bundleID" || identifierType == "path",
              let allowed = allowedDecision(from: entry) else {
            return nil
        }

        return TCCPolicy(
            service: service,
            clientBundleId: identifier,
            allowed: allowed
        )
    }

    /// Reads the legacy `Allowed` key, then the `Authorization` key
    /// (`Allow` / `Deny`). Returns nil when neither gives a definite decision
    /// (including `AllowStandardUserToSetSystemService`, which grants nothing itself).
    private func allowedDecision(from entry: [String: Any]) -> Bool? {
        if let allowed = boolValue(from: entry["Allowed"]) {
            return allowed
        }
        switch entry["Authorization"] as? String {
        case "Allow": return true
        case "Deny": return false
        default: return nil
        }
    }

    private func boolValue(from value: Any?) -> Bool? {
        if let boolValue = value as? Bool {
            return boolValue
        }
        if let numberValue = value as? Int {
            return numberValue != 0
        }
        return nil
    }
}
