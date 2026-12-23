extension ShellOutcome {
    /// State of a `launchctl print <domain>/<label>` query. Exit 0 is loaded. The reply for a
    /// service that is not loaded starts with "Bad request." and exits 113. A refused query
    /// and every other reply leave the state unknown.
    public var launchdServiceLoaded: Bool? {
        switch self {
        case .success:
            return true
        case .nonZeroExit(let result):
            let output = result.stdout + result.stderr
            if output.contains("Operation not permitted") { return nil }
            return result.terminationStatus == 113 || output.contains("Could not find service") ? false : nil
        case .admissionTimedOut, .launchFailed, .executionTimedOut:
            return nil
        }
    }
}
