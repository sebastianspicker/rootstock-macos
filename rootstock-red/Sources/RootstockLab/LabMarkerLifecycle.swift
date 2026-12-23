import Foundation
import Darwin
import RootstockCore

/// Shared plan / install / status / remove lifecycle for reversible lab file markers.
///
/// Technique-specific ids, messages, and marker bodies stay at call sites; only the
/// filesystem and `ActionResult` assembly lives here.
public enum LabMarkerLifecycle: Sendable {
    // MARK: - Filesystem primitives

    /// Every lab marker body carries one of these; removal deletes only files that do.
    static let markerTags = ["rootstock-red-lab", "com.rootstock.red.lab"]
    /// Markers are a few hundred bytes; anything larger is not ours.
    static let maxMarkerBytes = 64 * 1024

    static func carriesMarkerTag(_ data: Data) -> Bool {
        markerTags.contains { data.range(of: Data($0.utf8)) != nil }
    }

    /// Removal deletes only small tagged files, so nothing else may be written.
    private static func assertWritableBody(_ body: String) throws {
        let data = Data(body.utf8)
        guard carriesMarkerTag(data) else {
            throw RootstockError.invalidArgument("lab marker body lacks the rootstock-red-lab tag")
        }
        guard data.count <= maxMarkerBytes else {
            throw RootstockError.invalidArgument("lab marker body is over \(maxMarkerBytes) bytes; shorten the parameters")
        }
    }

    /// Create parent directories and write `body` atomically to `markerURL`.
    public static func writeMarker(at markerURL: URL, body: String) throws {
        try assertWritableBody(body)
        _ = try ownedMarkerExists(at: markerURL)
        try FileManager.default.createDirectory(
            at: markerURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data(body.utf8).write(to: markerURL, options: .atomic)
    }

    /// Throwing existence check: unsafe paths throw instead of reading as absent.
    public static func markerExistsChecked(at markerURL: URL) throws -> Bool {
        try assertNoUnsafeSymlinks(to: markerURL)
        return FileManager.default.fileExists(atPath: markerURL.path)
    }

    /// Whether our own marker is at `markerURL`. Anything else there (not a small regular
    /// file carrying a marker tag) throws, so it is never overwritten or deleted.
    static func ownedMarkerExists(at markerURL: URL) throws -> Bool {
        try assertNoUnsafeSymlinks(to: markerURL)
        var info = stat()
        if lstat(markerURL.path, &info) != 0 {
            if errno == ENOENT { return false }
            throw RootstockError.invalidArgument("cannot inspect lab marker: \(markerURL.path)")
        }
        guard (info.st_mode & S_IFMT) == S_IFREG else {
            throw RootstockError.invalidArgument("lab marker is not a regular file: \(markerURL.path)")
        }
        guard info.st_size <= maxMarkerBytes,
              let data = FileManager.default.contents(atPath: markerURL.path),
              carriesMarkerTag(data)
        else {
            throw RootstockError.invalidArgument(
                "refusing to touch \(markerURL.path): not a rootstock-red-lab marker; remove it by hand if intended"
            )
        }
        return true
    }

    /// Delete the marker if present. Returns whether it was present before removal.
    /// Only a small regular file carrying a marker tag is ever deleted; anything else throws.
    @discardableResult
    public static func removeMarker(at markerURL: URL) throws -> Bool {
        guard try ownedMarkerExists(at: markerURL) else { return false }
        guard unlink(markerURL.path) == 0 else {
            throw RootstockError.invalidArgument("cannot remove lab marker: \(markerURL.path)")
        }
        return true
    }

    /// Reject attacker-controlled links in any existing path component. macOS's
    /// fixed compatibility aliases are permitted, but descendants are checked.
    public static func assertNoUnsafeSymlinks(to url: URL) throws {
        let standardized = url.standardizedFileURL
        guard standardized.isFileURL, standardized.path.hasPrefix("/") else {
            throw RootstockError.invalidArgument("lab marker path must be absolute")
        }
        let allowedSystemAliases: Set<String> = ["/tmp", "/var", "/etc"]
        var current = URL(fileURLWithPath: "/", isDirectory: true)
        for component in standardized.pathComponents.dropFirst() {
            current.appendPathComponent(component)
            var info = stat()
            if lstat(current.path, &info) != 0 {
                if errno == ENOENT { continue }
                throw RootstockError.invalidArgument("cannot inspect lab marker path: \(current.path)")
            }
            if (info.st_mode & S_IFMT) == S_IFLNK,
               !allowedSystemAliases.contains(current.path) {
                throw RootstockError.invalidArgument(
                    "lab marker path contains a symbolic link: \(current.path)"
                )
            }
        }
    }

    // MARK: - Operation results

    /// Build a plan (always documentation-style) `ActionResult`.
    public static func plan(
        actionId: String,
        markerURL: URL,
        message: String,
        plannedSteps: [String],
        cleanupNotes: [String],
        dryRun: Bool = true
    ) -> ActionResult {
        ActionResult(
            actionId: actionId,
            success: true,
            message: message,
            dryRun: dryRun,
            plannedSteps: plannedSteps,
            cleanupNotes: cleanupNotes,
            artifacts: [markerURL.path]
        )
    }

    /// Install / apply a file marker, honoring dry-run.
    public static func apply(
        input: FileMarkerApplyInput,
        copy: FileMarkerApplyCopy
    ) throws -> ActionResult {
        try assertWritableBody(input.body)
        _ = try ownedMarkerExists(at: input.markerURL)
        if input.dryRun {
            return ActionResult(
                actionId: input.actionId,
                success: true,
                message: copy.dryRunMessage,
                dryRun: true,
                plannedSteps: copy.steps, cleanupNotes: copy.cleanup,
                artifacts: [input.markerURL.path]
            )
        }
        try writeMarker(at: input.markerURL, body: input.body)
        return ActionResult(
            actionId: input.actionId,
            success: true,
            message: copy.successMessage,
            dryRun: false,
            plannedSteps: copy.steps, cleanupNotes: copy.cleanup,
            artifacts: [input.markerURL.path]
        )
    }

    /// Status check for a single marker file.
    public static func status(
        actionId: String, markerURL: URL, presentMessage: String, absentMessage: String,
        plannedSteps: [String]? = nil, presentCleanup: [String]? = nil, absentCleanup: [String]? = nil
    ) throws -> ActionResult {
        let exists = try ownedMarkerExists(at: markerURL)
        let steps = plannedSteps ?? ["exists=\(exists)"]
        let cleanup = exists
            ? (presentCleanup ?? ["Delete \(markerURL.path)"]) : (absentCleanup ?? ["No artifact"])
        return ActionResult(
            actionId: actionId,
            success: true,
            message: exists ? presentMessage : absentMessage,
            dryRun: false,
            plannedSteps: steps,
            cleanupNotes: cleanup,
            artifacts: exists ? [markerURL.path] : []
        )
    }

    /// Remove a marker file, honoring dry-run.
    public static func remove(
        input: FileMarkerRemoveInput,
        copy: FileMarkerRemoveCopy
    ) throws -> ActionResult {
        let exists = try ownedMarkerExists(at: input.markerURL)
        let steps = copy.steps ?? ["Delete \(input.markerURL.path)"]
        if input.dryRun {
            return ActionResult(
                actionId: input.actionId,
                success: true,
                message: copy.dryRunMessage(exists),
                dryRun: true,
                plannedSteps: steps,
                cleanupNotes: copy.cleanup,
                artifacts: exists ? [input.markerURL.path] : []
            )
        }
        if exists {
            try removeMarker(at: input.markerURL)
        }
        return ActionResult(
            actionId: input.actionId,
            success: true,
            message: copy.successMessage(exists),
            dryRun: false,
            plannedSteps: steps,
            cleanupNotes: copy.cleanup,
            artifacts: exists ? [input.markerURL.path] : []
        )
    }

    /// Dispatch a full plan/install/status/remove lifecycle for a single file marker.
    public static func runFileMarker(
        _ request: FileMarkerLifecycleRequest
    ) throws -> ActionResult {
        switch request.operation {
        case .plan:
            return runFileMarkerPlan(actionId: request.actionId, markerURL: request.markerURL, copy: request.copy.plan)
        case .install:
            return try runFileMarkerApply(actionId: request.actionId, markerURL: request.markerURL, body: request.body, contextDryRun: request.contextDryRun, copy: request.copy.apply)
        case .status:
            return try runFileMarkerStatus(actionId: request.actionId, markerURL: request.markerURL, copy: request.copy.status)
        case .remove:
            return try runFileMarkerRemove(actionId: request.actionId, markerURL: request.markerURL, contextDryRun: request.contextDryRun, copy: request.copy.remove)
        }
    }

    private static func runFileMarkerPlan(actionId: String, markerURL: URL, copy: FileMarkerPlanCopy) -> ActionResult {
        plan(actionId: actionId, markerURL: markerURL, message: copy.message, plannedSteps: copy.steps, cleanupNotes: copy.cleanup, dryRun: true)
    }

    private static func runFileMarkerApply(actionId: String, markerURL: URL, body: String, contextDryRun: Bool, copy: FileMarkerApplyCopy) throws -> ActionResult {
        try apply(input: FileMarkerApplyInput(actionId: actionId, markerURL: markerURL, body: body, dryRun: contextDryRun), copy: copy)
    }

    private static func runFileMarkerStatus(actionId: String, markerURL: URL, copy: FileMarkerStatusCopy) throws -> ActionResult {
        try status(actionId: actionId, markerURL: markerURL, presentMessage: copy.presentMessage, absentMessage: copy.absentMessage, plannedSteps: copy.steps, presentCleanup: copy.presentCleanup, absentCleanup: copy.absentCleanup)
    }

    private static func runFileMarkerRemove(actionId: String, markerURL: URL, contextDryRun: Bool, copy: FileMarkerRemoveCopy) throws -> ActionResult {
        try remove(input: FileMarkerRemoveInput(actionId: actionId, markerURL: markerURL, dryRun: contextDryRun), copy: copy)
    }
}

/// Fixed-contract documentation plan used by simple reversible lab marker actions.
public struct DocumentationPlanSpec: Sendable {
    public let focusDefault: String
    public let directory: String
    public let filename: String
    public let title: String
    public let purpose: String
    public let rules: [String]
    public let markerFlag: String
    public let reviewNoun: String
    public let prohibition: String

}

public enum DocumentationPlanExecutor {
    public static func run(actionId: String, consent: ConsentPolicy, spec: DocumentationPlanSpec, request: LabActionRequest, context: EvaluationContext) throws -> ActionResult {
        try SafetyRails.ensureLabConsent(context: context, policy: consent)
        let labRoot = LabPaths.resolveLabRoot(params: request.parameters)
        let focus = request.parameters["focus"] ?? spec.focusDefault
        let markerURL = labRoot.appendingPathComponent(spec.directory, isDirectory: true).appendingPathComponent(spec.filename)
        let body = (["# rootstock-red-lab \(spec.title)", "focus: \(focus)", "purpose: \(spec.purpose)", "rules:"] + spec.rules.map { "- \($0)" } + [spec.markerFlag]).joined(separator: "\n")
        let copy = FileMarkerCopy(
            plan: FileMarkerPlanCopy(message: "Dry-run \(spec.title) for focus [\(focus)]: would write plan at \(markerURL.path). \(spec.prohibition)", steps: ["Document \(spec.reviewNoun) review for: \(focus)", "Note path/meta inventory without host mutation beyond lab root", "Write markdown plan under lab root only", "Purple: validate expected telemetry under ROE only"], cleanup: ["Delete \(markerURL.path)"]),
            apply: FileMarkerApplyCopy(dryRunMessage: "Dry-run: would write \(spec.title) at \(markerURL.path)", successMessage: "Wrote \(spec.title) at \(markerURL.path)", steps: ["Write \(spec.title)"], cleanup: ["Delete \(markerURL.path)"]),
            status: FileMarkerStatusCopy(presentMessage: "\(spec.title) present", absentMessage: "\(spec.title) absent", presentCleanup: ["Delete \(markerURL.path)"], absentCleanup: ["No artifact"]),
            remove: FileMarkerRemoveCopy(dryRunMessage: { exists in "Dry-run: would delete \(spec.title) (exists=\(exists))" }, successMessage: { exists in "Removed \(spec.title) (wasPresent=\(exists))" }, steps: ["Delete \(markerURL.path)"], cleanup: ["No system mutations expected"])
        )
        return try LabMarkerLifecycle.runFileMarker(
            FileMarkerLifecycleRequest(
                actionId: actionId,
                operation: request.operation,
                markerURL: markerURL,
                body: body,
                contextDryRun: context.dryRun,
                copy: copy
            )
        )
    }
}

/// Internal common implementation for documentation-only, lab-root marker actions.
///
/// Concrete actions retain their public type, identifier, consent policy, and plan
/// specification; this default only routes those unchanged values to the executor.
protocol DocumentationPlanLabAction: LabAction {
    static var documentationPlan: DocumentationPlanSpec { get }
}

extension DocumentationPlanLabAction {
    public func run(request: LabActionRequest, context: EvaluationContext) async throws -> ActionResult {
        try DocumentationPlanExecutor.run(
            actionId: Self.id,
            consent: Self.consent,
            spec: Self.documentationPlan,
            request: request,
            context: context
        )
    }
}


/// Technique-specific strings for a single file-marker lab action.
public struct FileMarkerCopy: Sendable {
    public let plan: FileMarkerPlanCopy
    public let apply: FileMarkerApplyCopy
    public let status: FileMarkerStatusCopy
    public let remove: FileMarkerRemoveCopy

    public init(
        plan: FileMarkerPlanCopy,
        apply: FileMarkerApplyCopy,
        status: FileMarkerStatusCopy,
        remove: FileMarkerRemoveCopy
    ) {
        self.plan = plan
        self.apply = apply
        self.status = status
        self.remove = remove
    }

}

public struct FileMarkerApplyInput: Sendable {
    public let actionId: String
    public let markerURL: URL
    public let body: String
    public let dryRun: Bool
}

public struct FileMarkerRemoveInput: Sendable {
    public let actionId: String
    public let markerURL: URL
    public let dryRun: Bool
}

public struct FileMarkerLifecycleRequest: Sendable {
    public let actionId: String
    public let operation: LabOperation
    public let markerURL: URL
    public let body: String
    public let contextDryRun: Bool
    public let copy: FileMarkerCopy
}

public struct FileMarkerPlanCopy: Sendable {
    public let message: String
    public let steps: [String]
    public let cleanup: [String]
    public init(message: String, steps: [String], cleanup: [String]) {
        self.message = message; self.steps = steps; self.cleanup = cleanup
    }
}

public struct FileMarkerApplyCopy: Sendable {
    public let dryRunMessage: String
    public let successMessage: String
    public let steps: [String]
    public let cleanup: [String]
    public init(dryRunMessage: String, successMessage: String, steps: [String], cleanup: [String]) {
        self.dryRunMessage = dryRunMessage; self.successMessage = successMessage; self.steps = steps; self.cleanup = cleanup
    }
}

public struct FileMarkerStatusCopy: Sendable {
    public let presentMessage: String
    public let absentMessage: String
    public let steps: [String]?
    public let presentCleanup: [String]?
    public let absentCleanup: [String]?
    public init(presentMessage: String, absentMessage: String, steps: [String]? = nil, presentCleanup: [String]? = nil, absentCleanup: [String]? = nil) {
        self.presentMessage = presentMessage; self.absentMessage = absentMessage; self.steps = steps; self.presentCleanup = presentCleanup; self.absentCleanup = absentCleanup
    }
}

public struct FileMarkerRemoveCopy: Sendable {
    public let dryRunMessage: @Sendable (Bool) -> String
    public let successMessage: @Sendable (Bool) -> String
    public let steps: [String]?
    public let cleanup: [String]
    public init(dryRunMessage: @escaping @Sendable (Bool) -> String, successMessage: @escaping @Sendable (Bool) -> String, steps: [String]? = nil, cleanup: [String]) {
        self.dryRunMessage = dryRunMessage; self.successMessage = successMessage; self.steps = steps; self.cleanup = cleanup
    }
}
