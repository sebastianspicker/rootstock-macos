import Foundation
import RootstockCore

/// Gates lab actions behind consent and routes lifecycle requests.
public struct LabPipeline: Sendable {
    public var registry: ActionRegistry

    public init(registry: ActionRegistry = .production()) {
        self.registry = registry
    }

    /// Run a single lab action after consent. Uses `LabAction` when available.
    public func run(
        request: LabActionRequest,
        context: EvaluationContext
    ) async throws -> ActionResult {
        guard let action = registry.action(id: request.actionId) else {
            throw RootstockError.invalidArgument("Unknown lab action: \(request.actionId)")
        }

        let policy = type(of: action).consent
        try SafetyRails.ensureLabConsent(context: context, policy: policy)
        try Self.refuseUnreadParameters(request, by: action)
        try Self.refuseAmbiguousPaths(request)

        if let lab = action as? any LabAction {
            return try await lab.run(request: request, context: context)
        }

        // Fallback for non-lifecycle actions (e.g. noop): ignore operation, use Action.run.
        return try await action.run(context: context)
    }

    /// An ignored path option would leave the action writing to its default location.
    private static func refuseUnreadParameters(_ request: LabActionRequest, by action: any Action) throws {
        let accepted = (action as? any LabAction).map { type(of: $0).parameterNames } ?? []
        let unread = Set(request.parameters.keys).subtracting(accepted).sorted()
        guard unread.isEmpty else {
            throw RootstockError.invalidArgument(
                "\(request.actionId) does not read the parameter(s) \(unread.joined(separator: ", ")); "
                    + "nothing was written. Accepted: \(accepted.sorted().joined(separator: ", "))"
            )
        }
    }

    static let pathParameters: Set<String> = ["directory", "labRoot", "rcFile"]

    /// An empty path (an unset shell variable) or a shadowed one would also fall back silently.
    private static func refuseAmbiguousPaths(_ request: LabActionRequest) throws {
        let empty = pathParameters.filter { request.parameters[$0]?.isEmpty == true }.sorted()
        guard empty.isEmpty else {
            throw RootstockError.invalidArgument(
                "empty value for \(empty.joined(separator: ", ")); nothing was written"
            )
        }
        guard request.parameters["rcFile"] == nil || request.parameters["labRoot"] == nil else {
            throw RootstockError.invalidArgument("labRoot is ignored when rcFile is given; nothing was written")
        }
    }

    /// Dry-run plan for every registered `LabAction`.
    /// Non-lifecycle actions (e.g. noop with extra confirm token) are skipped so
    /// plan-all works with standard `--i-am-authorized --scope --operator` consent.
    public func planAll(context: EvaluationContext) async throws -> [ActionResult] {
        var planContext = context
        planContext.dryRun = true

        var results: [ActionResult] = []
        for action in registry.actions {
            guard let lab = action as? any LabAction else { continue }
            let id = type(of: lab).id
            let policy = type(of: lab).consent
            try SafetyRails.ensureLabConsent(context: planContext, policy: policy)
            let request = LabActionRequest(actionId: id, operation: .plan)
            do {
                results.append(try await lab.run(request: request, context: planContext))
            } catch {
                // One action refusing its target (e.g. a non-lab file in the way) must not hide the rest.
                results.append(ActionResult(
                    actionId: id, success: false, message: "plan failed: \(error.localizedDescription)", dryRun: true
                ))
            }
        }
        return results
    }
}

/// JSON-serializable container for multi-action plan output.
public struct LabPlanAllResult: Codable, Sendable, Equatable {
    public var dryRun: Bool
    public var results: [ActionResult]

    public init(dryRun: Bool = true, results: [ActionResult]) {
        self.dryRun = dryRun
        self.results = results
    }
}
