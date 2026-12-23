import Foundation
import RootstockCore

/// Runs a lab action between two audit records: what is about to run, written before any
/// change (fail closed), and how it ended.
public struct LabAuditedRun: Sendable {
    public var audit: AuditLog
    public var pipeline: LabPipeline

    public init(audit: AuditLog, pipeline: LabPipeline = LabPipeline()) {
        self.audit = audit
        self.pipeline = pipeline
    }

    public func run(request: LabActionRequest, context: EvaluationContext) async throws -> ActionResult {
        let summary = Self.summary(of: request)
        try await append(summary, request: request, context: context)

        var result: ActionResult
        do {
            result = try await pipeline.run(request: request, context: context)
        } catch {
            // The refusal or failure is what the caller must see, even if this write fails too.
            do {
                try await append("\(summary) outcome=error: \(error.localizedDescription)", request: request, context: context)
            } catch let logError {
                Self.warnUnrecorded(logError)
            }
            throw error
        }

        let outcome = "outcome=\(result.success ? "succeeded" : "failed") artifacts=\(result.artifacts.joined(separator: ", "))"
        do {
            try await append("\(summary) \(outcome)", request: request, context: context)
        } catch {
            // The action has already run, so its result must not be lost.
            result.cleanupNotes.append("Audit outcome record could not be written: \(error.localizedDescription)")
            if !result.success { Self.warnUnrecorded(error) }
        }
        return result
    }

    private static func warnUnrecorded(_ error: any Error) {
        let line = "Audit outcome record could not be written for a failed lab action: \(error.localizedDescription)\n"
        FileHandle.standardError.write(Data(line.utf8))
    }

    private static func summary(of request: LabActionRequest) -> String {
        let parameters = request.parameters.sorted { $0.key < $1.key }.map { key, value in
            let resolved = LabPipeline.pathParameters.contains(key) && !value.isEmpty
                ? URL(fileURLWithPath: value).standardizedFileURL.path : value
            // Quoted, so that a value cannot pass for an outcome.
            return "\(key)=\(String(reflecting: resolved))"
        }
        return (["rootstock-red-lab", request.actionId, request.operation.rawValue] + parameters).joined(separator: " ")
    }

    private func append(_ summary: String, request: LabActionRequest, context: EvaluationContext) async throws {
        try await audit.append(
            AuditRecord(
                run: .init(mode: .lab, profile: context.profile, allowNetwork: context.allowNetwork),
                // The context's host ID is new on every run, so it would not identify anything.
                subject: .init(
                    operatorName: context.consent.operatorName,
                    scope: context.consent.scope,
                    hostUUID: "",
                    argvSummary: summary
                ),
                outcome: .init(findingCount: 0, collectorIds: [], checkIds: [request.actionId])
            )
        )
    }
}
