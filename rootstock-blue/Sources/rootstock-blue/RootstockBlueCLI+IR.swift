import Foundation
import RootstockBlueCase
import RootstockBlueCore
import RootstockBlueDetect
import RootstockBlueFX

extension RootstockBlueCLI {
    static func handleIR(_ args: [String]) throws {
        guard let sub = args.first else {
            throw RootstockBlueError.io("usage: ir posture|harden|triage ...")
        }
        let rest = Array(args.dropFirst())
        switch sub {
        case "posture": try reportingArtifactFailures { try ArtifactRoot.sharingWalk { try handleIRPosture(rest) } }
        case "harden": try reportingArtifactFailures { try ArtifactRoot.sharingWalk { try handleIRHarden(rest) } }
        case "triage": try reportingArtifactFailures { try ArtifactRoot.sharingWalk { try handleIRTriage(rest) } }
        default:
            throw RootstockBlueError.io("usage: ir posture|harden --case <path> (--source <tree> | --live) | ir triage --case <path> --source <tree>")
        }
    }

    static func handleIRPosture(_ args: [String]) throws {
        let pkg = try casePackage(from: args, usage: "ir posture requires --case <path.rsbcase> and --source <tree> or --live")
        let result = try postureResult(args)
        let count = try HostIRPosture.write(result.events, into: CaseEventSink(package: pkg), mode: result.mode)
        print("ir_posture mode=\(result.mode) events_written=\(count)")
        for event in result.events.prefix(20) {
            let summary = event.fields["security.product"]
                ?? event.fields["host.os_version"]
                ?? event.fields["protection.name"]
                ?? event.eventType
            printLine("  \(event.eventType) \(summary)")
        }
    }

    /// Hardening / defense assessment with structured remediation (offline, or live with --live).
    static func handleIRHarden(_ args: [String]) throws {
        let pkg = try casePackage(from: args, usage: "ir harden requires --case <path.rsbcase> and --source <tree> or --live")
        let result = try hardeningResult(args)
        let count = try HardeningAssessment.write(result.findings, into: CaseEventSink(package: pkg), mode: result.mode)
        let failures = result.findings.filter { $0.status == "fail" }.count
        let warnings = result.findings.filter { $0.status == "warn" }.count
        print("ir_harden mode=\(result.mode) findings=\(count) fail=\(failures) warn=\(warnings)")
        for finding in result.findings {
            printLine("  [\(finding.severity)/\(finding.status)] \(finding.control): \(finding.title)")
            if finding.status == "fail" || finding.status == "warn" {
                printLine("    remediation: \(finding.remediation)")
            }
        }
    }

    /// Full offline IR loop: parse → posture → harden → persistence inventory → detect.
    static func handleIRTriage(_ args: [String]) throws {
        let options = try TriageOptions(args: args)
        let result = try TriageRun(options: options)
        result.printSummary()
    }

    private static func casePackage(from args: [String], usage: String) throws -> CasePackage {
        guard let index = args.firstIndex(of: "--case"), args.count > index + 1 else {
            throw RootstockBlueError.io(usage)
        }
        return try CasePackage.open(at: URL(fileURLWithPath: args[index + 1]))
    }

    private static func postureResult(_ args: [String]) throws -> (events: [EventEnvelope], mode: String) {
        switch try IRHostTarget.parse(args, command: "ir posture") {
        case .offline(let root):
            return (try HostIRPosture.enumerateOffline(source: ImageSource.infer(from: root)), "offline")
        case .live:
            return (HostIRPosture.enumerateLive(runStatusProbes: true), "live")
        }
    }

    private static func hardeningResult(_ args: [String]) throws -> (findings: [HardeningAssessment.Finding], mode: String) {
        switch try IRHostTarget.parse(args, command: "ir harden") {
        case .offline(let root):
            return (try HardeningAssessment.assessOffline(source: ImageSource.infer(from: root)), "offline")
        case .live:
            return (HardeningAssessment.assessLive(runStatusProbes: true), "live")
        }
    }
}

private struct TriageOptions {
    let package: CasePackage
    let source: ImageSource
    let contentRoot: URL

    init(args: [String]) throws {
        guard let caseIndex = args.firstIndex(of: "--case"), args.count > caseIndex + 1 else {
            throw RootstockBlueError.io("usage: ir triage --case <path.rsbcase> --source <tree> [--content-root PATH] [--offline]")
        }
        guard let sourceIndex = args.firstIndex(of: "--source"), args.count > sourceIndex + 1 else {
            throw RootstockBlueError.io("ir triage requires --source <artifact-tree>")
        }
        package = try CasePackage.open(at: URL(fileURLWithPath: args[caseIndex + 1]))
        source = ImageSource.infer(from: URL(fileURLWithPath: args[sourceIndex + 1]))
        contentRoot = TriageOptions.contentRoot(from: args)
    }

    private static func contentRoot(from args: [String]) -> URL {
        guard let index = args.firstIndex(of: "--content-root"), args.count > index + 1 else {
            return RootstockBlueCLI.repoContentRoot()
        }
        return URL(fileURLWithPath: args[index + 1])
    }
}

private struct TriageRun {
    let parsed: Int
    let postureCount: Int
    let hardeningCount: Int
    let hardeningFindings: [HardeningAssessment.Finding]
    let persistenceCount: Int
    let persistenceSummary: [String: Int]
    let timeline: [EventEnvelope]
    let findings: [Finding]

    init(options: TriageOptions) throws {
        // Load the rules before the first write: a wrong content root must not leave a half-filled case.
        let rules = try RuleLoader.loadDirectory(options.contentRoot.appendingPathComponent("detections/samples"))
        let sink = CaseEventSink(package: options.package)
        parsed = try ForensicsEngine().parse(source: options.source, into: sink)
        // Parse always writes; everything after it adds to the same result.
        let later = CaseEventSink(package: options.package.continuingEarlierWrite())
        let posture = try HostIRPosture.enumerateOffline(source: options.source)
        postureCount = try HostIRPosture.write(posture, into: later, mode: "offline")
        hardeningFindings = try HardeningAssessment.assessOffline(source: options.source)
        hardeningCount = try HardeningAssessment.write(hardeningFindings, into: later, mode: "offline")
        let inventory = try PersistenceInventory.enumerate(source: options.source)
        // The parse pass already wrote the same persistence events; writing them again doubles every detection.
        let missing = PersistenceInventory.eventsMissingAfterParse(inventory)
        if !missing.isEmpty { try PersistenceInventory.write(missing, into: later) }
        persistenceCount = inventory.count
        persistenceSummary = PersistenceInventory.summarize(inventory)
        timeline = try CaseTimeline.merged(from: options.package)
        findings = DetectionEngine().evaluate(rules: rules, events: timeline)
    }

    func printSummary() {
        print("ir_triage mode=offline")
        let hardeningFailures = hardeningFindings.filter { $0.status == "fail" }.count
        print("parsed=\(parsed) posture=\(postureCount) harden=\(hardeningCount) harden_fail=\(hardeningFailures) persistence=\(persistenceCount) timeline=\(timeline.count) findings=\(findings.count)")
        printPersistenceSummary()
        printWavePluginSummary()
        printHardeningFindings()
        printDetectionFindings()
    }

    private func printPersistenceSummary() {
        guard !persistenceSummary.isEmpty else { return }
        let kinds = persistenceSummary.keys.sorted().map { "\($0)=\(persistenceSummary[$0] ?? 0)" }.joined(separator: " ")
        RootstockBlueCLI.printLine("persistence_kinds \(kinds)")
    }

    private func printWavePluginSummary() {
        let wavePlugins = ["SHELLPROFILES", "EMOND", "SUDOERS", "LAUNCHDOVERRIDES", "HARDEN", "PRIVHELPERS", "FOLDERACTIONS", "LOGINHOOKS", "AUTHPLUGINS", "NETUSAGE", "USBHISTORY", "KEYCHAINMETA", "CODESIGN", "ARD", "SPOTLIGHT", "TRASH", "DOCREVISIONS", "SAVEDSTATE", "FIREFOX", "NOTIFICATIONS", "QUICKLOOK", "SCREENTIME", "ICLOUD"]
        let counts = timeline.reduce(into: [String: Int]()) { counts, event in
            if wavePlugins.contains(event.sourcePlugin) { counts[event.sourcePlugin, default: 0] += 1 }
        }
        guard !counts.isEmpty else { return }
        let parts = counts.keys.sorted().map { "\($0)=\(counts[$0] ?? 0)" }.joined(separator: " ")
        print("wave_plugins \(parts)")
    }

    private func printHardeningFindings() {
        for finding in hardeningFindings.filter({ $0.status == "fail" || $0.status == "warn" }).prefix(15) {
            RootstockBlueCLI.printLine("harden [\(finding.severity)/\(finding.status)] \(finding.control): \(finding.title)")
        }
    }

    private func printDetectionFindings() {
        for finding in findings.prefix(30) { RootstockBlueCLI.printLine("- [\(finding.severity)] \(finding.ruleID): \(finding.title)") }
        if findings.isEmpty { print("note: zero findings on case timeline (rules may need field alignment)") }
    }
}
