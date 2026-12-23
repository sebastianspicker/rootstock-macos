/// CLI entry surface for main.
import Foundation
import SQLite3
import RootstockBlueCore
import RootstockBlueCase
import RootstockBlueSyntheticEvents
import RootstockBlueFX
import RootstockBlueDetect
import RootstockBlueCollect
import RootstockBlueInterchange
import RootstockBlueIntegrations

RootstockBlueCLI.main()

struct RootstockBlueCLI {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let command = args.first else {
            printUsage()
            exit(1)
        }
        guard let handler = commandHandler(for: command) else {
            fputs("Unknown command: \(OutputEscaping.terminal(command))\n", stderr)
            printUsage()
            exit(1)
        }

        do {
            try requireKnownOptions(command: command, args: Array(args.dropFirst()))
            try handler(Array(args.dropFirst()))
        } catch {
            fputs("error: \(OutputEscaping.terminal(error.localizedDescription))\n", stderr)
            exit(1)
        }
    }

    private static func commandHandler(for command: String) -> (([String]) throws -> Void)? {
        let handlers: [String: ([String]) throws -> Void] = [
            "version": showVersion, "--version": showVersion, "-v": showVersion,
            "help": showUsage, "--help": showUsage, "-h": showUsage,
            "case": handleCase, "record": handleRecord, "query": handleQuery,
            "detect": handleDetect, "collect": handleCollect, "parse": handleParse,
            "export": handleExport, "report": handleReport, "ir": handleIR,
            "timeline": handleTimeline, "preflight": handlePreflight,
            "import": handleImport, "uls": handleULS, "santa": handleSanta,
        ]
        return handlers[command]
    }

    private static func showVersion(_ args: [String]) {
        _ = args
        print("rootstock-blue \(RootstockBlueVersion.string)")
    }

    private static func showUsage(_ args: [String]) {
        _ = args
        printUsage()
    }

    static func repoContentRoot() -> URL {
        let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        return cwd.appendingPathComponent("Content")
    }

    static func handleCase(_ args: [String]) throws {
        guard let sub = args.first else {
            throw RootstockBlueError.io("case requires create|open|verify|unlock")
        }
        switch sub {
        case "create": try createCase(args)
        case "open": try openCase(args)
        case "verify": try verifyCase(args)
        case "unlock": try unlockCase(args)
        default:
            throw RootstockBlueError.io("unknown case subcommand \(sub)")
        }
    }

    private static func createCase(_ args: [String]) throws {
        guard args.count >= 2 else { throw RootstockBlueError.io("usage: case create <path>") }
        let name = optionValue("--name", in: args)
        let package = try CasePackage.create(at: URL(fileURLWithPath: args[1]), name: name)
        printLine("created \(package.rootURL.path)")
        print("case_id \(package.manifest.caseID.uuidString)")
    }

    private static func openCase(_ args: [String]) throws {
        guard args.count >= 2 else { throw RootstockBlueError.io("usage: case open <path>") }
        let package = try CasePackage.open(at: URL(fileURLWithPath: args[1]))
        printLine("opened \(package.manifest.name) (\(package.manifest.caseID.uuidString))")
    }

    private static func verifyCase(_ args: [String]) throws {
        guard args.count >= 2 else { throw RootstockBlueError.io("usage: case verify <path>") }
        let package = try CasePackage.open(at: URL(fileURLWithPath: args[1]))
        let events = try package.loadAllEvents()
        printLine("ok \(package.rootURL.path) events=\(events.count) jsonl_files=\(package.eventJSONLFileCount())")
    }

    private static func unlockCase(_ args: [String]) throws {
        guard args.count >= 2 else { throw RootstockBlueError.io("usage: case unlock <path>") }
        let package = try CasePackage.open(at: URL(fileURLWithPath: args[1]))
        try package.unlock()
        printLine("unlocked \(package.rootURL.path)")
    }

    private static func optionValue(_ option: String, in args: [String]) -> String? {
        guard let index = args.firstIndex(of: option), args.count > index + 1 else { return nil }
        return args[index + 1]
    }

    static func handleRecord(_ args: [String]) throws {
        guard let sub = args.first else {
            throw RootstockBlueError.io("record requires inject|status")
        }
        switch sub {
        case "inject":
            guard let caseIdx = args.firstIndex(of: "--case"), args.count > caseIdx + 1 else {
                throw RootstockBlueError.io("usage: record inject --case <path.rsbcase> --jsonl <file>")
            }
            guard let jsonlIdx = args.firstIndex(of: "--jsonl"), args.count > jsonlIdx + 1 else {
                throw RootstockBlueError.io("usage: record inject --case <path.rsbcase> --jsonl <file>")
            }
            var profileName = SyntheticProfileName.triage
            if let idx = args.firstIndex(of: "--profile"), args.count > idx + 1 {
                guard let parsed = SyntheticProfileName(rawValue: args[idx + 1]) else {
                    let known = SyntheticProfileName.allCases.map(\.rawValue).joined(separator: "|")
                    throw RootstockBlueError.io("unknown --profile \(args[idx + 1]) (expected \(known))")
                }
                profileName = parsed
            }
            let profile = SyntheticEventProfile.builtin(profileName)
            let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[caseIdx + 1]))
            let jsonl = URL(fileURLWithPath: args[jsonlIdx + 1])
            let envelopes = try SessionRecorder.loadEnvelopes(fromJSONL: jsonl)
            let client = SyntheticEventClient()
            let recorder = SessionRecorder(profile: profile)
            let sink = CaseEventSink(package: pkg)
            let result = try recorder.recordEnvelopes(envelopes, client: client, into: sink)
            print("record_inject written=\(result.written) profile=\(profileName.rawValue)")
            print("counters received=\(result.counters.received) mapped=\(result.counters.mapped) dropped_mute=\(result.counters.droppedMute) dropped=\(result.counters.totalDropped)")
        case "status":
            print("record status: synthetic fixture injection only; no live signed Endpoint Security implementation is included")
            print("auth_block_default=\(NonGoals.authBlockDefaultOn)")
        default:
            throw RootstockBlueError.io("unknown record subcommand")
        }
    }

    static func handleQuery(_ args: [String]) throws {
        guard args.count >= 2 else {
            throw RootstockBlueError.io("usage: query <path.rsbcase> <SQL>")
        }
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[0]))
        try pkg.verifyIntegrity()
        let sql = args.dropFirst().joined(separator: " ")
        guard sql.trimmingCharacters(in: .whitespacesAndNewlines).uppercased().hasPrefix("SELECT") else {
            throw RootstockBlueError.io("case queries are read-only SELECT statements")
        }
        try printQuery(sql, database: pkg.databaseURL)
    }

    private static func printQuery(_ sql: String, database: URL) throws {
        let db = try SQLiteSupport.open(path: database.path, flags: SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX)
        defer { SQLiteSupport.close(db) }
        let shown = 50
        let table = try SQLiteSupport.queryTable(db, sql: sql, limit: shown)
        print("rows=\(table.total)")
        for row in table.rows {
            printLine(zip(table.columns, row).map { "\($0)=\($1)" }.joined(separator: " "))
        }
        if table.total > shown { print("showing \(shown) of \(table.total) rows") }
        noteReservedTables(sql)
    }

    private static func noteReservedTables(_ sql: String) {
        // The rows are already out: a failure here must not turn the query into an error.
        for table in (try? CaseSchema.reservedTables(readBy: sql)) ?? [] {
            fputs("note: this version never fills the table \(table); no rows from it does not mean that nothing was found\n", stderr)
        }
    }

    static func handleDetect(_ args: [String]) throws {
        guard args.first == "run" else {
            throw RootstockBlueError.io("usage: detect run --ruleset samples [--case <path.rsbcase>]")
        }
        var contentRoot = repoContentRoot()
        if let idx = args.firstIndex(of: "--content-root"), args.count > idx + 1 {
            contentRoot = URL(fileURLWithPath: args[idx + 1])
        }
        var ruleset = "samples"
        if let idx = args.firstIndex(of: "--ruleset"), args.count > idx + 1 {
            ruleset = args[idx + 1]
        }
        let rulesDir = contentRoot.appendingPathComponent("detections/\(ruleset)")
        let fixturesDir = rulesDir.appendingPathComponent("fixtures")
        let engine = DetectionEngine()

        let findings: [Finding]
        if let caseIdx = args.firstIndex(of: "--case"), args.count > caseIdx + 1 {
            // Case-timeline evaluation path (not only standalone JSONL fixtures)
            let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[caseIdx + 1]))
            let events = try CaseTimeline.merged(from: pkg)
            findings = try engine.evaluate(rulesDirectory: rulesDir, events: events)
            print("mode=case events=\(events.count)")
        } else {
            findings = try engine.run(rulesDirectory: rulesDir, fixturesDirectory: fixturesDir)
            print("mode=fixtures")
        }
        print("findings=\(findings.count)")
        for f in findings {
            printLine("- [\(f.severity)] \(f.ruleID): \(f.title)")
        }
        if findings.isEmpty {
            print("note: zero findings (check fixtures or case events)")
        }
    }

    static func handleReport(_ args: [String]) throws {
        guard args.count >= 3, args[0] == "markdown" else {
            throw RootstockBlueError.io("usage: report markdown <path.rsbcase> <out.md> [--content-root PATH]")
        }
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[1]))
        let out = URL(fileURLWithPath: args[2])
        // Optionally attach detections from samples against case timeline
        var contentRoot = repoContentRoot()
        if let idx = args.firstIndex(of: "--content-root"), args.count > idx + 1 {
            contentRoot = URL(fileURLWithPath: args[idx + 1])
        }
        let rulesDir = contentRoot.appendingPathComponent("detections/samples")
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: rulesDir.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            throw RootstockBlueError.io("detections directory not found: \(rulesDir.path) (use --content-root)")
        }
        let events = try CaseTimeline.merged(from: pkg)
        let findings = try DetectionEngine().evaluate(rulesDirectory: rulesDir, events: events)
        let stats = try CaseReport.exportMarkdown(package: pkg, to: out, findings: findings)
        printLine("report \(out.path) events=\(stats.eventCount) findings=\(stats.findings.count) custody=\(stats.custodyLines)")
    }

    static func handleCollect(_ args: [String]) throws {
        guard let packName = args.first else {
            throw RootstockBlueError.io("usage: collect <pack> --case <path> --source <tree> [--offline]")
        }
        var contentRoot = repoContentRoot()
        if let idx = args.firstIndex(of: "--content-root"), args.count > idx + 1 {
            contentRoot = URL(fileURLWithPath: args[idx + 1])
        }
        guard let caseIdx = args.firstIndex(of: "--case"), args.count > caseIdx + 1 else {
            throw RootstockBlueError.io("collect requires --case <path.rsbcase>")
        }
        guard let srcIdx = args.firstIndex(of: "--source"), args.count > srcIdx + 1 else {
            throw RootstockBlueError.io("collect requires --source <artifact-tree>")
        }
        let offline = args.contains("--offline")
        let packURL = contentRoot.appendingPathComponent("collections/\(packName).yaml")
        let pack = try CollectionPackLoader.load(from: packURL)
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[caseIdx + 1]))
        let source = URL(fileURLWithPath: args[srcIdx + 1])
        let runner = CollectRunner(skipStrictPreflight: offline)
        let result = try runner.run(pack: pack, sourceRoot: source, into: pkg)
        print("pack=\(result.packName) files_copied=\(result.filesCopied) events_written=\(result.eventsWritten) skipped=\(result.skipped)")
        for note in result.notes { printLine("  note: \(note)") }
        for item in result.preflight.items {
            let mark = item.ok ? "ok" : "need"
            printLine("  [\(mark)] \(item.name): \(item.detail)")
        }
        if let reason = result.stopReason {
            throw RootstockBlueError.io("cannot write into the case, stopped: \(reason)")
        }
        // Scripts must see that evidence is missing, and tell it apart from a failed run.
        if result.lost > 0 {
            fputs("partial: \(result.lost) item(s) could not be collected; the case is valid\n", stderr)
            exit(2)
        }
    }

    static func handleParse(_ args: [String]) throws {
        guard let path = args.first else {
            throw RootstockBlueError.io("usage: parse <path> --case <path.rsbcase>")
        }
        let source = ImageSource.infer(from: URL(fileURLWithPath: path))
        let engine = ForensicsEngine()
        guard let idx = args.firstIndex(of: "--case"), args.count > idx + 1 else {
            try reportingArtifactFailures {
                let events = try engine.parse(source: source)
                print("parsed_events=\(events.count) plugins=\(engine.runtime.parserIDs().joined(separator: ","))")
                for e in events.prefix(10) {
                    printLine("  \(e.sourcePlugin) \(e.eventType) entities=\(e.entityRefs.count)")
                }
                noteNothingFound(events.count)
            }
            return
        }
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[idx + 1]))
        try reportingArtifactFailures {
            let n = try engine.parse(source: source, into: CaseEventSink(package: pkg))
            print("parsed_events=\(n) plugins=\(engine.runtime.parserIDs().joined(separator: ","))")
            printLine("wrote \(n) events into case \(pkg.rootURL.path)")
            noteNothingFound(n)
        }
    }

    /// A source below the top of the evidence tree matches nothing, which must not pass unsaid.
    private static func noteNothingFound(_ events: Int) {
        guard events == 0 else { return }
        ArtifactIO.failures.note(
            "no known artifact found; the source must be the top of the evidence tree (the folder that holds Users, Library or private)")
    }

    static func handleTimeline(_ args: [String]) throws {
        guard let path = args.first else {
            throw RootstockBlueError.io("usage: timeline <path.rsbcase> [--limit N]")
        }
        var limit = 100
        if let idx = args.firstIndex(of: "--limit"), args.count > idx + 1 {
            guard let value = Int(args[idx + 1]), value >= 0 else {
                throw RootstockBlueError.io("usage: timeline <path.rsbcase> [--limit N]  (N must be a non-negative integer)")
            }
            limit = value
        }
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: path))
        let merged = try CaseTimeline.merged(from: pkg)
        print("timeline_events=\(merged.count)")
        for e in merged.prefix(limit) {
            let refs = e.entityRefs.map(\.description).joined(separator: ",")
            printLine("\(ISO8601DateFormatter().string(from: e.eventTime)) [\(e.source.rawValue)/\(e.sourcePlugin)] \(e.eventType) refs=\(refs)")
        }
    }

    static func handleExport(_ args: [String]) throws {
        guard let kind = args.first else {
            throw RootstockBlueError.io(
                "usage: export jsonl <path.rsbcase> <out.jsonl>\n"
                    + "       export family <path.rsbcase> <out.json>"
            )
        }
        switch kind {
        case "jsonl":
            guard args.count >= 3 else {
                throw RootstockBlueError.io("usage: export jsonl <path.rsbcase> <out.jsonl>")
            }
            let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[1]))
            let out = URL(fileURLWithPath: args[2])
            let eventCount = try JSONLExporter.exportCase(pkg, to: out)
            printLine("exported \(out.path) events=\(eventCount)")
        case "family":
            guard args.count >= 3 else {
                throw RootstockBlueError.io("usage: export family <path.rsbcase> <out.json>")
            }
            let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[1]))
            let out = URL(fileURLWithPath: args[2])
            let eventCount = try FamilyOpenExporter.writeJSON(from: pkg, to: out)
            printLine("exported_family \(out.path) events_in=\(eventCount)")
        default:
            throw RootstockBlueError.io("unknown export kind: \(kind)")
        }
    }

    static func handlePreflight(_ args: [String]) throws {
        guard let packName = args.first else {
            throw RootstockBlueError.io("usage: preflight <pack> [--offline]")
        }
        var contentRoot = repoContentRoot()
        if let idx = args.firstIndex(of: "--content-root"), args.count > idx + 1 {
            contentRoot = URL(fileURLWithPath: args[idx + 1])
        }
        let offline = args.contains("--offline")
        let pack = try CollectionPackLoader.load(
            from: contentRoot.appendingPathComponent("collections/\(packName).yaml")
        )
        let report = Preflight.check(for: pack, offlineFixtureMode: offline)
        print(report.passed ? "preflight_passed=true" : "preflight_incomplete")
        for item in report.items {
            printLine("- \(item.name): \(item.ok ? "ok" : "pending") - \(item.detail)")
        }
        printLine(UnifiedLogsSidecar.statusMessage())
    }

    private static func printImport(_ summary: ScanJSONImporter.Summary) {
        print(
            "import_scan_json events=\(summary.totalEvents) tcc=\(summary.tccEvents) "
                + "launch_items=\(summary.launchItemEvents)"
        )
        for gap in summary.gaps { printLine("  warning: \(gap)") }
        for note in summary.notes { printLine("  note: \(note)") }
    }

    static func handleImport(_ args: [String]) throws {
        guard let kind = args.first else {
            throw RootstockBlueError.io(
                "usage: import scan-json <scan.json> --case <path.rsbcase>\n"
                    + "       import findings-jsonl <findings.jsonl> --case <path.rsbcase>"
            )
        }
        guard let caseIdx = args.firstIndex(of: "--case"), args.count > caseIdx + 1 else {
            throw RootstockBlueError.io("import requires --case <path.rsbcase>")
        }
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[caseIdx + 1]))
        switch kind {
        case "scan-json":
            guard args.count >= 2 else {
                throw RootstockBlueError.io("usage: import scan-json <scan.json> --case <path.rsbcase>")
            }
            let scan = URL(fileURLWithPath: args[1])
            let summary = try ScanJSONImporter.importIntoCase(scanURL: scan, casePackage: pkg)
            printImport(summary)
        case "findings-jsonl":
            guard args.count >= 2 else {
                throw RootstockBlueError.io(
                    "usage: import findings-jsonl <findings.jsonl> --case <path.rsbcase>"
                )
            }
            let findings = URL(fileURLWithPath: args[1])
            let count = try FindingsJSONLImporter.importIntoCase(
                findingsURL: findings,
                casePackage: pkg
            )
            print("import_findings_jsonl events=\(count)")
        default:
            throw RootstockBlueError.io("unknown import kind: \(kind)")
        }
    }

    static func handleULS(_ args: [String]) throws {
        guard let sub = args.first else {
            throw RootstockBlueError.io("usage: uls status|parse")
        }
        switch sub {
        case "status":
            printLine(UnifiedLogsSidecar.statusMessage())
        case "parse":
            guard args.count >= 2 else {
                throw RootstockBlueError.io("usage: uls parse <logarchive> --out <jsonl>")
            }
            guard let outIdx = args.firstIndex(of: "--out"), args.count > outIdx + 1 else {
                throw RootstockBlueError.io("uls parse requires --out <jsonl>")
            }
            try UnifiedLogsSidecar.parse(
                logarchive: URL(fileURLWithPath: args[1]),
                outputJSONL: URL(fileURLWithPath: args[outIdx + 1])
            )
            printLine("uls_ok \(args[outIdx + 1])")
        default:
            throw RootstockBlueError.io("unknown uls subcommand")
        }
    }

    /// `santa ingest <log> --case <path>` - pure EventEnvelope production via SantaBridge, write to case.
    static func handleSanta(_ args: [String]) throws {
        guard args.first == "ingest" else {
            throw RootstockBlueError.io("usage: santa ingest <log.jsonl> --case <path.rsbcase>")
        }
        guard args.count >= 2 else {
            throw RootstockBlueError.io("usage: santa ingest <log.jsonl> --case <path.rsbcase>")
        }
        guard let caseIdx = args.firstIndex(of: "--case"), args.count > caseIdx + 1 else {
            throw RootstockBlueError.io("santa ingest requires --case <path.rsbcase>")
        }
        let logURL = URL(fileURLWithPath: args[1])
        let pkg = try CasePackage.open(at: URL(fileURLWithPath: args[caseIdx + 1]))
        try ingestSanta(logURL, into: pkg)
    }

    private static func ingestSanta(_ logURL: URL, into pkg: CasePackage) throws {
        let ingest = try SantaBridge.ingest(at: logURL)
        let events = ingest.events
        let skipped = "other_records=\(ingest.otherRecords) unrecognized_lines=\(ingest.unrecognizedLines.count)"
        guard !events.isEmpty else {
            throw RootstockBlueError.io("No Santa decisions parsed from \(logURL.path) (\(skipped))")
        }
        let sink = CaseEventSink(package: pkg, actor: NSUserName())
        try sink.append(
            events,
            custody: EventCustodyNote(
                action: "santa_ingest",
                detail: "Santa decision log \(logURL.lastPathComponent) → \(events.count) events, \(skipped)"
            )
        )
        printLine("santa_ingest events_written=\(events.count) log=\(logURL.path) \(skipped)")
        for e in events.prefix(20) {
            let decision = e.fields["santa.decision"] ?? "?"
            let path = e.fields[FieldTaxonomy.processPath] ?? e.fields[FieldTaxonomy.filePath] ?? ""
            printLine("  \(e.eventType) \(decision) \(path)")
        }
        // Readable decisions are kept; the exit code tells scripts that lines were lost.
        guard ingest.unrecognizedLines.isEmpty else {
            let first = ingest.unrecognizedLines.prefix(10).map(String.init).joined(separator: ", ")
            throw RootstockBlueError.io("\(ingest.unrecognizedLines.count) unrecognized Santa log line(s), first: \(first)")
        }
    }
}
