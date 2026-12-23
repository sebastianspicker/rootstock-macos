import Foundation
import RootstockBlueCore
import RootstockBlueFX

extension RootstockBlueCLI {
    private struct Options {
        var values: Set<String> = []
        var flags: Set<String> = []
        /// Leading arguments, subcommand included, that are read by position.
        var positions = 0
    }

    /// Keyed by command, or command and subcommand. A new option must be listed here.
    private static let acceptedOptions: [String: Options] = [
        "case create": Options(values: ["--name"], positions: 2),
        "case open": Options(positions: 2),
        "case verify": Options(positions: 2),
        "case unlock": Options(positions: 2),
        "record inject": Options(values: ["--case", "--jsonl", "--profile"]),
        "detect run": Options(values: ["--content-root", "--ruleset", "--case"]),
        "collect": Options(values: ["--content-root", "--case", "--source"], flags: ["--offline"], positions: 1),
        "parse": Options(values: ["--case"], positions: 1),
        "query": Options(positions: 1),
        "export jsonl": Options(positions: 3),
        "export family": Options(positions: 3),
        "report markdown": Options(values: ["--content-root"], positions: 3),
        "ir posture": Options(values: ["--case", "--source"], flags: ["--live"]),
        "ir harden": Options(values: ["--case", "--source"], flags: ["--live"]),
        "ir triage": Options(values: ["--case", "--source", "--content-root"], flags: ["--offline"]),
        "timeline": Options(values: ["--limit"], positions: 1),
        "preflight": Options(values: ["--content-root"], flags: ["--offline"], positions: 1),
        "import scan-json": Options(values: ["--case"], positions: 2),
        "import findings-jsonl": Options(values: ["--case"], positions: 2),
        "uls parse": Options(values: ["--out"], positions: 2),
        "santa ingest": Options(values: ["--case"], positions: 2),
    ]

    /// A mistyped option or a missing value must not silently change what a command does.
    static func requireKnownOptions(command: String, args: [String]) throws {
        let pair = args.first.map { "\(command) \($0)" } ?? command
        let options = acceptedOptions[pair] ?? acceptedOptions[command] ?? Options()
        if let misplaced = args.prefix(options.positions).first(where: isOption) {
            throw RootstockBlueError.io("option \(misplaced) must follow the positional arguments of \(command)")
        }
        // Everything after the case path of `query` is SQL, where `--` starts a comment.
        guard command != "query" else { return }
        var index = 0
        while index < args.count {
            let argument = args[index]
            index += 1
            guard isOption(argument), !options.flags.contains(argument) else { continue }
            guard options.values.contains(argument) else {
                throw RootstockBlueError.io("unknown option \(argument) for \(command)")
            }
            guard index < args.count, !args[index].hasPrefix("--") else {
                throw RootstockBlueError.io("option \(argument) needs a value")
            }
            index += 1
        }
    }

    private static func isOption(_ argument: String) -> Bool {
        argument.count > 1 && argument.hasPrefix("-")
    }

    /// The print helper for anything that can carry evidence.
    static func printLine(_ text: String) {
        print(OutputEscaping.terminal(text))
    }

    /// Runs a command body with its own failure log and reports it once the body has written its results.
    static func reportingArtifactFailures(_ body: () throws -> Void) throws {
        let log = ArtifactFailureLog()
        try ArtifactIO.$failures.withValue(log, operation: body)
        for note in log.notes() { printLine("note: \(note)") }
        try reportArtifactFailures(log.snapshot())
    }

    /// Prints artifact failures and fails the command so scripts see partial evidence.
    static func reportArtifactFailures(_ failures: [String]) throws {
        guard !failures.isEmpty else { return }
        print("failed_artifacts=\(failures.count)")
        for note in failures.prefix(10) { printLine("  warning: \(note)") }
        throw RootstockBlueError.io(
            "\(failures.count) artifact(s) could not be read or parsed; events from readable artifacts were kept"
        )
    }
}
