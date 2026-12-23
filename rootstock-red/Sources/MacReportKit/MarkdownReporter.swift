/// MarkdownReporter - Rootstock product source (see package README for product doctrine).
import Foundation
import RootstockCore

public enum MarkdownReporter {
    public static func render(
        _ findings: [Finding],
        state: CollectedState? = nil
    ) -> String {
        var md = "# Rootstock Red Assessment Report\n\n"
        md += "- Schema: \(RootstockCore.schemaVersion)\n"
        md += "- Platform: \(RootstockCore.version)\n"
        md += "- Findings: \(findings.count)\n\n"

        if let host = state?.host {
            md += "## Host\n\n"
            md += "- Hostname: \(literal(host.hostname))\n"
            md += "- User: \(literal(host.username))\(host.isRoot ? " (assessment ran as root)" : "")\n"
            md += "- OS: \(literal(host.osVersion)) (\(literal(host.arch)))\n\n"
        }

        md += "## Findings\n\n"
        if findings.isEmpty {
            md += "_No findings._\n"
            return md
        }

        md += findingsSection(findings)
        return md
    }

    private static func findingsSection(_ findings: [Finding]) -> String {
        Severity.allCases.reversed().map { severity in
            let group = findings.filter { $0.severity == severity }
            return group.isEmpty ? "" : "### \(severity.rawValue.uppercased()) (\(group.count))\n\n" + group.map(renderFinding).joined()
        }.joined()
    }

    private static func renderFinding(_ finding: Finding) -> String {
        var text = "#### \(literal(finding.id)) - \(literal(finding.title))\n\n- Confidence: \(literal(finding.confidence.rawValue))\n- Category: \(literal(finding.category.rawValue))\n"
        if let score = finding.opsecScore { text += "- OPSEC score: \(score)\n" }
        if !finding.attackTechniques.isEmpty { text += "- ATT&CK: \(finding.attackTechniques.map(literal).joined(separator: ", "))\n" }
        text += evidenceSection(finding.evidence)
        if !finding.remediation.isEmpty { text += "- Remediation: \(finding.remediation.map(literal).joined(separator: "; "))\n" }
        return text + "\n"
    }

    private static func evidenceSection(_ evidence: [Evidence]) -> String {
        guard !evidence.isEmpty else { return "" }
        let shown = evidence.prefix(10).map { evidence in
            "  - \(literal(evidence.type))\(evidence.path.map { " (\(literal($0)))" } ?? ""): \(literal(evidence.detail))\n"
        }.joined()
        let omitted = evidence.count - 10
        return "- Evidence:\n" + shown + (omitted > 0 ? "  - (\(omitted) more not shown; the JSON and JSONL formats list all)\n" : "")
    }

    /// Names come from the assessed host. Scalar by scalar, so that a combining mark cannot shield
    /// Markdown syntax, and no control or format character reaches the reader's terminal.
    private static func literal(_ value: String) -> String {
        var text = ""
        var previous: Unicode.Scalar?
        for scalar in value.unicodeScalars {
            if !(scalar == "\n" && previous == "\r") { text += escaped(scalar) }
            previous = scalar
        }
        return text
    }

    private static func escaped(_ scalar: Unicode.Scalar) -> String {
        switch scalar {
        case "\r", "\n": return " "
        case "&": return "&amp;"
        case "<": return "&lt;"
        case ">": return "&gt;"
        case "\\", "`", "[", "]", "*", "_", "|", "#": return "\\\(scalar)"
        default: return visible(scalar)
        }
    }

    private static func visible(_ scalar: Unicode.Scalar) -> String {
        switch scalar.properties.generalCategory {
        case .control, .format: return "\\u{\(String(scalar.value, radix: 16, uppercase: true))}"
        default: return String(scalar)
        }
    }
}
