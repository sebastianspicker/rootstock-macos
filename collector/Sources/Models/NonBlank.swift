import Foundation

extension String {
    /// Nil when the text is empty or only whitespace. The scan contract rejects empty names,
    /// so a blank value from the host counts as absent.
    public var nonBlank: String? {
        trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : self
    }
}
