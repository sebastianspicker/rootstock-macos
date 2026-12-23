import Foundation
import RootstockBlueCore

/// The notes of one custody record. Names in them come from the examined source.
public enum CustodyNotes {
    /// A custody record names this many notes and counts the rest.
    public static let maximum = 100

    public static func joined(_ notes: [String]) -> String {
        let named = notes.prefix(maximum).map { " note=\($0)" }.joined()
        return notes.count > maximum ? named + " notes_omitted=\(notes.count - maximum)" : named
    }

    public static func escaped(_ text: String) -> String {
        OutputEscaping.terminal(text)
    }
}
