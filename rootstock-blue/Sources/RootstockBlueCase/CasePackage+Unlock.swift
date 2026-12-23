import Foundation
import RootstockBlueCore

extension CasePackage {
    /// Clears the lock of a write that was stopped while it was still checking the case.
    /// The lock stays unless its journal says so, no process holds it and the whole case verifies.
    public func unlock(actor: String = NSUserName()) throws {
        if let completed = CaseWriteLock.leftByCompletedWrite(at: writeLockURL) { throw completed }
        guard let lock = try CaseWriteLock.adopt(at: writeLockURL),
              let journal = lock.readJournal(), journal.saysNothingWasWritten
        else {
            throw unfinishedWriteJournalError(lead: "the case stays locked", offerUnlock: false)
        }
        try writeStep(.lockHeld)
        try verifyIntegrity(allowWriteJournal: true)
        try startMutation(lock)
        let detail = "Verified the case; clearing the stale lock left by an interrupted check (operation=\(journal.operation) target=\(journal.target))"
        try writeCustodyRecord(CustodyEvent(actor: actor, action: "unlock", detail: CustodyNotes.escaped(detail)))
        try clearWriteJournal(lock)
    }
}
