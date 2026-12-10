import Foundation
import os
import RootstockBlueCore

/// Bounded in-memory queue for synthetic events. `enqueue` returns false on a drop; the caller counts it.
///
/// Concurrency: state is owned by `OSAllocatedUnfairLock`, so the buffer is
/// `Sendable` when `Element` is `Sendable` - no `@unchecked Sendable`.
public final class RingBuffer<Element: Sendable>: Sendable {
    private struct State: Sendable {
        var storage: [Element] = []
    }

    private let capacity: Int
    private let lock: OSAllocatedUnfairLock<State>

    public init(capacity: Int = 10_000) {
        self.capacity = max(1, capacity)
        self.lock = OSAllocatedUnfairLock(initialState: State())
    }

    @discardableResult
    public func enqueue(_ element: Element) -> Bool {
        lock.withLock { state in
            if state.storage.count >= capacity {
                return false
            }
            state.storage.append(element)
            return true
        }
    }

    public func dequeueAll() -> [Element] {
        lock.withLock { state in
            let out = state.storage
            state.storage.removeAll(keepingCapacity: true)
            return out
        }
    }
}
