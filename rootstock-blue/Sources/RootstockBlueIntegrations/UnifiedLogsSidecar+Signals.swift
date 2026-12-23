import Darwin

/// Written only by the signal handler; the drain loop reads it and signals the child's group.
nonisolated(unsafe) private var receivedSignal: sig_atomic_t = 0

enum SidecarInterrupt {
    typealias Handlers = [(signal: Int32, previous: sigaction)]

    static var pending: Int32 { receivedSignal }

    /// The sidecar runs in its own process group, so a terminal interrupt would reach only Blue.
    static func install() -> Handlers {
        receivedSignal = 0
        var installed: Handlers = []
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            var previous = sigaction()
            guard sigaction(signal, nil, &previous) == 0, !isIgnored(previous) else { continue }
            var action = sigaction()
            action.__sigaction_u.__sa_handler = { receivedSignal = $0 }
            sigemptyset(&action.sa_mask)
            if sigaction(signal, &action, nil) == 0 { installed.append((signal, previous)) }
        }
        return installed
    }

    static func restore(_ handlers: Handlers) {
        for handler in handlers {
            var previous = handler.previous
            sigaction(handler.signal, &previous, nil)
        }
    }

    /// An inherited ignore (nohup, background job) stays in force.
    private static func isIgnored(_ action: sigaction) -> Bool {
        unsafeBitCast(action.__sigaction_u.__sa_handler, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self)
    }
}
