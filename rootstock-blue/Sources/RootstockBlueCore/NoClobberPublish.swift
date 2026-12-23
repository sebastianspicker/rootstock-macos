import Darwin

/// Publishes a staged file under its final name without ever replacing an existing one.
public enum NoClobberPublish {
    /// Returns 0 on success, otherwise the errno of the last attempt. Volumes without hard links
    /// (exFAT, some network shares) fall back to an exclusive rename.
    public static func publish(
        _ staged: String,
        to destination: String,
        link: (UnsafePointer<CChar>, UnsafePointer<CChar>) -> Int32 = { Darwin.link($0, $1) }
    ) -> Int32 {
        if link(staged, destination) == 0 { return 0 }
        if errno == EEXIST { return EEXIST }
        return renamex_np(staged, destination, UInt32(RENAME_EXCL)) == 0 ? 0 : errno
    }
}
