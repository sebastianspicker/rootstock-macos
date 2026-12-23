import Foundation

extension CaseTimestamp {
    /// Whether an imported time can be stored: 1970 up to 2100. Outside that range the case
    /// cannot read its own record back.
    public static func isStorable(_ date: Date) -> Bool {
        date.timeIntervalSince1970 >= 0 && date.timeIntervalSince1970 < 4_102_444_800
    }
}
