public struct AirplayReceiverSurfaceParser: SurfaceMarkerParser {
    static let spec = SurfaceMarkerSpec(
        manifest: PluginManifest(id: "AIRPLAYRX"),
        fileStem: "airplay_receiver_surface",
        fieldPrefix: "airplayrx",
        eventType: "airplay.receiver",
        defaultRiskTag: "airplay_surface",
        defaultNotes: "AirPlay receiver dual-use markers - never enables AirPlay Receiver or spoofs AirPlay targets"
    )

    public init() {}
}
