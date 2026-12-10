public struct HomekitPathPlaneParser: SurfaceMarkerParser {
    static let spec = SurfaceMarkerSpec(
        manifest: PluginManifest(id: "HKPATH"),
        fileStem: "homekit_path_plane",
        fieldPrefix: "hkpath",
        eventType: "homekit.path",
        defaultRiskTag: "homekit_surface",
        defaultNotes: "HomeKit path plane markers - never enumerates HomeKit accessory secrets or pairs devices"
    )

    public init() {}
}
