public struct FindmyPathPlaneParser: SurfaceMarkerParser {
    static let spec = SurfaceMarkerSpec(
        manifest: PluginManifest(id: "FMPATH"),
        fileStem: "findmy_path_plane",
        fieldPrefix: "fmpath",
        eventType: "findmy.path",
        defaultRiskTag: "findmy_surface",
        defaultNotes: "Find My path plane markers - never queries Find My device locations or dumps owner tokens"
    )

    public init() {}
}
