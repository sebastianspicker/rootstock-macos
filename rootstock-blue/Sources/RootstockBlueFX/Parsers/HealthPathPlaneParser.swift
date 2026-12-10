public struct HealthPathPlaneParser: SurfaceMarkerParser {
    static let spec = SurfaceMarkerSpec(
        manifest: PluginManifest(id: "HLTHPATH"),
        fileStem: "health_path_plane",
        fieldPrefix: "hlthpath",
        eventType: "health.path",
        defaultRiskTag: "health_surface",
        defaultNotes: "Health path plane markers - never exports HealthKit samples or medical records"
    )

    public init() {}
}
