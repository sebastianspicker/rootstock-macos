public struct SoftwareupdateCatalogParser: SurfaceMarkerParser {
    static let spec = SurfaceMarkerSpec(
        manifest: PluginManifest(id: "SUCAT"),
        fileStem: "softwareupdate_catalog",
        fieldPrefix: "sucat",
        eventType: "softwareupdate.catalog",
        defaultRiskTag: "softwareupdate_surface",
        defaultNotes: "Software Update catalog markers - never points SUS catalogs at attacker mirrors or tampers with update plists"
    )

    public init() {}
}
