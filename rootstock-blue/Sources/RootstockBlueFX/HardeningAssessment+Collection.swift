import Foundation
import RootstockBlueCore

extension HardeningAssessment {
    static func containsAny(_ value: String, terms: [String]) -> Bool {
        terms.contains { value.contains($0) }
    }

    static func passFinding(_ control: String, _ title: String, from events: [EventEnvelope]) -> Finding {
        let sources = Set(events.compactMap(source(of:))).sorted().joined(separator: ", ")
        return Finding(control: control, status: "pass", severity: "info", title: title, detail: "\(title): the evidence was read.", remediation: "No action.", evidence: sources)
    }

    /// Where a value comes from; one that only the prepared input states says so.
    static func source(of event: EventEnvelope) -> String? {
        if event.fields[FieldTaxonomy.protectionSourceNote] != nil { return "from security_posture.json, unverified" }
        if event.fields["ir.mode"] == "live" { return "live probe" }
        return event.fields["protection.source"] ?? event.rawRef
    }

    static func unknownFinding(_ control: String, _ title: String, evidence: String = "") -> Finding {
        Finding(control: control, status: "unknown", severity: "low", title: title, detail: "\(title): the available evidence does not state it.", remediation: "Confirm the state on the live host.", evidence: evidence)
    }

    /// Only http(s) URLs on `apple.com` or below it, by whole labels. Anything else is not Apple.
    static func isAppleUpdateURL(_ value: String) -> Bool {
        guard let url = URL(string: value), ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
              let host = url.host?.lowercased() else { return false }
        return host == "apple.com" || host.hasSuffix(".apple.com")
    }

    /// Whole domain labels of a host or URL. "evil" is a fixture word, so it counts only
    /// below the reserved test domains.
    static func namesSuspectHost(_ value: String) -> Bool {
        // Without "//" a host with a port would read as a scheme.
        let host = URL(string: value.contains("://") ? value : "//" + value)?.host ?? value
        let labels = host.lowercased().split(separator: ".").map(String.init)
        if labels.contains("c2") || labels.contains("malware") { return true }
        return labels.contains("evil") && ["example", "test", "invalid"].contains(labels.last ?? "")
    }

    static func assessControlFindings(_ events: [EventEnvelope]) -> [Finding] {
        [assessProtections(events), assessPreparedInputConflicts(events), assessRemoteAccess(events), assessLaunchdOverrides(events), assessSudoers(events), assessShellProfiles(events), assessEmond(events), assessSystemExtensions(events), assessSecurityCoverage(events)].flatMap { $0 }
    }

    static func assessWaveFourFindings(_ events: [EventEnvelope]) -> [Finding] {
        [assessPrivHelpers(events), assessFolderActions(events), assessLoginHooks(events), assessAccountPosture(events), assessSoftwareUpdate(events), assessLockdownMode(events)].flatMap { $0 }
    }

    static func assessWaveFiveFindings(_ events: [EventEnvelope]) -> [Finding] {
        [assessAuthPlugins(events), assessNetUsage(events), assessCodesign(events), assessKeychainMeta(events), assessARDAllLocalUsers(events)].flatMap { $0 }
    }

    static func assessWaveSixFindings(_ events: [EventEnvelope]) -> [Finding] {
        [assessTrashSensitive(events), assessSpotlightSensitive(events), assessFirefoxSuspiciousDownload(events), assessNotificationSensitive(events), assessQuickLookSensitive(events), assessScreenTimeSuspicious(events), assessICloudDesktopDocuments(events), assessSavedStateSuspicious(events)].flatMap { $0 }
    }

    static func assessWaveSevenFindings(_ events: [EventEnvelope]) -> [Finding] {
        [assessCookieEvilDomain(events), assessBookmarkEvilDomain(events), assessOfficeMRUSensitive(events), assessPrintSensitiveJob(events), assessNotesSensitiveMarker(events), assessIDeviceBackupUnencrypted(events), assessMSRDCRemoteConnection(events), assessCloudSyncExfilProvider(events)].flatMap { $0 }
    }

    static func assessWaveEightToTwelveFindings(_ events: [EventEnvelope]) -> [Finding] {
        [assessPackageKitInstallerDesign(events), assessArchiveQuarantineExtractor(events), assessInfoStealerPathPlane(events), assessTCCESFVisibilityDepth(events), assessURLSchemeHandler(events), assessLaunchdOverrideDepth(events), assessBrowserExtensionDualUse(events), assessShortcutsAppIntents(events)].flatMap { $0 }
    }

    static func assessWaveThirteenToFourteenFindings(_ events: [EventEnvelope]) -> [Finding] {
        surfaceMarkerFindings(events, automationMarkers + systemSurfaceMarkers)
    }

    static func assessWaveFifteenFindings(_ events: [EventEnvelope]) -> [Finding] {
        surfaceMarkerFindings(events, localServiceMarkers)
    }

    static func assessWaveSixteenFindings(_ events: [EventEnvelope]) -> [Finding] {
        surfaceMarkerFindings(events, continuityMarkers + userDataMarkers)
    }

    static func offlineFoundationEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [HostIRPosture.enumerateOffline(source: source), ShellProfilesParser().parse(source: source), EmondParser().parse(source: source), SudoersParser().parse(source: source), LaunchdOverridesParser().parse(source: source), offlineSystemExtensionInventory(source), PrivHelpersParser().parse(source: source), FolderActionsParser().parse(source: source), LoginHooksParser().parse(source: source)].flatMap { $0 }
    }

    /// The inventory's events, plus an unread listing when a file of it could not be read whole.
    private static func offlineSystemExtensionInventory(_ source: ImageSource) throws -> [EventEnvelope] {
        let log = ArtifactFailureLog()
        let callerLog = ArtifactIO.failures
        defer { log.forward(to: callerLog) }
        let events = try ArtifactIO.$failures.withValue(log) { try SystemExtensionsParser().parse(source: source) }
        guard !log.snapshot().isEmpty else { return events }
        let unread = HostIRPosture.protectionEvent(name: "SystemExtension", enabled: "unknown", mode: "offline", extra: ["sysext.state": "unknown"])
        return events + [unread]
    }

    static func offlineWaveFiveEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [AuthPluginsParser().parse(source: source), NetUsageParser().parse(source: source), USBHistoryParser().parse(source: source), KeychainMetaParser().parse(source: source), CodesignParser().parse(source: source), ARDParser().parse(source: source)].flatMap { $0 }
    }

    static func offlineWaveSixEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [SpotlightParser().parse(source: source), TrashParser().parse(source: source), DocRevisionsParser().parse(source: source), SavedStateParser().parse(source: source), FirefoxParser().parse(source: source), NotificationsParser().parse(source: source), QuickLookParser().parse(source: source), ScreenTimeParser().parse(source: source), ICloudParser().parse(source: source)].flatMap { $0 }
    }

    static func offlineWaveSevenEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [CookiesParser().parse(source: source), BookmarksParser().parse(source: source), OfficeMRUParser().parse(source: source), PrintJobsParser().parse(source: source), NotesParser().parse(source: source), IDeviceBackupParser().parse(source: source), MSRDCParser().parse(source: source), CloudSyncParser().parse(source: source)].flatMap { $0 }
    }

    static func offlineWaveEightToTwelveEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [PackageKitDesignParser().parse(source: source), ArchiveExtractorParser().parse(source: source), InfoStealerPathParser().parse(source: source), TCCESFVisibilityParser().parse(source: source), URLSchemeHandlerParser().parse(source: source), LaunchdOverrideDepthParser().parse(source: source), BrowserExtensionDualUseParser().parse(source: source), ShortcutsAppIntentsParser().parse(source: source), WeblocInetlocParser().parse(source: source), MailRulesAutomationParser().parse(source: source), UnifiedLogObservationParser().parse(source: source), DockPersistenceSurfaceParser().parse(source: source), OsascriptScptDeliveryParser().parse(source: source), NetworkShareMountParser().parse(source: source)].flatMap { $0 }
    }

    static func offlineWaveThirteenToFourteenEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [CalendarRemindersAutomationParser().parse(source: source), GatekeeperAssessmentHistoryParser().parse(source: source), HomebrewPackageDualUseParser().parse(source: source), CupsPrintDualUseParser().parse(source: source), ScreenCapturePrivacyDualUseParser().parse(source: source), AutomatorWorkflowParser().parse(source: source), IcloudDrivePathParser().parse(source: source), BluetoothContinuityDepthParser().parse(source: source), FontValidationDualuseParser().parse(source: source), QuicklookCacheDepthParser().parse(source: source), DnsResolverDualuseParser().parse(source: source), LsQuarantineDbDepthParser().parse(source: source), PamAuthModuleParser().parse(source: source), CronAtJobDepthParser().parse(source: source), NotesMetadataPlaneParser().parse(source: source)].flatMap { $0 }
    }

    static func offlineWaveFifteenEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [PhotosLibraryPathParser().parse(source: source), VpnConfigDualuseParser().parse(source: source), SandboxContainerDepthParser().parse(source: source), XpcMachServiceDepthParser().parse(source: source), TmLocalSnapshotDepthParser().parse(source: source), EmondLegacyDepthParser().parse(source: source), ScreenSharingArdDepthParser().parse(source: source), KeychainAclPathParser().parse(source: source), PythonRuntimeDualuseParser().parse(source: source), ShellPluginManagerParser().parse(source: source)].flatMap { $0 }
    }

    static func offlineWaveSixteenEvents(_ source: ImageSource) throws -> [EventEnvelope] {
        try [AirplayReceiverSurfaceParser().parse(source: source), HandoffClipboardDepthParser().parse(source: source), ImessagePathPlaneParser().parse(source: source), FacetimeCameraSurfaceParser().parse(source: source), FinderSyncExtensionParser().parse(source: source), FileproviderDomainParser().parse(source: source), NotificationCenterDepthParser().parse(source: source), SiriSuggestionsPlaneParser().parse(source: source), SpotlightImporterDepthParser().parse(source: source), ContactsPathPlaneParser().parse(source: source), CalendarServerPathParser().parse(source: source), RemindersCloudPathParser().parse(source: source), MapsLocationPathParser().parse(source: source), WeatherWidgetPathParser().parse(source: source), MusicLibraryPathParser().parse(source: source), BooksPathPlaneParser().parse(source: source), PodcastsPathPlaneParser().parse(source: source), TvAppPathPlaneParser().parse(source: source), HomekitPathPlaneParser().parse(source: source), HealthPathPlaneParser().parse(source: source), WalletPassPathParser().parse(source: source), FindmyPathPlaneParser().parse(source: source), ShortcutsIcloudSyncParser().parse(source: source), DevicemanagementProfileParser().parse(source: source), SoftwareupdateCatalogParser().parse(source: source)].flatMap { $0 }
    }

    // MARK: - Surface markers

    /// A marker says that something exists on the host, which is no failed control.
    struct SurfaceMarker: Sendable {
        let control: String
        let plugin: String
        let eventType: String
        let prefix: String
        /// The tag the parser gives every record; any other tag is a risk tag.
        let surfaceTag: String
        let title: String
        let noun: String
        let never: String
    }

    static func surfaceMarkerFindings(_ events: [EventEnvelope], _ markers: [SurfaceMarker]) -> [Finding] {
        markers.compactMap { surfaceMarkerFinding(events, $0) }
    }

    private static func riskTags(of event: EventEnvelope, _ marker: SurfaceMarker) -> [String] {
        (event.fields["\(marker.prefix).risk_tags"] ?? "").lowercased().split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
    }

    private static func surfaceMarkerFinding(_ events: [EventEnvelope], _ marker: SurfaceMarker) -> Finding? {
        let marked = events.filter { event in
            (event.sourcePlugin == marker.plugin || event.eventType == marker.eventType)
                && (!(event.fields["\(marker.prefix).path"] ?? "").isEmpty || !riskTags(of: event, marker).isEmpty)
        }
        guard !marked.isEmpty else { return nil }
        let tagged = marked.filter { riskTags(of: $0, marker).contains { $0 != marker.surfaceTag } }
        let sample = (tagged.isEmpty ? marked : tagged).prefix(4).map {
            let path = $0.fields["\(marker.prefix).path"] ?? ""
            let name = $0.fields["\(marker.prefix).name"] ?? ""
            let tags = $0.fields["\(marker.prefix).risk_tags"] ?? ""
            return "\(name) path=\(path) tags=\(tags)".trimmingCharacters(in: .whitespaces)
        }.joined(separator: " | ")
        return Finding(
            control: marker.control,
            status: tagged.isEmpty ? "info" : "warn",
            severity: tagged.isEmpty ? "info" : "medium",
            title: tagged.isEmpty ? marker.title : "\(marker.title) with risk tags",
            detail: "\(marked.count) \(marker.noun) marker(s), \(tagged.count) with risk tags. Path/meta only; never \(marker.never).",
            remediation: "Inventory and baseline \(marker.noun) artifacts. Correlate unexpected markers with delivery or lateral timelines. Restrict dual-use paths via MDM where available. Do not export secrets into case packages.",
            evidence: sample
        )
    }
}
