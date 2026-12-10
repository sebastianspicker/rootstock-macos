import Foundation
import RootstockCore

/// Lab PackageKit installer design review plan - documentation only.
public struct PackageKitInstallerPlanLabAction: DocumentationPlanLabAction {
    public static let id = "lab.surface.packagekit_installer_plan"
    public static let consent = ConsentPolicy.labDefault
    static let documentationPlan = DocumentationPlanSpec(focusDefault: "package_script_service,installd,receipts,InstallerSandboxes", directory: "packagekit-installer-plan", filename: "packagekit-plan.md", title: "PackageKit installer design plan", purpose: "PackageKit installer design posture documentation", rules: ["document package_script_service / installd / receipt path inventory only under consent", "never build malicious packages or invoke installd", "never weaponize InstallerSandboxes or preinstall/postinstall scripts", "purple: expect EXEC/WRITE of package services if install observed under ROE"], markerFlag: "ROOTSTOCK_RED_LAB_PACKAGEKIT_INSTALLER=1", reviewNoun: "PackageKit installer design", prohibition: "Never builds pkgs or invokes installd.")
    public init() {}
}
