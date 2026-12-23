/** Matches the server's owned list to exported nodes by each label's key property. */
import type { OwnedItem, ViewerNode } from "./types";

/**
 * Exported kind (where it is not `rs_<label>`) and key properties per Neo4j label, as in
 * NODE_KEY_PROPERTY. Applications are matched by app key, or bundle id where it is missing.
 */
const OWNED_LABELS: Record<string, { kind?: string; keys?: string[] }> = {
  TCC_Permission: { kind: "rs_TCCPermission", keys: ["service"] },
  User: { keys: ["node_key"] },
  LocalGroup: { keys: ["node_key"] },
  XPC_Service: { kind: "rs_XPCService", keys: ["node_key"] },
  LaunchItem: { keys: ["node_key"] },
  Keychain_Item: { kind: "rs_KeychainItem", keys: ["node_key"] },
  MDM_Profile: { kind: "rs_MDMProfile", keys: ["identifier"] },
  RemoteAccessService: { kind: "rs_RemoteAccess", keys: ["node_key"] },
  FirewallPolicy: { kind: "rs_Firewall", keys: ["node_key"] },
  LoginSession: { keys: ["node_key"] },
  AuthorizationRight: { kind: "rs_AuthRight", keys: ["node_key"] },
  AuthorizationPlugin: { kind: "rs_AuthPlugin", keys: ["node_key"] },
  SystemExtension: { kind: "rs_SystemExt", keys: ["node_key"] },
  SudoersRule: { keys: ["node_key"] },
  CriticalFile: { keys: ["node_key"] },
  Computer: { keys: ["computer_key"] },
  CertificateAuthority: { kind: "rs_CertAuthority", keys: ["sha256"] },
  BluetoothDevice: { keys: ["address"] },
  KerberosArtifact: { keys: ["node_key"] },
  Vulnerability: { keys: ["cve_id"] },
  AttackTechnique: { keys: ["technique_id"] },
  SandboxProfile: { keys: ["bundle_id"] },
  ADUser: { keys: ["object_id"] },
  ThreatGroup: { keys: ["group_id"] },
  CWE: { keys: ["cwe_id"] },
  Recommendation: { keys: ["key"] },
  Process: { keys: ["process_key"] },
  NetworkListener: { keys: ["listener_key"] },
  TrustedCertificate: { keys: ["certificate_key"] },
  BrowserExtension: { keys: ["extension_key"] },
  InstalledPackage: { keys: ["package_key"] },
};

function sameKeys(candidate: ViewerNode, item: OwnedItem, keys: string[]): boolean {
  return keys.every((key) => {
    const own = item.properties?.[key];
    return own !== undefined && candidate.properties[key] === own;
  });
}

function sameIdentifier(candidate: ViewerNode, item: OwnedItem): boolean {
  const appKey = item.properties?.app_key;
  if (appKey && candidate.properties.app_key) return candidate.properties.app_key === appKey;
  const bundleId = item.properties?.bundle_id;
  if (typeof bundleId === "string") return candidate.properties.bundle_id === bundleId;
  return candidate.properties.name === item.name;
}

export function isOwnedMatch(candidate: ViewerNode, item: OwnedItem): boolean {
  const label = item.labels?.find(
    (name) => candidate.kind === (OWNED_LABELS[name]?.kind ?? `rs_${name}`),
  );
  if (item.labels && label === undefined) return false;
  const keys = label === undefined ? undefined : OWNED_LABELS[label]?.keys;
  return keys ? sameKeys(candidate, item, keys) : sameIdentifier(candidate, item);
}
