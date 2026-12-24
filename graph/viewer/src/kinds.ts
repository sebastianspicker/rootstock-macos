/** Two-letter node codes: on the canvas a kind is a shape and a code, never a colour. */

import { displayKind } from "./model";
import { element } from "./runtime";

/** Kinds whose rule-based code would repeat another kind's; compared without case. */
const CODES: Record<string, string> = {
  AuthPlugin: "Pg",
  Configuration: "Cg",
  CveAsset: "As",
  CveAssetContext: "Ax",
  CveCertificate: "Ct",
  CveCoverageGap: "Gp",
  CveDataContext: "Dx",
  CveFinding: "Fd",
  CveIdentityContext: "Ix",
  CveOwner: "Ow",
  CveRemediation: "Rm",
  CveRepository: "Rp",
  CveWebApp: "Wa",
  CWE: "We",
  Protection: "Pt",
};

/** Initials of the first two words, or the first two letters of a one-word kind. */
export function kindCode(kind: string): string {
  const name = kind.replace(/^rs_/, "");
  const fixed = Object.hasOwn(CODES, name) ? CODES[name] : undefined;
  if (fixed) return fixed;
  const [first = "", second = ""] = displayKind(kind).split(" ");
  const letters = second ? first.charAt(0) + second.charAt(0) : first.slice(0, 2);
  return letters.charAt(0).toUpperCase() + letters.slice(1).toLowerCase();
}

export function kindMark(kind: string): HTMLSpanElement {
  return element("span", { class: "kind-code", "aria-hidden": "true", text: kindCode(kind) });
}
