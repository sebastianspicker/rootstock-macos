/** Draw graph primitives with conservative viewport bounds. */
import {
  around,
  intersects,
  viewportBounds,
  textWidth,
  canvasFont,
  canvasLabelColor,
} from "./canvas-cache";
import type { Bounds, CanvasColorToken } from "./canvas-cache";
import { kindCode } from "./kinds";
import { displayKind, nodeRadius, nodeSeverity } from "./model";
import { BoxIndex } from "./spatial";
import type { Controller } from "./runtime";
import type { ViewerNode } from "./types";
import type { CanvasHandlers } from "./canvas";
export { drawEdges } from "./canvas-edges";
type Point = { x: number; y: number };

export type NodeShape = "circle" | "diamond" | "square" | "triangle" | "hexagon";

const LABEL_MAX_CHARACTERS = 28;
/** Labels keep their size on screen; past this many, only the nodes under attention get one. */
const LABEL_LIMIT = 250;
/** Cell of the label index in screen pixels: about the height of a label. */
const LABEL_CELL = 48;
const LABEL_SIZE = 13;
const CAPTION_SIZE = 12;
const CODE_MIN_PIXELS = 7;
const SEVERITY_TOKENS: Record<string, CanvasColorToken> = {
  critical: "--critical",
  high: "--high",
  medium: "--medium",
  low: "--low",
};

export const NODE_SHAPE_RULES: ReadonlyArray<{
  pattern: RegExp;
  shape: Exclude<NodeShape, "circle">;
}> = [
  { pattern: /Vulnerability|AttackTechnique|ThreatGroup|CWE/, shape: "diamond" },
  { pattern: /TCCPermission|Entitlement|AuthRight|SandboxProfile/, shape: "hexagon" },
  { pattern: /User|Group/, shape: "triangle" },
  { pattern: /Host|Service|Daemon|LaunchAgent|Process|NetworkListener/, shape: "square" },
];

function drawNodeShape(
  context: CanvasRenderingContext2D,
  x: number,
  y: number,
  radius: number,
  kind: string,
): void {
  const shape = nodeShape(kind);
  context.beginPath();
  if (shape === "circle") context.arc(x, y, radius, 0, Math.PI * 2);
  else if (shape === "square") context.rect(x - radius, y - radius, radius * 2, radius * 2);
  else drawPolygon(context, x, y, radius, shape);
}

function nodeShape(kind: string): NodeShape {
  return NODE_SHAPE_RULES.find((rule) => rule.pattern.test(kind))?.shape ?? "circle";
}

function drawPolygon(
  context: CanvasRenderingContext2D,
  x: number,
  y: number,
  radius: number,
  shape: "diamond" | "triangle" | "hexagon",
): void {
  const sides = shape === "diamond" ? 4 : shape === "triangle" ? 3 : 6;
  // A diamond is a square standing on a vertex, so it needs no rotation from angle 0.
  const rotation = shape === "triangle" ? -Math.PI / 2 : 0;
  for (let index = 0; index < sides; index += 1) {
    const angle = rotation + (index / sides) * Math.PI * 2;
    const px = x + Math.cos(angle) * radius;
    const py = y + Math.sin(angle) * radius;
    if (index === 0) context.moveTo(px, py);
    else context.lineTo(px, py);
  }
  context.closePath();
}

type NodeFrame = { node: ViewerNode; position: Point; radius: number };

/** Shapes first, then labels and badges, so later nodes never paint over earlier labels. */
export function drawNodes(
  controller: Controller,
  worldPosition: CanvasHandlers["worldPosition"],
): void {
  const { state } = controller;
  const { context } = controller.dom;
  const frames: NodeFrame[] = [];
  for (const node of state.graph.nodes) {
    if (!state.render.visibleNodeIds.has(node.id)) continue;
    const frame = {
      node,
      position: worldPosition(controller, node),
      radius: nodeRadius(state.graph, node.id, state.viewport.transform.k),
    };
    frames.push(frame);
    drawVisibleNodeShape(controller, frame);
  }
  if (state.selection.showLabels) drawNodeLabels(controller, frames);
  for (const frame of frames) drawNodeBadges(controller, frame);
  context.globalAlpha = 1;
  context.setLineDash([]);
}

function isSelected(controller: Controller, nodeId: string): boolean {
  const { selectedId, pinnedId } = controller.state.selection;
  return selectedId === nodeId || pinnedId === nodeId;
}

function isOnPath(controller: Controller, nodeId: string): boolean {
  return controller.state.selection.path.result?.nodeIds.has(nodeId) === true;
}

/** In Graph, a retained modeled path and the selection keep full weight; the rest recedes. */
function nodeAlpha(controller: Controller, nodeId: string): number {
  const { workspace, selection } = controller.state;
  if (workspace !== "graph" || !selection.path.result) return 1;
  return isOnPath(controller, nodeId) || isSelected(controller, nodeId) ? 1 : 0.3;
}

function underAttention(controller: Controller, nodeId: string): boolean {
  return (
    isSelected(controller, nodeId) ||
    controller.state.selection.hoveredId === nodeId ||
    isOnPath(controller, nodeId)
  );
}

/** Selected, hovered and path nodes first, then by severity; a label never covers an earlier one. */
function drawNodeLabels(controller: Controller, frames: NodeFrame[]): void {
  const order = ["critical", "high", "medium", "low", "informational", ""];
  const rank = (node: ViewerNode): number =>
    underAttention(controller, node.id) ? -1 : order.indexOf(nodeSeverity(node));
  const view = viewportBounds(controller);
  const near = frames.filter((frame) => intersects(view, labelReach(controller, frame)));
  const placed = new BoxIndex(LABEL_CELL / controller.state.viewport.transform.k);
  for (const frame of near) placed.add(nodeBounds(frame));
  let drawn = 0;
  for (const frame of near.sort((left, right) => rank(left.node) - rank(right.node))) {
    if (drawn >= LABEL_LIMIT) return;
    const box = freeLabelBounds(controller, frame, placed);
    if (!box || !intersects(view, box)) continue;
    placed.add(box);
    drawNodeLabel(controller, frame);
    drawn += 1;
  }
}

/** Where the label goes, or null when something is there already. */
function freeLabelBounds(
  controller: Controller,
  frame: NodeFrame,
  placed: BoxIndex,
): Bounds | null {
  if (underAttention(controller, frame.node.id)) return labelBounds(controller, frame);
  // Most nodes of a crowded graph have a neighbour right below; that needs no text measuring.
  if (placed.hits(labelCore(controller, frame))) return null;
  const box = labelBounds(controller, frame);
  return placed.hits(box) ? null : box;
}

/** Everything a node and its label can touch, from the longest label allowed. */
function labelReach(controller: Controller, { position, radius }: NodeFrame): Bounds {
  const { k } = controller.state.viewport.transform;
  return around(position.x, position.y, radius + (LABEL_MAX_CHARACTERS * LABEL_SIZE) / 2 / k);
}

/** The middle of the label box, which every label covers. */
function labelCore(controller: Controller, { position, radius }: NodeFrame): Bounds {
  const { k } = controller.state.viewport.transform;
  return {
    left: position.x - 6 / k,
    right: position.x + 6 / k,
    top: position.y + radius + 4 / k,
    bottom: position.y + radius + 30 / k,
  };
}

function nodeBounds({ position, radius }: NodeFrame): Bounds {
  return around(position.x, position.y, radius);
}

function drawVisibleNodeShape(controller: Controller, { node, position, radius }: NodeFrame): void {
  const { context } = controller.dom;
  const k = controller.state.viewport.transform.k;
  if (!intersects(viewportBounds(controller), around(position.x, position.y, radius + 14))) return;
  const selected = isSelected(controller, node.id);
  context.globalAlpha = nodeAlpha(controller, node.id);
  if (selected) drawSelectionRings(context, position, radius, k);
  if (controller.state.selection.hoveredId === node.id) drawHoverRing(context, position, radius, k);
  drawNodeShape(context, position.x, position.y, radius, node.kind);
  // The fill is the severity; an unscored node keeps the ground color and its outline.
  const token = SEVERITY_TOKENS[nodeSeverity(node)];
  context.fillStyle = token
    ? canvasLabelColor(token, "#666666")
    : canvasLabelColor("--ink-deep", "#ffffff");
  context.fill();
  context.lineWidth = (selected ? 2.5 : 1.25) / k;
  context.strokeStyle = canvasLabelColor("--text", "#111111");
  context.stroke();
  drawKindCode(context, node, position, radius, k, token !== undefined);
  context.globalAlpha = 1;
}

/** The two-letter kind code; left out when it would be too small to read. */
function drawKindCode(
  context: CanvasRenderingContext2D,
  node: ViewerNode,
  position: Point,
  radius: number,
  k: number,
  scored: boolean,
): void {
  const narrow = nodeShape(node.kind) === "diamond" || nodeShape(node.kind) === "triangle";
  const size = radius * (narrow ? 0.72 : 0.9);
  if (size * k < CODE_MIN_PIXELS) return;
  context.font = canvasFont("700", size);
  context.fillStyle = scored
    ? canvasLabelColor("--on-severity", "#ffffff")
    : canvasLabelColor("--text", "#111111");
  context.textAlign = "center";
  context.textBaseline = "middle";
  // A triangle's visual center lies below the center of its circle.
  const drop = nodeShape(node.kind) === "triangle" ? radius * 0.14 : 0;
  context.fillText(kindCode(node.kind), position.x, position.y + drop + size * 0.05);
  context.textAlign = "start";
  context.textBaseline = "alphabetic";
}

function drawHoverRing(
  context: CanvasRenderingContext2D,
  position: Point,
  radius: number,
  k: number,
): void {
  context.beginPath();
  context.arc(position.x, position.y, radius + 4 / k, 0, Math.PI * 2);
  context.lineWidth = 1 / k;
  context.strokeStyle = canvasLabelColor("--muted", "#4a4a4a");
  context.stroke();
}

function truncateLabel(label: string, limit = LABEL_MAX_CHARACTERS): string {
  return label.length > limit ? `${label.slice(0, limit - 1)}…` : label;
}

/** The box of both label lines below the node, in world units. */
function labelBounds(controller: Controller, { node, position, radius }: NodeFrame): Bounds {
  const { context } = controller.dom;
  const k = controller.state.viewport.transform.k;
  const severity = nodeSeverity(node);
  const caption = displayKind(node.kind) + (severity ? ` · ${severity}` : "");
  const half =
    Math.max(
      textWidth(context, canvasFont("600", LABEL_SIZE), truncateLabel(node.label ?? node.id)),
      textWidth(context, canvasFont("400", CAPTION_SIZE), caption),
    ) /
    (2 * k);
  const top = position.y + radius + 3 / k;
  return { left: position.x - half, right: position.x + half, top, bottom: top + 31 / k };
}

function drawSelectionRings(
  context: CanvasRenderingContext2D,
  position: Point,
  radius: number,
  k = 1,
): void {
  for (const [offset, alpha] of [
    [7, 0.9],
    [12, 0.45],
  ] as const) {
    context.beginPath();
    context.arc(position.x, position.y, radius + offset / k, 0, Math.PI * 2);
    context.globalAlpha = alpha;
    context.strokeStyle = canvasLabelColor("--text", "#111111");
    context.lineWidth = (offset === 7 ? 2 : 1) / k;
    context.stroke();
  }
  context.globalAlpha = 1;
}

/** Text with a ground-colored halo so labels stay legible where they cross relationships. */
function haloText(context: CanvasRenderingContext2D, text: string, x: number, y: number): void {
  context.lineWidth = 3;
  context.lineJoin = "round";
  context.strokeStyle = canvasLabelColor("--ink-deep", "#ffffff");
  context.strokeText(text, x, y);
  context.fillText(text, x, y);
}

/** Two lines: the label, then `Kind · severity` with the severity word in its color. */
function drawNodeLabel(controller: Controller, { node, position, radius }: NodeFrame): void {
  const { context } = controller.dom;
  const k = controller.state.viewport.transform.k;
  const severity = nodeSeverity(node);
  const kind = displayKind(node.kind) + (severity ? " · " : "");
  const captionFont = canvasFont("400", CAPTION_SIZE);
  const kindWidth = textWidth(context, captionFont, kind);
  const total = kindWidth + (severity ? textWidth(context, captionFont, severity) : 0);
  context.save();
  // Text is set in screen pixels: the system font spaces its letters by size.
  context.translate(position.x, position.y + radius);
  context.scale(1 / k, 1 / k);
  context.globalAlpha = nodeAlpha(controller, node.id);
  context.textAlign = "center";
  context.fillStyle = canvasLabelColor("--text", "#111111");
  context.font = canvasFont("600", LABEL_SIZE);
  haloText(context, truncateLabel(node.label ?? node.id), 0, 15);
  context.font = captionFont;
  context.textAlign = "start";
  context.fillStyle = canvasLabelColor("--subtle", "#666666");
  haloText(context, kind, -total / 2, 30);
  if (severity) {
    context.fillStyle = canvasLabelColor(SEVERITY_TOKENS[severity] ?? "--subtle", "#666666");
    haloText(context, severity, kindWidth - total / 2, 30);
  }
  context.restore();
}

/** Numbered modeled-path steps at the top left; an owned flag at the top right. */
function drawNodeBadges(controller: Controller, { node, position, radius }: NodeFrame): void {
  const { context } = controller.dom;
  const k = controller.state.viewport.transform.k;
  const corner = radius * 0.95;
  if (!intersects(viewportBounds(controller), around(position.x, position.y, radius + 12 / k)))
    return;
  const step = controller.state.selection.path.result?.orderedNodeIds.indexOf(node.id) ?? -1;
  if (step >= 0) {
    const center = { x: position.x - corner, y: position.y - corner };
    context.beginPath();
    context.arc(center.x, center.y, 9 / k, 0, Math.PI * 2);
    context.fillStyle = canvasLabelColor("--path", "#6d28d9");
    context.fill();
    context.fillStyle = canvasLabelColor("--ink", "#ffffff");
    context.font = canvasFont("700", 11 / k);
    context.textAlign = "center";
    context.textBaseline = "middle";
    context.fillText(String(step + 1), center.x, center.y + 0.5 / k);
    context.textAlign = "start";
    context.textBaseline = "alphabetic";
  }
  if (node.properties.owned === true) {
    const size = 8 / k;
    context.fillStyle = canvasLabelColor("--text", "#111111");
    context.fillRect(position.x + corner - size / 2, position.y - corner - size / 2, size, size);
  }
}
