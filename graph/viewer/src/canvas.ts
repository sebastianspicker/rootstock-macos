import { drawEdges, drawNodes } from "./canvas-drawing";
/** Draws the graph canvas and translates pointer gestures into node dragging or viewport panning. */

import type { Controller } from "./runtime";
import type { ViewerNode } from "./types";

type Point = { x: number; y: number };
export interface CanvasHandlers {
  closeInspector(controller: Controller): void;
  hideContextMenu(controller: Controller): void;
  markDirty(controller: Controller): void;
  rebuildSpatial(controller: Controller): void;
  selectNode(controller: Controller, nodeId: string): void;
  showContextMenu(controller: Controller, event: MouseEvent, node: ViewerNode): void;
  worldPosition(controller: Controller, node: ViewerNode): Point;
}

function canvasPoint(controller: Controller, event: MouseEvent): Point {
  const rect = controller.dom.canvas.getBoundingClientRect();
  const transform = controller.state.viewport.transform;
  return {
    x: (event.clientX - rect.left - transform.x) / transform.k,
    y: (event.clientY - rect.top - transform.y) / transform.k,
  };
}

function nearestNode(controller: Controller, event: MouseEvent): ViewerNode | null {
  const point = canvasPoint(controller, event);
  return controller.spatial.findNearest(
    point.x,
    point.y,
    20 / controller.state.viewport.transform.k,
  );
}

export function drawFrame(
  controller: Controller,
  worldPosition: CanvasHandlers["worldPosition"],
): void {
  const { state, dom } = controller;
  state.render.frameRequested = false;
  // Outside Graph the canvas is hidden; it stays dirty and is drawn on the way back.
  if (!state.render.dirty || state.workspace !== "graph") return;
  state.render.dirty = false;
  const { context } = dom;
  context.save();
  context.clearRect(0, 0, state.viewport.width, state.viewport.height);
  context.translate(state.viewport.transform.x, state.viewport.transform.y);
  context.scale(state.viewport.transform.k, state.viewport.transform.k);
  drawEdges(controller, worldPosition);
  drawNodes(controller, worldPosition);
  context.restore();
}

const laidOut = new WeakSet<Controller>();

/** Fits once on the first real layout; later resizes keep the user's view centred. */
export function resizeCanvas(controller: Controller, fitViewport: () => void): void {
  // Other workspaces hide the canvas and fill its container with lists of any length.
  if (controller.state.workspace !== "graph") return;
  const rect = controller.dom.graphContainer.getBoundingClientRect();
  const width = Math.round(rect.width);
  const height = Math.round(rect.height);
  if (width < 1 || height < 1) return;
  const viewport = controller.state.viewport;
  const previous = { width: viewport.width, height: viewport.height };
  setCanvasSize(controller, width, height);
  if (!laidOut.has(controller)) {
    laidOut.add(controller);
    fitViewport();
    return;
  }
  viewport.transform.x += (width - previous.width) / 2;
  viewport.transform.y += (height - previous.height) / 2;
  controller.actions.markDirty(controller);
}

/** Setting the size erases the canvas, so an unchanged one keeps its picture. */
function setCanvasSize({ dom, state }: Controller, width: number, height: number): void {
  const dpr = Math.max(1, window.devicePixelRatio || 1);
  state.viewport.width = width;
  state.viewport.height = height;
  state.viewport.devicePixelRatio = dpr;
  const [pixelWidth, pixelHeight] = [Math.round(width * dpr), Math.round(height * dpr)];
  if (dom.canvas.width === pixelWidth && dom.canvas.height === pixelHeight) return;
  dom.canvas.width = pixelWidth;
  dom.canvas.height = pixelHeight;
  dom.context.setTransform(dpr, 0, 0, dpr, 0, 0);
}

/** Wires mutually exclusive node-drag and empty-space pan gestures, including click suppression after a drag. */
export function wireCanvas(controller: Controller, handlers: CanvasHandlers): void {
  bindClick(controller, handlers);
  bindWheel(controller, handlers);
  bindPointerDown(controller, handlers);
  bindPointerMove(controller, handlers);
  bindPointerEnd(controller);
  bindContextMenu(controller, handlers);
  bindPointerLeave(controller);
}

function bindClick(controller: Controller, handlers: CanvasHandlers): void {
  controller.dom.canvas.addEventListener("click", (event) => {
    if (controller.state.pointer.suppressClick) {
      controller.state.pointer.suppressClick = false;
      return;
    }
    handlers.hideContextMenu(controller);
    const hit = nearestNode(controller, event);
    if (hit) handlers.selectNode(controller, hit.id);
    else if (!controller.state.selection.path.active) handlers.closeInspector(controller);
  });
}

function bindWheel(controller: Controller, handlers: CanvasHandlers): void {
  controller.dom.canvas.addEventListener(
    "wheel",
    (event) => {
      event.preventDefault();
      const rect = controller.dom.canvas.getBoundingClientRect();
      const screen = { x: event.clientX - rect.left, y: event.clientY - rect.top };
      const before = canvasPoint(controller, event);
      const transform = controller.state.viewport.transform;
      const nextK = Math.max(
        0.08,
        Math.min(4, transform.k * Math.exp((-wheelPixels(event) * 15) / 10_000)),
      );
      transform.x = screen.x - before.x * nextK;
      transform.y = screen.y - before.y * nextK;
      transform.k = nextK;
      handlers.markDirty(controller);
    },
    { passive: false },
  );
}

/** Normalizes line- and page-mode wheel deltas to pixels before computing zoom. */
function wheelPixels(event: WheelEvent): number {
  if (event.deltaMode === WheelEvent.DOM_DELTA_LINE) return event.deltaY * 16;
  if (event.deltaMode === WheelEvent.DOM_DELTA_PAGE) return event.deltaY * 400;
  return event.deltaY;
}

function bindPointerDown(controller: Controller, handlers: CanvasHandlers): void {
  controller.dom.canvas.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    const point = canvasPoint(controller, event);
    const pointer = controller.state.pointer;
    pointer.mouseDown = { x: event.clientX, y: event.clientY };
    pointer.didDrag = false;
    pointer.suppressClick = false;
    const hit = nearestNode(controller, event);
    if (hit) beginDrag(controller, handlers, hit, point);
    else beginPan(controller, event);
    controller.dom.canvas.setPointerCapture(event.pointerId);
  });
}

function beginDrag(
  controller: Controller,
  handlers: CanvasHandlers,
  node: ViewerNode,
  point: Point,
): void {
  const position = handlers.worldPosition(controller, node);
  controller.state.pointer.draggedId = node.id;
  controller.state.pointer.dragOffset = { x: point.x - position.x, y: point.y - position.y };
}

function beginPan(controller: Controller, event: PointerEvent): void {
  controller.state.pointer.panning = true;
  controller.state.pointer.panStart = { x: event.clientX, y: event.clientY };
}

function bindPointerMove(controller: Controller, handlers: CanvasHandlers): void {
  controller.dom.canvas.addEventListener("pointermove", (event) => {
    if (controller.state.pointer.draggedId || controller.state.pointer.panning) {
      moveActivePointer(controller, event, handlers);
      return;
    }
    updateHover(controller, event);
  });
}

function moveActivePointer(
  controller: Controller,
  event: PointerEvent,
  handlers: CanvasHandlers,
): void {
  const pointer = controller.state.pointer;
  const dx = event.clientX - pointer.mouseDown.x;
  const dy = event.clientY - pointer.mouseDown.y;
  pointer.didDrag ||= dx * dx + dy * dy > 16;
  if (pointer.draggedId) moveNode(controller, event, handlers);
  else if (pointer.panning) moveViewport(controller, event, handlers);
  controller.dom.canvas.classList.add("grabbing");
}

function moveNode(controller: Controller, event: PointerEvent, handlers: CanvasHandlers): void {
  const node = controller.state.graph.nodeById.get(controller.state.pointer.draggedId ?? "");
  if (!node) return;
  const point = canvasPoint(controller, event);
  node.x = point.x - controller.state.pointer.dragOffset.x;
  node.y = point.y - controller.state.pointer.dragOffset.y;
  controller.spatial.update(node);
  handlers.markDirty(controller);
}

function moveViewport(controller: Controller, event: PointerEvent, handlers: CanvasHandlers): void {
  const pointer = controller.state.pointer;
  controller.state.viewport.transform.x += event.clientX - pointer.panStart.x;
  controller.state.viewport.transform.y += event.clientY - pointer.panStart.y;
  pointer.panStart = { x: event.clientX, y: event.clientY };
  handlers.markDirty(controller);
}

function updateHover(controller: Controller, event: PointerEvent): void {
  const hit = nearestNode(controller, event);
  const hoveredId = hit?.id ?? null;
  if (controller.state.selection.hoveredId !== hoveredId) {
    controller.state.selection.hoveredId = hoveredId;
    controller.actions.markDirty(controller);
  }
  const { tooltip } = controller.dom;
  tooltip.replaceChildren();
  if (!hit) {
    tooltip.classList.remove("visible");
    tooltip.hidden = true;
    return;
  }
  tooltip.append(tooltipLine("tt-label", hit.label ?? hit.id), tooltipLine("tt-kind", hit.kind));
  tooltip.style.left = `${event.offsetX + 16}px`;
  tooltip.style.top = `${event.offsetY - 8}px`;
  tooltip.hidden = false;
  tooltip.classList.add("visible");
  controller.dom.canvas.style.cursor = "pointer";
}

function tooltipLine(className: string, text: string): HTMLDivElement {
  const result = document.createElement("div");
  result.className = className;
  result.textContent = text;
  return result;
}

function bindPointerEnd(controller: Controller): void {
  const endPointer = (event: PointerEvent): void => {
    const pointer = controller.state.pointer;
    pointer.suppressClick = pointer.didDrag;
    pointer.draggedId = null;
    pointer.panning = false;
    pointer.didDrag = false;
    controller.dom.canvas.classList.remove("grabbing");
    controller.dom.canvas.style.cursor = "default";
    if (controller.dom.canvas.hasPointerCapture(event.pointerId))
      controller.dom.canvas.releasePointerCapture(event.pointerId);
  };
  controller.dom.canvas.addEventListener("pointerup", endPointer);
  controller.dom.canvas.addEventListener("pointercancel", endPointer);
}

function bindContextMenu(controller: Controller, handlers: CanvasHandlers): void {
  controller.dom.canvas.addEventListener("contextmenu", (event) => {
    const hit = nearestNode(controller, event);
    if (hit) handlers.showContextMenu(controller, event, hit);
    else handlers.hideContextMenu(controller);
  });
}

function bindPointerLeave(controller: Controller): void {
  controller.dom.canvas.addEventListener("pointerleave", () => {
    if (controller.state.pointer.draggedId || controller.state.pointer.panning) return;
    controller.state.selection.hoveredId = null;
    controller.actions.markDirty(controller);
    controller.dom.tooltip.classList.remove("visible");
    controller.dom.tooltip.hidden = true;
    controller.dom.canvas.style.cursor = "default";
  });
}
