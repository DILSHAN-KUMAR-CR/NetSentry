import { useRef, useState } from "react";
import {
  Router,
  Server,
  Network,
  Wifi,
  Monitor,
  Laptop,
  Box,
  Radio,
  Plus,
  Minus,
  Maximize,
  Expand,
  Download,
  Share2,
  MousePointer2,
  ChevronRight,
} from "lucide-react";
import { api, useData, utc } from "./api";
import { Panel, State, Title } from "./ui";
import { Allow } from "./Permissions";

export const devices = {
  router: { icon: Router, name: "Router / gateway" },
  server: { icon: Server, name: "Server" },
  switch: { icon: Network, name: "Switch" },
  "access-point": { icon: Wifi, name: "Access point" },
  workstation: { icon: Monitor, name: "Workstation" },
  laptop: { icon: Laptop, name: "Laptop" },
  other: { icon: Box, name: "Other device" },
  sensor: { icon: Radio, name: "Sensor" },
};
export type Node = {
  id: string;
  name: string;
  ip: string | null;
  category: keyof typeof devices;
  status: string;
  subnet: string | null;
  last_seen: number | null;
  sources: string[];
  sensors: number[];
};
export type Graph = {
  target?: { target: string; asset_id: number };
  nodes: Node[];
  links: { from: string; to: string; kind: string; sources: string[] }[];
  limited: boolean;
  stats: Record<string, number>;
};
type Point = { x: number; y: number };
export function place(g: Graph) {
  const degrees = new Map<string, number>();
  for (const l of g.links) {
    for (const k of [l.from, l.to]) degrees.set(k, (degrees.get(k) || 0) + 1);
  }
  const nodes = [...g.nodes].sort(
    (a, b) =>
      (degrees.get(b.id) || 0) - (degrees.get(a.id) || 0) ||
      a.id.localeCompare(b.id),
  );
  const p: Record<string, Point> = {};
  let offset = 0;
  for (let ring = 0; offset < nodes.length; ring++) {
    const slots = Math.min(ring ? ring * 6 : 1, nodes.length - offset);
    for (let i = 0; i < slots; i++) {
      const theta = (2 * Math.PI * i) / slots - Math.PI / 2 + 0.32 * ring;
      p[nodes[offset + i].id] = {
        x: 350 + Math.cos(theta) * ring * 200,
        y: 215 + Math.sin(theta) * ring * 131,
      };
    }
    offset += slots;
  }
  return p;
}
function MapNode({
  node,
  point,
  selected,
  choose,
}: {
  node: Node;
  point: Point;
  selected: boolean;
  choose: () => void;
}) {
  const Icon = devices[node.category]?.icon || Box;
  return (
    <g
      role="button"
      tabIndex={0}
      aria-label={node.name + " details"}
      aria-pressed={selected}
      className={"mapnode " + node.status + (selected ? " chosen" : "")}
      data-node={node.id}
      transform={`translate(${point.x} ${point.y})`}
      onClick={choose}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          choose();
        }
      }}
    >
      <title>
        {node.name} · {devices[node.category].name}
      </title>
      <rect x="-27" y="-26" width="54" height="52" rx="13" />
      <Icon x={-12} y={-13} width={24} height={24} strokeWidth={1.4} />
      <circle cx="23" cy="-21" r="4" className="status-dot" />
      <text y="46" textAnchor="middle">
        {node.name.length > 19 ? node.name.slice(0, 17) + "…" : node.name}
      </text>
    </g>
  );
}
function fit(p: Record<string, Point>) {
  const points = Object.values(p),
    xs = points.map((v) => v.x),
    ys = points.map((v) => v.y);
  if (!points.length) return { x: 0, y: 0, z: 1 };
  const left = Math.min(...xs) - 86,
    right = Math.max(...xs) + 86,
    top = Math.min(...ys) - 52,
    bottom = Math.max(...ys) + 63;
  const z = Math.min(1.1, 645 / (right - left), 350 / (bottom - top));
  return {
    x: 350 - (z * (left + right)) / 2,
    y: 215 - (z * (top + bottom)) / 2,
    z,
  };
}
export function Architecture({ analysis }: { analysis?: Graph | null }) {
  const { data, error } = useData<Graph>("/architecture");
  const [filtered, filter] = useState(!!analysis);
  const graph = filtered && analysis ? analysis : data;
  return (
    <>
      <Title
        name="Network Architecture"
        description="Explore devices and connections recorded in this workspace."
      />
      {analysis && (
        <div className="seg map-scope">
          <button aria-pressed={filtered} onClick={() => filter(true)}>
            Analysis result
          </button>
          <button aria-pressed={!filtered} onClick={() => filter(false)}>
            Workspace topology
          </button>
        </div>
      )}
      {graph ? (
        <Explorer key={String(filtered)} graph={graph} />
      ) : (
        <State error={error} loading={!error} />
      )}
    </>
  );
}
function Explorer({ graph }: { graph: Graph }) {
  const canvas = useRef<SVGSVGElement>(null),
    panel = useRef<HTMLDivElement>(null);
  const [points, position] = useState(() => place(graph)),
    [view, move] = useState(() => fit(points)),
    [active, select] = useState(""),
    [problem, fail] = useState("");
  const drag = useRef<{
    id: string;
    x: number;
    y: number;
    pointer: number;
  } | null>(null);
  const selected = graph.nodes.find((n) => n.id === active);
  function coords(e: React.PointerEvent) {
    const m = canvas.current?.getScreenCTM();
    return m
      ? new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse())
      : null;
  }
  function shift(id: string, dx: number, dy: number) {
    if (!id) {
      move((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
      return;
    }
    position((prev) => ({
      ...prev,
      [id]: { x: prev[id].x + dx / view.z, y: prev[id].y + dy / view.z },
    }));
  }
  function zoom(f: number) {
    move((v) => {
      const z = Math.max(0.18, Math.min(3, v.z * f)),
        k = z / v.z;
      return { x: 350 - (350 - v.x) * k, y: 215 - (215 - v.y) * k, z };
    });
  }
  async function download() {
    try {
      const allowed = await api<Graph>(
        "/architecture/export",
        "POST",
        graph.target || null,
      );
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(allowed, null, 2)], {
          type: "application/json",
        }),
      );
      const a = document.createElement("a");
      a.href = url;
      a.download = "netsentry-topology.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      fail((e as Error).message);
    }
  }
  return (
    <div className="arch-grid">
      <section className="map-panel" ref={panel}>
        <header>
          <div className="map-label">
            <Share2 size={16} />
            <h2>Network map</h2>
          </div>
          <div className="map-tools">
            {[
              [Plus, "Zoom in", () => zoom(1.25)],
              [Minus, "Zoom out", () => zoom(0.8)],
              [Maximize, "Fit to screen", () => move(fit(points))],
              [
                Expand,
                "Fullscreen",
                async () => {
                  try {
                    if (document.fullscreenElement)
                      await document.exitFullscreen();
                    else await panel.current?.requestFullscreen();
                  } catch {
                    fail("Fullscreen is unavailable in this browser.");
                  }
                },
              ],
            ].map(([I, l, fn]) => {
              const Icon = I as typeof Plus;
              return (
                <button
                  key={String(l)}
                  aria-label={String(l)}
                  title={String(l)}
                  onClick={fn as () => void}
                >
                  <Icon size={16} />
                </button>
              );
            })}
            <Allow permission="reports.export">
              <button
                aria-label="Export topology JSON"
                title="Export topology JSON"
                onClick={download}
              >
                <Download size={16} />
              </button>
            </Allow>
          </div>
        </header>
        <div className="graph-surface">
          <div className="map-hud">
            <span className="signal-light" />
            Evidence map
          </div>
          {graph.nodes.length ? (
            <svg
              ref={canvas}
              viewBox="0 0 700 430"
              aria-label="Interactive network topology"
              tabIndex={0}
              aria-describedby="map-help"
              onKeyDown={(e) => {
                const directions: Record<string, [number, number]> = {
                  ArrowUp: [0, -15],
                  ArrowDown: [0, 15],
                  ArrowLeft: [-15, 0],
                  ArrowRight: [15, 0],
                };
                const delta = directions[e.key];
                if (!delta) return;
                e.preventDefault();
                const node =
                  (e.target as Element)
                    .closest("[data-node]")
                    ?.getAttribute("data-node") || "";
                shift(node, ...delta);
              }}
              onPointerDown={(e) => {
                if (e.button !== 0) return;
                const p = coords(e);
                if (!p) return;
                const id =
                  (e.target as Element)
                    .closest("[data-node]")
                    ?.getAttribute("data-node") || "";
                if (id) select(id);
                canvas.current?.setPointerCapture(e.pointerId);
                drag.current = { id, x: p.x, y: p.y, pointer: e.pointerId };
              }}
              onPointerMove={(e) => {
                const d = drag.current,
                  p = coords(e);
                if (!d || !p || d.pointer !== e.pointerId) return;
                const dx = p.x - d.x,
                  dy = p.y - d.y;
                d.x = p.x;
                d.y = p.y;
                shift(d.id, dx, dy);
              }}
              onPointerUp={() => (drag.current = null)}
              onPointerCancel={() => (drag.current = null)}
              onLostPointerCapture={() => (drag.current = null)}
            >
              <g transform={`translate(${view.x} ${view.y}) scale(${view.z})`}>
                {graph.links.map((l) => (
                  <line
                    key={l.kind + l.from + l.to}
                    className={"wire " + l.kind}
                    x1={points[l.from].x}
                    y1={points[l.from].y}
                    x2={points[l.to].x}
                    y2={points[l.to].y}
                  >
                    <title>
                      {l.kind} · {l.sources.join(", ")}
                    </title>
                  </line>
                ))}
                {graph.nodes.map((n) => (
                  <MapNode
                    key={n.id}
                    node={n}
                    point={points[n.id]}
                    selected={active === n.id}
                    choose={() => select(n.id)}
                  />
                ))}
              </g>
            </svg>
          ) : (
            <div className="map-empty">
              <Share2 size={38} />
              <h2>No topology evidence yet</h2>
              <p>Import a capture or enroll a sensor to populate this map.</p>
              <a href="#captures">
                Open PCAP analysis <ChevronRight size={14} />
              </a>
            </div>
          )}
        </div>
        <footer>
          <span>
            <i />
            Observed flow
          </span>
          <span>
            <i className="dashed" />
            Sensor association
          </span>
          <small>{Math.round(view.z * 100)}%</small>
        </footer>
        {problem && <State error={problem} />}
        <p className="map-help" id="map-help">
          <MousePointer2 size={14} /> Drag a node to arrange it. Drag the
          background to pan.
        </p>
        {graph.limited && (
          <p>Showing a bounded sample. Counts reflect the displayed map.</p>
        )}
      </section>
      <div className="map-side">
        <Panel title="Network statistics">
          <div className="stats-grid">
            {[
              ["Devices", "devices"],
              ["Connections", "connections"],
              ["Known subnets", "subnets"],
              ["Healthy sensors", "healthy_sensors"],
            ].map(([name, key]) => (
              <div key={key}>
                <strong>{graph.stats[key]}</strong>
                <small>{name}</small>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Node status">
          {["online", "warning", "offline", "unknown"].map((s) => (
            <div key={s} className="status-line">
              <i className={s} />
              {s}
              <b>{graph.stats[s]}</b>
            </div>
          ))}
        </Panel>
        <Panel title="Device details">
          <select
            aria-label="Select a device"
            value={active}
            onChange={(e) => select(e.target.value)}
          >
            <option value="">Select a node</option>
            {graph.nodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name}
              </option>
            ))}
          </select>
          {selected && (
            <dl className="facts-list">
              {Object.entries({
                "Device type": devices[selected.category].name,
                "IP address": selected.ip || "Unreported",
                Status: selected.status,
                "Last seen": selected.last_seen
                  ? utc(selected.last_seen)
                  : "Unreported",
                Subnet: selected.subnet || "Unmapped",
                Sensor: selected.sensors.join(", ") || "Unreported",
                Evidence: selected.sources.join(", "),
              }).map(([k, v]) => (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
            </dl>
          )}
        </Panel>
        <details className="panel">
          <summary>Device legend</summary>
          <div className="device-legend">
            {Object.entries(devices).map(([k, { icon: Icon, name }]) => (
              <span key={k}>
                <Icon size={16} />
                {name}
              </span>
            ))}
          </div>
        </details>
      </div>
    </div>
  );
}
