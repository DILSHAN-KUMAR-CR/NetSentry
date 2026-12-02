import { useEffect, useRef, useState, type ReactNode } from "react";
import Chart from "chart.js/auto";
import {
  Activity,
  ChevronRight,
  Database,
  Network,
  TriangleAlert,
  Layers3,
  ArrowUpRight,
  Radio,
} from "lucide-react";
import { go, num, ruleName, useData, type Overview, type Signal } from "./api";
import mark from "./art/mark.svg";
export function Brand({ onHome }: { onHome?: () => void } = {}) {
  return (
    <a
      className="brand"
      href="#home"
      onClick={onHome}
      aria-label="NetSentry Home"
    >
      <img src={mark} alt="" width={37} height={37} />
      Net<span>Sentry</span>
    </a>
  );
}
export function Notice({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="notice">
      {children}
    </p>
  );
}
export function State({
  error,
  loading,
  empty,
}: {
  error?: string;
  loading?: boolean;
  empty?: string;
}) {
  if (error)
    return (
      <p role="alert" className="error">
        {error}
      </p>
    );
  if (loading)
    return (
      <p className="state" role="status">
        <img
          className="loading-mark"
          src={mark}
          width={22}
          height={22}
          alt=""
        />{" "}
        Loading workspace data…
      </p>
    );
  return empty ? (
    <div className="empty">
      <Layers3 size={23} />
      <p>{empty}</p>
    </div>
  ) : null;
}
export function Tag({ value }: { value: string }) {
  return <span className={"tag " + value.toLowerCase()}>{value}</span>;
}
export function Panel({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <header>
        <h2>{title}</h2>
        {action}
      </header>
      {children}
    </section>
  );
}
export function Title({
  name,
  description,
  action,
}: {
  name: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="title">
      <div>
        <h1>{name}</h1>
        <p>{description}</p>
      </div>
      {action}
    </div>
  );
}
export function SignalRows({ rows }: { rows: Signal[] }) {
  return rows.length ? (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Detection</th>
            <th>Source</th>
            <th>Severity</th>
            <th>Status</th>
            <th>
              <span className="sr-only">Investigation</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id}>
              <td>
                <button
                  className="signal-link"
                  onClick={() => go("alert/" + a.id)}
                >
                  {ruleName(a.rule)}
                </button>
                <small>NS-{String(a.id).padStart(4, "0")}</small>
              </td>
              <td className="mono">{a.subject}</td>
              <td>
                <Tag value={a.severity} />
              </td>
              <td>{a.status}</td>
              <td>
                <button
                  className="icon"
                  aria-label={"Investigate alert " + a.id}
                  onClick={() => go("alert/" + a.id)}
                >
                  <ChevronRight size={16} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  ) : (
    <State empty="No alerts match this view." />
  );
}
export function Timeline({
  points,
  kind,
}: {
  points: number[][];
  kind: string;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    if (!ref.current || !points.length) return;
    const ctx = ref.current.getContext("2d")!;
    const gradient = ctx.createLinearGradient(0, 0, 0, 210);
    gradient.addColorStop(0, "rgba(74,217,185,.40)");
    gradient.addColorStop(1, "rgba(74,217,185,0.01)");
    const chart = new Chart(ref.current, {
      type: "line",
      data: {
        labels: points.map(([t]) =>
          new Date(t * 1000).toISOString().slice(11, 16),
        ),
        datasets: [
          {
            label: kind,
            data: points.map((p) => p[1]),
            borderColor: "#54d9bc",
            backgroundColor: gradient,
            fill: true,
            tension: 0.18,
            pointRadius: points.length === 1 ? 4 : 2,
            pointBackgroundColor: "#7ce7ce",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) =>
                new Date(points[items[0].dataIndex][0] * 1000).toISOString(),
            },
          },
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: { color: "#a1afb8", maxTicksLimit: 7, maxRotation: 0 },
          },
          y: {
            beginAtZero: true,
            grid: { color: "#253138" },
            ticks: { color: "#a1afb8", precision: 0, maxTicksLimit: 5 },
          },
        },
      },
    });
    return () => chart.destroy();
  }, [points, kind]);
  return points.length ? (
    <>
      <div className="chart">
        <canvas
          ref={ref}
          role="img"
          aria-label={
            kind +
            " by capture time, " +
            num(points.reduce((n, p) => n + p[1], 0)) +
            " total"
          }
        />
      </div>
      <div className="chart-caption">
        {new Date(points[0][0] * 1000).toISOString().slice(0, 10)} · UTC capture
        time
      </div>
    </>
  ) : (
    <State empty="Import a capture to see activity over time." />
  );
}
const palette = [
  "#54d9bc",
  "#699fe8",
  "#e5ae68",
  "#ab99e5",
  "#e38894",
  "#aab8bf",
];
export function Distribution({ values }: { values: Record<string, number> }) {
  const entries = Object.entries(values).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((a, b) => a + b[1], 0);
  return total ? (
    <div className="distribution">
      <div className="stack">
        {entries.map(([k, v], i) => (
          <span
            key={k}
            style={{
              width: (100 * v) / total + "%",
              background: palette[i % 6],
            }}
          />
        ))}
      </div>
      {entries.map(([k, v], i) => (
        <div className="legend" key={k}>
          <i style={{ background: palette[i % 6] }} />
          {k}
          <b>{num(v)}</b>
          <small>{Math.round((v / total) * 100)}%</small>
        </div>
      ))}
    </div>
  ) : (
    <State empty="No observations yet." />
  );
}
export function OverviewPage() {
  const { data: d, error } = useData<Overview>("/overview", 7000);
  const [mode, setMode] = useState("Packets");
  return (
    <>
      <Title
        name="Security overview"
        description="Investigate signals and traffic across your latest 30 completed captures."
        action={
          <button className="primary" onClick={() => go("captures")}>
            Import PCAP <ArrowUpRight size={15} />
          </button>
        }
      />
      {!d ? (
        <State error={error} loading={!error} />
      ) : (
        <>
          {error && <State error={error} />}
          <div className="metrics">
            {[
              [Activity, "Analyzed packets", d.packets, "Decoded IP frames"],
              [Network, "Observed devices", d.devices, "Unique IP addresses"],
              [
                TriangleAlert,
                "Active alerts",
                d.open_alerts,
                "Open or acknowledged",
              ],
              [Database, "Captures", d.captures, "Completed imports"],
            ].map(([Icon, label, value, caption], i) => {
              const Glyph = Icon as typeof Activity;
              return (
                <div className={"metric m" + i} key={String(label)}>
                  <div>
                    <span>{String(label)}</span>
                    <Glyph size={17} />
                  </div>
                  <strong>{num(Number(value))}</strong>
                  <small>{String(caption)}</small>
                </div>
              );
            })}
          </div>
          <div className="columns">
            <Panel
              title="Traffic activity"
              action={
                <div className="seg">
                  {["Packets", "Detections"].map((v) => (
                    <button
                      key={v}
                      aria-pressed={mode === v}
                      onClick={() => setMode(v)}
                    >
                      {v}
                    </button>
                  ))}
                </div>
              }
            >
              <Timeline
                points={mode === "Packets" ? d.traffic : d.detections}
                kind={mode}
              />
            </Panel>
            <Panel title="Protocol distribution">
              <Distribution values={d.protocols} />
            </Panel>
          </div>
          <Panel
            title="Recent alerts"
            action={
              <button className="link" onClick={() => go("alerts")}>
                View all <ArrowUpRight size={14} />
              </button>
            }
          >
            <SignalRows rows={d.recent} />
          </Panel>
          <div className="columns">
            <Panel title="Severity distribution">
              <Distribution values={d.severity} />
            </Panel>
            <Panel title="Processing health">
              <div className="health">
                <Radio size={20} />
                <span>Analysis worker</span>
                <Tag value={d.worker} />
              </div>
              <div className="health">
                <Layers3 size={20} />
                <span>Queued or processing</span>
                <b>{d.queued}</b>
              </div>
            </Panel>
          </div>
        </>
      )}
    </>
  );
}
