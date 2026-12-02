import { useEffect, useState } from "react";
import { Activity, Radio, Pause, Play, Square } from "lucide-react";
import { api, apiUrl, useData, utc } from "./api";
import { Allow } from "./Permissions";
import { Panel, State, Title } from "./ui";
import "./live.css";

type Adapter = {
  id: string;
  name: string;
  mac: string;
  addresses: string[];
  up: boolean;
};
type Sensor = {
  id: number;
  name: string;
  status: string;
  heartbeat: number | null;
  enabled: boolean;
  inventory: {
    hostname?: string;
    os?: string;
    version?: string;
    uptime?: number;
    rss_bytes?: number;
    processing_errors?: number;
    capture_available?: boolean;
    interfaces?: Adapter[];
  };
};
type Session = {
  id: number;
  sensor_id: number;
  interface: string;
  state: string;
  created: number;
  started: number | null;
  ended: number | null;
  packets: number;
  byte_count: number;
  dropped: number;
  error: string | null;
  config: { sample: number; duration: number };
};
type Snapshot = {
  session: Session;
  as_of: number;
  window: number;
  active_flows: number;
  device_count: number;
  workspace_incidents: number;
  apps: Record<string, number>;
  protocols: Record<string, number>;
  traffic: number[][];
  sources: [string, number][];
  destinations: [string, number][];
  ports: [string, number][];
  devices: { address: string; bytes: number; first: number; last: number }[];
  flows: {
    a: string;
    b: string;
    port_a: number;
    port_b: number;
    bytes: number;
    protocol: string;
    packets: number;
  }[];
  signals: {
    id: number;
    severity: string;
    rule: string;
    src: string;
    dst: string;
    incident_id: number | null;
  }[];
};

const ongoing = (s: string) =>
  ["starting", "running", "stopping", "pausing", "paused", "resuming"].includes(
    s,
  );
export function socketUrl(id: number) {
  const url = new URL(apiUrl("/live/stream/" + id), window.location.origin);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.href;
}
function useFeed(id: number) {
  const [data, set] = useState<Snapshot | null>(null),
    [status, label] = useState("Connecting");
  useEffect(() => {
    let done = false,
      socket: WebSocket | undefined,
      retry = 0,
      poll = 0,
      delay = 1000,
      busy = false;
    set(null);
    label("Connecting");
    async function fallback() {
      if (busy || done || socket?.readyState === 1) return;
      busy = true;
      try {
        const value = await api<Snapshot>("/live/sessions/" + id);
        if (!done && socket?.readyState !== 1) {
          set(value);
          label("Polling fallback");
        }
      } catch {
        if (!done) {
          set(null);
          label("Connection unavailable");
        }
      } finally {
        busy = false;
      }
    }
    function connect() {
      if (done) return;
      try {
        socket = new WebSocket(socketUrl(id));
      } catch {
        void fallback();
        retry = window.setTimeout(connect, 10000);
        return;
      }
      socket.onmessage = (event) => {
        if (!done) {
          set(JSON.parse(event.data));
          label("Live stream");
          delay = 1000;
        }
      };
      socket.onclose = () => {
        if (!done) {
          label("Reconnecting");
          void fallback();
          retry = window.setTimeout(connect, delay);
          delay = Math.min(15000, delay * 2);
        }
      };
    }
    connect();
    poll = window.setInterval(fallback, 5000);
    return () => {
      done = true;
      clearTimeout(retry);
      clearInterval(poll);
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
    };
  }, [id]);
  return { data, status };
}
function size(n: number) {
  return (
    new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(
      n / 1024,
    ) + " KiB"
  );
}
function List({
  items,
  bytes,
}: {
  items: [string, number][];
  bytes?: boolean;
}) {
  return items.length ? (
    <ol className="live-ranking">
      {items.map(([k, v]) => (
        <li key={k}>
          <span>{k}</span>
          <b>{bytes ? size(v) : v.toLocaleString()}</b>
        </li>
      ))}
    </ol>
  ) : (
    <p>No observations.</p>
  );
}
function SessionView({ id, refresh }: { id: number; refresh: () => void }) {
  const { data, status } = useFeed(id);
  const [message, say] = useState(""),
    [busy, lock] = useState(false);
  async function act(action: string) {
    lock(true);
    say("");
    try {
      const result = await api(
        "/live/sessions/" + id + "/" + action,
        "POST",
        {},
      );
      if (action === "export") {
        const href = URL.createObjectURL(
          new Blob([JSON.stringify(result, null, 2)], {
            type: "application/json",
          }),
        );
        const a = document.createElement("a");
        a.href = href;
        a.download = "netsentry-live-" + id + ".json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
      } else {
        say(action + " requested");
        refresh();
      }
    } catch (e) {
      say((e as Error).message);
    } finally {
      lock(false);
    }
  }
  if (!data)
    return (
      <Panel title={"Session " + id}>
        <p role="status">{status}</p>
      </Panel>
    );
  const s = data.session,
    max = Math.max(1, ...data.traffic.map((b) => b[2]));
  // Use the previous complete five-second bucket. An incomplete display window has unknown rates.
  const bucket = Math.floor(data.as_of / 5) * 5 - 5,
    point = data.traffic.find((b) => b[0] === bucket);
  const rate =
    s.state === "running" &&
    point &&
    (data.window < 400 || data.traffic[0]?.[0] < bucket)
      ? point
      : null;
  return (
    <>
      <Panel title={"Session " + id + " · " + s.state}>
        <p role="status">
          {status} · Updated {utc(data.as_of)} ·{" "}
          {s.config.sample === 1
            ? "Unsampled"
            : "Sampled 1 in " + s.config.sample}
        </p>
        <div className="live-actions">
          <Allow permission="sensors.manage">
            {s.state === "running" && (
              <button disabled={busy} onClick={() => act("pause")}>
                <Pause size={14} />
                Pause
              </button>
            )}
            {s.state === "paused" && (
              <button disabled={busy} onClick={() => act("resume")}>
                <Play size={14} />
                Resume
              </button>
            )}
            {ongoing(s.state) && (
              <button
                disabled={busy || s.state === "stopping"}
                onClick={() => act("stop")}
              >
                <Square size={14} />
                Stop monitoring
              </button>
            )}
          </Allow>
          <Allow permission="reports.export">
            <button disabled={busy} onClick={() => act("export")}>
              Export current view
            </button>
          </Allow>
        </div>
        <p role="status">{message || s.error}</p>
        <div className="live-kpis">
          {[
            ["Recorded packets", s.packets.toLocaleString()],
            ["Recorded traffic", size(s.byte_count)],
            [
              "Packet rate",
              rate ? (rate[1] / 5).toFixed(1) + " pps" : "Unavailable",
            ],
            ["Throughput", rate ? size(rate[2] / 5) + "/s" : "Unavailable"],
            ["Flows in last minute", data.active_flows],
            ["Observed endpoints", data.device_count],
          ].map(([k, v]) => (
            <div key={k}>
              <small>{k}</small>
              <strong>{v}</strong>
            </div>
          ))}
        </div>
        <p>
          Started {s.started ? utc(s.started) : "awaiting capture"} · Ended{" "}
          {s.ended ? utc(s.ended) : "—"} · Buffer drops {s.dropped} · Driver
          drops unavailable
        </p>
      </Panel>
      <div className="live-grid">
        <Panel title="Traffic history">
          <p>
            Traffic per observed five-second interval, latest {data.window} flow
            records.
          </p>
          {data.traffic.length ? (
            <div
              className="live-bars"
              role="img"
              aria-label="Recorded traffic by five-second interval"
            >
              {data.traffic.map(([t, p, b]) => (
                <i
                  key={t}
                  style={{ height: Math.max(2, (100 * b) / max) + "%" }}
                  title={utc(t) + " · " + p + " packets · " + size(b)}
                />
              ))}
            </div>
          ) : (
            <p>Awaiting traffic.</p>
          )}
        </Panel>
        <Panel title="Protocol distribution">
          <List
            items={Object.entries(data.protocols).sort((a, b) => b[1] - a[1])}
          />
        </Panel>
        <Panel title="Application metadata">
          <List items={Object.entries(data.apps)} />
        </Panel>
      </div>
      <div className="live-grid">
        <Panel title="Top sources">
          <List items={data.sources} bytes />
        </Panel>
        <Panel title="Top destinations">
          <List items={data.destinations} bytes />
        </Panel>
        <Panel title="Destination ports">
          <List items={data.ports} />
        </Panel>
      </div>
      <Panel title="Bidirectional flows">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Endpoints</th>
                <th>Protocol</th>
                <th>Packets</th>
                <th>Traffic</th>
              </tr>
            </thead>
            <tbody>
              {data.flows.map((f) => (
                <tr
                  key={JSON.stringify([
                    f.a,
                    f.port_a,
                    f.b,
                    f.port_b,
                    f.protocol,
                  ])}
                >
                  <td>
                    {f.a} ({f.port_a}) ↔ {f.b} ({f.port_b})
                  </td>
                  <td>{f.protocol}</td>
                  <td>{f.packets}</td>
                  <td>{size(f.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!data.flows.length && <p>No recorded flows.</p>}
      </Panel>
      <Panel title="Observed endpoints">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Address</th>
                <th>First in window</th>
                <th>Last in window</th>
                <th>Traffic</th>
              </tr>
            </thead>
            <tbody>
              {data.devices.map((d) => (
                <tr key={d.address}>
                  <td>{d.address}</td>
                  <td>{utc(d.first)}</td>
                  <td>{utc(d.last)}</td>
                  <td>{size(d.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel title="Security signals">
        {data.signals.length ? (
          data.signals.map((s) => (
            <p key={s.id}>
              {s.severity} · {s.rule} · {s.src} → {s.dst}{" "}
              {s.incident_id && (
                <a href={"#incident/" + s.incident_id}>
                  Incident {s.incident_id}
                </a>
              )}
            </p>
          ))
        ) : (
          <p>No matching signals in this session.</p>
        )}
        <a href="#telemetry">Investigate signals</a> ·{" "}
        <a href="#incidents">
          Workspace incidents ({data.workspace_incidents})
        </a>
      </Panel>
    </>
  );
}

export function LiveMonitoring() {
  const sensors = useData<Sensor[]>("/live/sensors", 5000),
    history = useData<Session[]>("/live/sessions", 5000);
  const [sid, choose] = useState(0),
    [iface, pick] = useState(""),
    [focus, select] = useState(0),
    [error, fail] = useState(""),
    [busy, lock] = useState(false);
  const sensor = sensors.data?.find((s) => s.id === sid) ?? sensors.data?.[0];
  const adapters = sensor?.inventory.interfaces ?? [],
    adapter =
      adapters.find((i) => i.id === iface) ?? adapters.find((i) => i.up);
  const list = history.data?.filter((s) => s.sensor_id === sensor?.id) ?? [],
    selected = list.find((s) => s.id === focus)?.id ?? list[0]?.id;
  const online =
    !!sensor?.heartbeat &&
    Date.now() / 1000 - sensor.heartbeat < 20 &&
    sensor.status !== "revoked";
  return (
    <div className="live-page">
      <Title
        name="Network monitoring"
        description="Monitor traffic visible to an enrolled sensor in this workspace."
        action={<a href="#sensors">Manage sensors</a>}
      />
      <Panel title="Capture source">
        {sensors.error ? (
          <State error={sensors.error} />
        ) : !sensors.data ? (
          <State loading />
        ) : !sensor ? (
          <p>
            No sensors enrolled. <a href="#sensors">Enroll a sensor</a> to
            discover its interfaces.
          </p>
        ) : (
          <>
            <div className="live-fields">
              <label>
                Sensor
                <select
                  value={sensor.id}
                  onChange={(e) => {
                    choose(+e.target.value);
                    pick("");
                    select(0);
                  }}
                >
                  {sensors.data.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Network interface
                <select
                  aria-label="Network interface"
                    value={adapter?.id ?? ""}
                  onChange={(e) => pick(e.target.value)}
                >
                  <option value="">Select an interface</option>
                  {adapters.map((i) => (
                    <option key={i.id} value={i.id} disabled={!i.up}>
                      {i.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <p>
              <Radio size={15} />{" "}
              {sensor.status === "revoked"
                ? "Revoked"
                : online
                  ? "Online"
                  : "Awaiting fresh heartbeat"}{" "}
              · {sensor.inventory.hostname} {sensor.inventory.os} · Agent{" "}
              {sensor.inventory.version ?? "unavailable"} · Sensor {sensor.id}
            </p>
            <Allow permission="sensors.manage">
              {sensor.status !== "revoked" && (
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await api(
                        "/live/sensors/" + sensor.id + "/enabled",
                        "PUT",
                        { enabled: !sensor.enabled },
                      );
                      sensors.reload();
                    } catch (e) {
                      fail((e as Error).message);
                    }
                  }}
                >
                  {sensor.enabled ? "Disable sensor" : "Enable sensor"}
                </button>
              )}
            </Allow>
            <details>
              <summary>Interface and sensor health</summary>
              <p>
                {adapter?.id} · {adapter?.mac} · {adapter?.addresses.join(", ")}
              </p>
              <p>
                Last heartbeat{" "}
                {sensor.heartbeat ? utc(sensor.heartbeat) : "unavailable"} ·
                Uptime {sensor.inventory.uptime ?? 0}s · Processing errors{" "}
                {sensor.inventory.processing_errors ?? "unavailable"} · Memory{" "}
                {sensor.inventory.rss_bytes
                  ? size(sensor.inventory.rss_bytes)
                  : "unavailable"}
              </p>
            </details>
            <Allow permission="sensors.manage">
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!adapter) return;
                  const f = new FormData(e.currentTarget);
                  lock(true);
                  fail("");
                  try {
                    const r = await api<Session>("/live/sessions", "POST", {
                      sensor_id: sensor.id,
                      interface: adapter.id,
                      duration: Number(f.get("duration")),
                      protocol: f.get("protocol"),
                      sample: Number(f.get("sample")),
                      max_rows: Number(f.get("max_rows")),
                      buffer: Number(f.get("buffer")),
                    });
                    select(r.id);
                    history.reload();
                  } catch (err) {
                    fail((err as Error).message);
                  } finally {
                    lock(false);
                  }
                }}
              >
                <div className="live-fields">
                  <label>
                    Duration
                    <select name="duration" defaultValue="300">
                      <option value="30">30 seconds</option>
                      <option value="300">5 minutes</option>
                      <option value="3600">1 hour</option>
                      <option value="0">Continuous until storage limit</option>
                    </select>
                  </label>
                  <label>
                    Capture filter
                    <select name="protocol">
                      {["all", "tcp", "udp", "icmp"].map((p) => (
                        <option key={p}>{p}</option>
                      ))}
                    </select>
                  </label>
                </div>
                <details>
                  <summary>Collection limits</summary>
                  <div className="live-fields">
                    <label>
                      Sample every Nth packet
                      <input
                        type="number"
                        name="sample"
                        min="1"
                        max="100"
                        defaultValue="1"
                      />
                    </label>
                    <label>
                      Buffered flows
                      <input
                        type="number"
                        name="buffer"
                        min="1"
                        max="40"
                        defaultValue="32"
                      />
                    </label>
                    <label>
                      Stored flow records
                      <input
                        type="number"
                        name="max_rows"
                        min="40"
                        max="20000"
                        defaultValue="5000"
                      />
                    </label>
                  </div>
                </details>
                <button
                  disabled={
                    busy ||
                    !online ||
                    !sensor.enabled ||
                    !sensor.inventory.capture_available ||
                    !adapter ||
                    list.some((s) => ongoing(s.state))
                  }
                >
                  <Activity size={16} /> Start monitoring
                </button>
                <p role="alert">{error}</p>
              </form>
            </Allow>
          </>
        )}
      </Panel>
      <Panel title="Capture history">
        {history.error ? (
          <State error={history.error} />
        ) : !list.length ? (
          <p>No capture sessions for this sensor.</p>
        ) : (
          <label>
            Session
            <select value={selected} onChange={(e) => select(+e.target.value)}>
              {list.map((r) => (
                <option key={r.id} value={r.id}>
                  #{r.id} · {utc(r.created)} · {r.state}
                </option>
              ))}
            </select>
          </label>
        )}
      </Panel>
      {selected && (
        <SessionView key={selected} id={selected} refresh={history.reload} />
      )}
    </div>
  );
}
