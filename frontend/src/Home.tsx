import { useState } from "react";
import {
  ArrowUpRight,
  ArrowRight,
  ScanLine,
  Network,
  Radio,
  Waypoints,
  ChevronDown,
  Layers3,
  ShieldCheck,
} from "lucide-react";
import { api, useData, go } from "./api";
import { State } from "./ui";
import { Allow } from "./Permissions";
import { Form } from "./forms";
import { devices, type Graph } from "./Architecture";
import type { Space } from "./Workspaces";
import prism from "./art/prism.svg";
type Scope = {
  id: number;
  name: string;
  provider: string;
  network: string;
  category: keyof typeof devices;
  approved: boolean;
};
export function ScopeEditor({
  scope,
  done,
}: {
  scope: Scope;
  done: () => void;
}) {
  return (
    <Form
      label="Save scope policy"
      success="Scope policy saved."
      onDone={done}
      submit={(f) =>
        api("/architecture/scopes/" + scope.id, "PUT", {
          approved: f.get("approved") === "on",
          category: f.get("category") || "other",
        })
      }
    >
      <label className="check">
        <input
          type="checkbox"
          name="approved"
          defaultChecked={scope.approved}
        />{" "}
        Authorize passive analysis for {scope.network}
      </label>
      {/\/(32|128)$/.test(scope.network) && (
        <label>
          Registered device type
          <select name="category" defaultValue={scope.category}>
            {Object.entries(devices)
              .filter(([k]) => k !== "sensor")
              .map(([k, v]) => (
                <option key={k} value={k}>
                  {v.name}
                </option>
              ))}
          </select>
        </label>
      )}
    </Form>
  );
}
export function Home({
  space,
  onResult,
}: {
  space: Space;
  onResult: (g: Graph | null) => void;
}) {
  const scopes = useData<{
    assets: Scope[];
    local_addresses: string[];
    limited: boolean;
  }>("/architecture/scopes");
  const map = useData<Graph>("/architecture"),
    [target, set] = useState(""),
    [scopeId, choose] = useState(""),
    [policy, setPolicy] = useState(""),
    [result, show] = useState<Graph | null>(null),
    [busy, working] = useState(false),
    [error, fail] = useState("");
  const allowed = scopes.data?.assets.filter((a) => a.approved) || [],
    id = scopeId || String(allowed[0]?.id || ""),
    edit =
      scopes.data?.assets.find((a) => a.id === Number(policy)) ||
      scopes.data?.assets[0];
  return (
    <div className="home">
      <section className="hero">
        <div className="hero-copy">
          <div className="eyeline">
            <span />
            Welcome to NetSentry
          </div>
          <h1>
            Your Network.
            <br />
            Your Security.
            <br />
            <em>Your Intelligence.</em>
          </h1>
          <p>
            Explore network evidence, investigate threats and connect the
            signals in your workspace.
          </p>
          <a
            className="explore"
            onClick={() => onResult(null)}
            href="#architecture"
          >
            Explore Network
            <ArrowUpRight size={18} />
          </a>
        </div>
        <a
          className="hero-art"
          onClick={() => onResult(null)}
          href="#architecture"
          aria-label="Explore Network Architecture"
        >
          <span className="axis axis-x" />
          <span className="axis axis-y" />
          <span className="h-ring" />
          <img
            className="prism"
            src={prism}
            alt="Faceted glass NetSentry sphere with illuminated network intersections"
          />
          <span className="flare f1" />
          <span className="flare f2" />
        </a>
      </section>
      <div className="section-head">
        <h2>Workspace snapshot</h2>
        <a href="#overview">
          Security overview <ArrowUpRight size={14} />
        </a>
      </div>
      <div className="home-metrics">
        {[
          { icon: Network, title: "Observed devices", key: "devices" },
          {
            icon: Waypoints,
            title: "Observed connections",
            key: "connections",
          },
          { icon: Radio, title: "Enrolled sensors", key: "sensors" },
        ].map(({ icon: Icon, title, key }) => (
          <a href={key === "sensors" ? "#sensors" : "#architecture"} key={key}>
            <div className="metric-icon">
              <Icon size={19} />
            </div>
            <div>
              <small>{title}</small>
              <strong>{map.data?.stats[key] ?? "—"}</strong>
            </div>
            <ArrowUpRight className="tile-arrow" size={15} />
          </a>
        ))}
      </div>
      {map.error && <State error={map.error} />}
      <section className="target-panel">
        <header>
          <div className="metric-icon">
            <ScanLine />
          </div>
          <div>
            <h2>Network analysis</h2>
            <p>Review recorded evidence for an approved address or network.</p>
          </div>
        </header>
        {scopes.error && <State error={scopes.error} />}
        <div className="scope-strip">
          <Layers3 size={14} />
          {space.name}
          <span>·</span>
          <ShieldCheck size={14} />
          {allowed.length} approved {allowed.length === 1 ? "scope" : "scopes"}
        </div>
        <Allow
          permission="network.analyze"
          fallback={
            <p>
              Your role can view the workspace topology. Targeted analysis
              requires analyst access.
            </p>
          }
        >
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              working(true);
              fail("");
              show(null);
              try {
                const g = await api<Graph>("/architecture/analyze", "POST", {
                  asset_id: Number(id),
                  target: target.trim(),
                });
                show(g);
              } catch (e) {
                fail((e as Error).message);
              } finally {
                working(false);
              }
            }}
          >
            <label>
              Authorized asset
              <select
                value={id}
                onChange={(e) => {
                  choose(e.target.value);
                  show(null);
                }}
              >
                {!allowed.length && (
                  <option value="">No approved scopes</option>
                )}
                {allowed.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} · {a.network}
                  </option>
                ))}
              </select>
            </label>
            <label>
              IP, range or CIDR
              <input
                value={target}
                list="local-hints"
                onChange={(e) => {
                  set(e.target.value);
                  show(null);
                }}
                required
                maxLength={100}
                placeholder="e.g. 192.0.2.0/24"
              />
              <datalist id="local-hints">
                {scopes.data?.local_addresses.map((ip) => (
                  <option key={ip}>{ip}</option>
                ))}
              </datalist>
            </label>
            <button className="primary" disabled={busy || !id}>
              {" "}
              {busy ? "Analyzing…" : "Analyze Network"}
              <ArrowRight size={15} />
            </button>
          </form>
          {busy && <progress aria-label="Analyzing stored evidence" />}
          {error && <State error={error} />}{" "}
          {result && (
            <p role="status">
              {result.stats.devices} observed devices ·{" "}
              {result.stats.connections} connections.{" "}
              <button
                onClick={() => {
                  onResult(result);
                  go("architecture");
                }}
              >
                View analysis map
              </button>
            </p>
          )}
        </Allow>
        {scopes.data && !allowed.length && (
          <p className="scope-note">
            Targeted analysis requires a registered asset approved by a
            workspace administrator.
          </p>
        )}
        {scopes.data?.limited && (
          <p className="scope-note">Showing the first 500 registered scopes.</p>
        )}
        <Allow permission="assets.manage">
          <details className="scope-policy">
            <summary>
              Manage authorized scopes <ChevronDown size={14} />
            </summary>
            {edit ? (
              <>
                <label>
                  Registered asset
                  <select
                    value={edit.id}
                    onChange={(e) => setPolicy(e.target.value)}
                  >
                    {scopes.data?.assets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} · {a.network}
                      </option>
                    ))}
                  </select>
                </label>
                <ScopeEditor
                  key={edit.id + "-" + edit.approved + "-" + edit.category}
                  scope={edit}
                  done={() => {
                    scopes.reload();
                    show(null);
                  }}
                />
              </>
            ) : (
              <a href="#assets">
                Register a network asset <ArrowUpRight size={14} />
              </a>
            )}
          </details>
        </Allow>
      </section>
    </div>
  );
}
