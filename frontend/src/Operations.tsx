import { useState } from "react";
import { api, useData, utc } from "./api";
import { Form, JsonFacts } from "./forms";
import { Panel, State, Title } from "./ui";
import { Allow } from "./Permissions";
type Asset = {
  id: number;
  name: string;
  network: string;
  classification: string;
  provider: string;
  resource: string;
};
type Sensor = {
  id: number;
  name: string;
  status: string;
  version: string | null;
  last_seen: number | null;
  asset_id: number;
  interface: string;
  live: boolean;
};
export function AssetInventory() {
  const { data, error, reload } = useData<Asset[]>("/assets");
  const [selected, select] = useState<number | null>(null);
  return (
    <>
      <Title
        name="Network assets"
        description="Registered addresses, networks and cloud resource mappings."
      />
      <Allow permission="assets.manage">
        <Panel title="Register asset">
          <Form
            label="Register asset"
            onDone={reload}
            submit={(f) => api("/assets", "POST", Object.fromEntries(f))}
          >
            <label>
              Name
              <input name="name" required maxLength={100} />
            </label>
            <label>
              Address or CIDR
              <input name="network" required placeholder="192.0.2.0/24" />
            </label>
            <label>
              Environment
              <select name="provider">
                {["local", "remote", "aws", "azure", "gcp"].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            <label>
              Resource identifier
              <input name="resource" maxLength={256} />
            </label>
          </Form>
        </Panel>
      </Allow>
      <Panel title="Inventory">
        {!data ? (
          <State error={error} loading={!error} />
        ) : data.length ? (
          data.map((a) => (
            <div className="health" key={a.id}>
              <b>{a.name}</b>
              <span>
                {a.network} · {a.provider} · {a.classification}
              </span>
              <button onClick={() => select(a.id)}>Topology</button>
            </div>
          ))
        ) : (
          <p>No assets registered.</p>
        )}
      </Panel>
      {selected !== null && <Topology key={selected} id={selected} />}
    </>
  );
}
function Topology({ id }: { id: number }) {
  const { data, error } = useData<
    { id: number; network: string; relation: string }[]
  >("/assets/" + id + "/topology");
  const history = useData<Record<string, unknown>[]>(
    "/assets/" + id + "/history",
  );
  return (
    <>
      <Panel title="Recent asset observations">
        {history.data ? (
          history.data.length ? (
            history.data.map((v) => (
              <p key={String(v.id)}>
                {utc(Number(v.observed))} · {String(v.src)} → {String(v.dst)} ·{" "}
                {String(v.source)}
              </p>
            ))
          ) : (
            <p>No observations linked to this asset.</p>
          )
        ) : (
          <State error={history.error} loading={!history.error} />
        )}
      </Panel>
      <Panel title="Network containment">
        {data ? (
          data.length ? (
            data.map((r) => (
              <p key={r.id}>
                {r.relation} {r.network}
              </p>
            ))
          ) : (
            <p>No overlapping registered networks.</p>
          )
        ) : (
          <State error={error} loading={!error} />
        )}
      </Panel>
    </>
  );
}
export function Sensors() {
  const { data, error, reload } = useData<Sensor[]>("/sensors", 15000);
  const assets = useData<Asset[]>("/assets");
  const [token, show] = useState("");
  return (
    <>
      <Title
        name="Sensors"
        description="Enrollment, heartbeat and authorized interface configuration."
      />
      <Allow permission="sensors.manage">
        <Panel title="Enroll sensor">
          <Form
            label="Enroll"
            onDone={reload}
            submit={async (f) => {
              const r = await api<{ token: string }>("/sensors", "POST", {
                name: f.get("name"),
                asset_id: Number(f.get("asset")),
              });
              show(r.token);
            }}
          >
            <label>
              Sensor name
              <input name="name" required />
            </label>
            <label>
              Registered scope
              <select name="asset" required>
                <option value="">Select an asset</option>
                {assets.data?.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} · {a.network}
                  </option>
                ))}
              </select>
            </label>
          </Form>
        </Panel>
        {token && (
          <Panel title="Sensor enrollment code · expires in 10 minutes">
            <label>
              Enter this code during sensor setup
              <input readOnly value={token} />
            </label>
            <button onClick={() => show("")}>Dismiss</button>
          </Panel>
        )}
      </Allow>
      {!data ? (
        <State error={error} loading={!error} />
      ) : data.length === 0 ? (
        <p>No sensors enrolled.</p>
      ) : (
        data.map((s) => (
          <Panel key={s.id} title={s.name}>
            <p>
              {s.status} · {s.version || "Version pending"} ·{" "}
              {s.last_seen ? utc(s.last_seen) : "Awaiting heartbeat"}
            </p>
            {!s.status.includes("revoked") && (
              <Allow permission="sensors.manage">
                <Form
                  label="Save interface configuration"
                  onDone={reload}
                  submit={(f) =>
                    api("/sensors/" + s.id, "PATCH", {
                      interface: f.get("interface"),
                      live: f.get("live") === "on",
                    })
                  }
                >
                  <label>
                    Interface
                    <input name="interface" defaultValue={s.interface} />
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      name="live"
                      defaultChecked={s.live}
                    />
                    Allow live metadata from this interface
                  </label>
                </Form>
                <Form
                  label="Update credential"
                  onDone={reload}
                  submit={async (f) => {
                    const action = String(f.get("action"));
                    if (!confirm(action + " credential for " + s.name + "?"))
                      throw Error("Cancelled.");
                    const r = await api<{ token?: string }>(
                      "/sensors/" + s.id + "/" + action,
                      "POST",
                      {},
                    );
                    show(r.token || "");
                  }}
                >
                  <label>
                    Credential action
                    <select name="action">
                      <option>rotate</option>
                      <option>revoke</option>
                    </select>
                  </label>
                </Form>
              </Allow>
            )}
          </Panel>
        ))
      )}
    </>
  );
}
export function TelemetryPage() {
  const [source, set] = useState("sensor"),
    [offset, page] = useState(0);
  const capabilities = useData<Record<string, string[]>>(
    "/telemetry/capabilities",
  );
  const [revision, bump] = useState(0);
  const { data, error, reload } = useData<Record<string, unknown>[]>(
    "/telemetry?source=" + source + "&offset=" + offset,
  );
  return (
    <>
      <Title
        name="Telemetry"
        description="Workspace observations grouped by source and capture time."
      />
      <label>
        Source
        <select
          value={source}
          onChange={(e) => {
            set(e.target.value);
            page(0);
          }}
        >
          {["pcap", "sensor", "aws", "azure", "gcp", "zeek", "suricata"].map(
            (v) => (
              <option key={v}>{v}</option>
            ),
          )}
        </select>
      </label>
      <Allow permission="captures.import">
        <JsonImport
          kind="logs"
          done={() => {
            reload();
            bump(revision + 1);
          }}
        />
      </Allow>
      {capabilities.data?.[source] && (
        <p>
          Available evidence for {source}:{" "}
          {capabilities.data[source]
            .map((k) => k.replaceAll("_", " "))
            .join(", ")}
          .
        </p>
      )}
      <Signals revision={revision} />
      <Panel title="Observations">
        {!data ? (
          <State error={error} loading={!error} />
        ) : data.length ? (
          data.map((e) => (
            <details key={String(e.id)}>
              <summary>
                {utc(Number(e.observed))} · {String(e.src)} → {String(e.dst)} ·{" "}
                {String(e.protocol)}
              </summary>
              <JsonFacts values={e} />
            </details>
          ))
        ) : (
          <p>No observations for this source.</p>
        )}
      </Panel>
      <button disabled={!offset} onClick={() => page(offset - 50)}>
        Previous
      </button>{" "}
      <button disabled={data?.length !== 50} onClick={() => page(offset + 50)}>
        Next
      </button>
    </>
  );
}
export function Indicators() {
  const [context, show] = useState<Record<string, unknown> | null>(null);
  const { data, error, reload } =
    useData<Record<string, unknown>[]>("/indicators");
  return (
    <>
      <Title
        name="Indicators"
        description="Workspace intelligence with provenance, confidence and expiry."
      />
      <Allow permission="intel.manage">
        <JsonImport kind="indicators" done={reload} />
        <Panel title="Add indicator">
          <Form
            label="Save indicator"
            onDone={reload}
            submit={(f) =>
              api("/indicators", "POST", {
                ...Object.fromEntries(f),
                confidence: Number(f.get("confidence")),
                expires: Date.parse(String(f.get("expires"))) / 1000,
              })
            }
          >
            <label>
              Type
              <select name="kind">
                <option>ip</option>
                <option>domain</option>
                <option>sha256</option>
              </select>
            </label>
            <label>
              Indicator value
              <input name="value" required />
            </label>
            <label>
              Source
              <input name="source" required />
            </label>
            <label>
              Confidence (%)
              <input
                type="number"
                name="confidence"
                min={0}
                max={100}
                defaultValue={50}
              />
            </label>
            <label>
              Expiry
              <input type="datetime-local" name="expires" required />
            </label>
          </Form>
        </Panel>
      </Allow>
      <Panel title="Registered indicators">
        {data ? (
          data.length ? (
            data.map((i) => (
              <details key={String(i.id)}>
                <summary>
                  {String(i.value)} · {String(i.confidence)}% ·{" "}
                  {String(i.source)} · expires {utc(Number(i.expires))}
                </summary>
                <Allow permission="intel.lookup">
                  <Form
                    label="Look up indicator"
                    submit={async (f) =>
                      show(
                        await api("/indicators/" + i.id + "/enrich", "POST", {
                          external: f.get("external") === "on",
                        }),
                      )
                    }
                  >
                    <label>
                      <input type="checkbox" name="external" />
                      Share this indicator with the configured reputation
                      provider
                    </label>
                  </Form>
                </Allow>
              </details>
            ))
          ) : (
            <p>No indicators registered.</p>
          )
        ) : (
          <State error={error} loading={!error} />
        )}
      </Panel>
      {context && (
        <Panel title="Indicator context">
          <JsonFacts values={context} />
        </Panel>
      )}
    </>
  );
}
export function AuditPage() {
  const { data, error } =
    useData<{ event: string; detail: string; at: number }[]>(
      "/workspace/audit",
    );
  return (
    <>
      <Title
        name="Audit log"
        description="Recent operations in the selected workspace."
      />
      <Panel title="Events">
        {data ? (
          data.map((a, i) => (
            <p key={i}>
              {utc(a.at)} · {a.event} · {a.detail}
            </p>
          ))
        ) : (
          <State error={error} loading={!error} />
        )}
      </Panel>
    </>
  );
}

function JsonImport({
  kind,
  done,
}: {
  kind: "indicators" | "logs";
  done: () => void;
}) {
  const [status, set] = useState("");
  return (
    <Panel
      title={
        kind === "logs"
          ? "Import offline telemetry"
          : "Import intelligence feed"
      }
    >
      <Form
        label="Import JSON records"
        submit={async (f) => {
          const file = f.get("file") as File;
          if (file.size > 16384) throw Error("Choose a file under 16 KiB.");
          const raw = (await file.text()).trim();
          const rows = raw.startsWith("[")
            ? JSON.parse(raw)
            : raw.split(/\r?\n/).map((l) => JSON.parse(l));
          const feed = kind === "indicators";
          const result = await api<{ accepted: number; duplicates: number }>(
            feed
              ? "/indicators/import"
              : "/telemetry/import/" + f.get("source"),
            "POST",
            feed ? { indicators: rows } : { stream: f.get("stream"), rows },
          );
          set(
            result.accepted +
              " accepted · " +
              result.duplicates +
              " duplicates",
          );
          done();
        }}
      >
        {kind === "logs" && (
          <>
            <label>
              Format
              <select name="source">
                <option>zeek</option>
                <option>suricata</option>
              </select>
            </label>
            <label>
              Stream name
              <input name="stream" required maxLength={100} />
            </label>
          </>
        )}
        <label>
          JSON array or JSON Lines, up to 40 records
          <input type="file" name="file" required />
        </label>
      </Form>
      {status && <p role="status">{status}</p>}
    </Panel>
  );
}

type Correlated = {
  id: number;
  rule: string;
  src: string;
  dst: string;
  occurrences: number;
  status: string;
  incident_id: number | null;
  minute: number;
};
function Signals({ revision }: { revision: number }) {
  const [offset, page] = useState(0),
    [details, show] = useState<Record<string, unknown> | null>(null);
  const { data, error, reload } = useData<Correlated[]>(
    "/signals?offset=" + offset + "&revision=" + revision,
  );
  return (
    <Panel title="Correlated signals">
      {!data ? (
        <State error={error} loading={!error} />
      ) : data.length ? (
        data.map((s) => (
          <details key={s.id}>
            <summary>
              {s.rule} · {s.src} → {s.dst} · {s.status}
            </summary>
            <p>
              {utc(s.minute * 60)} · {s.occurrences} matching observations
            </p>
            <Form
              label="Review evidence"
              submit={async () => show(await api("/signals/" + s.id))}
            >
              {null}
            </Form>
            {details?.id === s.id && <JsonFacts values={details} />}
            <Allow permission="alerts.manage">
              <Form
                label="Save disposition"
                onDone={reload}
                submit={(f) =>
                  api("/signals/" + s.id, "PATCH", {
                    expected: s.status,
                    status: f.get("status"),
                    reason: f.get("reason"),
                  })
                }
              >
                <label>
                  Status
                  <select defaultValue={s.status} name="status">
                    {["open", "acknowledged", "resolved", "false_positive"].map(
                      (v) => (
                        <option key={v}>{v}</option>
                      ),
                    )}
                  </select>
                </label>
                <label>
                  Reason
                  <input name="reason" required maxLength={160} />
                </label>
              </Form>
            </Allow>
            {s.incident_id ? (
              <a href={"#incident/" + s.incident_id}>
                Open incident {s.incident_id}
              </a>
            ) : (
              <Allow permission="incidents.manage">
                <Form
                  label="Open incident"
                  onDone={reload}
                  submit={(f) =>
                    api("/signals/" + s.id + "/incident", "POST", {
                      title: f.get("title"),
                    })
                  }
                >
                  <label>
                    Incident title
                    <input name="title" required maxLength={100} />
                  </label>
                </Form>
              </Allow>
            )}
          </details>
        ))
      ) : (
        <p>No correlated signals.</p>
      )}
      <button disabled={!offset} onClick={() => page(offset - 50)}>
        Previous signals
      </button>
      <button disabled={data?.length !== 50} onClick={() => page(offset + 50)}>
        Next signals
      </button>
    </Panel>
  );
}
