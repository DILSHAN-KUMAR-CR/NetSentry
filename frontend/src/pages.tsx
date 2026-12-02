import { Allow, roles } from "./Permissions";
import { useState } from "react";
import { Download, FileUp, ArrowLeft, ArrowRight } from "lucide-react";
import {
  api,
  apiUrl,
  go,
  num,
  ruleName,
  useData,
  utc,
  type Capture,
  type Detail,
  type Explanation,
  type Incident,
  type Rule,
  type Signal,
} from "./api";
import { Form, JsonFacts } from "./forms";
import { Notice, Panel, SignalRows, State, Tag, Title } from "./ui";

function Pages({
  offset,
  set,
  more,
}: {
  offset: number;
  set: (n: number) => void;
  more: boolean;
}) {
  return (
    <div className="pager">
      <button disabled={!offset} onClick={() => set(offset - 50)}>
        <ArrowLeft size={14} /> Previous
      </button>
      <button disabled={!more} onClick={() => set(offset + 50)}>
        Next <ArrowRight size={14} />
      </button>
    </div>
  );
}
function ErrorLine({ text }: { text: string }) {
  return text ? <State error={text} /> : null;
}
export function Captures() {
  const [off, set] = useState(0);
  const { data, error, reload } = useData<Capture[]>(
    "/captures?offset=" + off,
    2500,
  );
  return (
    <>
      <Title
        name="PCAP analysis"
        description="Import an authorized capture and follow its processing status."
      />
      <Allow permission="captures.import">
        <Panel title="Import capture">
          <Form
            label="Queue capture"
            onDone={reload}
            success="Capture accepted. Check its status below."
            submit={async (f) => {
              const file = f.get("file") as File;
              if (!file.size) throw Error("Select a nonempty capture.");
              if (file.size > 16 * 1024 * 1024)
                throw Error("Capture exceeds 16 MiB.");
              return api(
                "/captures?name=" + encodeURIComponent(file.name),
                "POST",
                file,
              );
            }}
          >
            <label className="file-box">
              <FileUp />
              <span>Choose a classic PCAP file</span>
              <small>
                Ethernet or raw IP · 16 MiB maximum · 100,000 frames
              </small>
              <input
                name="file"
                type="file"
                required
                accept=".pcap,.cap,application/octet-stream"
              />
            </label>
            <label className="check">
              <input type="checkbox" required />I am authorized to analyze this
              traffic.
            </label>
          </Form>
        </Panel>
      </Allow>
      <Panel title="Import history">
        <ErrorLine text={error} />
        {!data ? (
          <State loading={!error} />
        ) : data.length ? (
          <div className="records">
            {data.map((c) => (
              <details key={c.id}>
                <summary>
                  <div>
                    <b>{c.name}</b>
                    <small>
                      {utc(c.created)} · {num(c.size)} bytes
                    </small>
                  </div>
                  <Tag value={c.status} />
                </summary>
                {c.status === "complete" && (
                  <a className="button" href={"#packets/" + c.id}>
                    Inspect packet headers
                  </a>
                )}
                <JsonFacts
                  values={{
                    sha256: c.digest,
                    ...Object.fromEntries(
                      Object.entries(c.stats).filter(
                        ([k]) => !["trend", "protocols"].includes(k),
                      ),
                    ),
                    error: c.error ?? "None",
                  }}
                />
              </details>
            ))}
          </div>
        ) : (
          <State empty="Your uploaded captures will appear here." />
        )}
        <Pages offset={off} set={set} more={data?.length === 50} />
      </Panel>
    </>
  );
}
export function Alerts() {
  const [q, search] = useState(""),
    [severity, sev] = useState(""),
    [status, st] = useState(""),
    [off, set] = useState(0);
  const { data, error } = useData<Signal[]>(
    "/alerts?" +
      new URLSearchParams({ q, severity, status, offset: String(off) }),
  );
  return (
    <>
      <Title
        name="Alert management"
        description="Filter detection signals and investigate their underlying evidence."
      />
      <Panel title="Alert queue">
        <div className="filters">
          <input
            aria-label="Search alerts"
            placeholder="Search rule or source IP"
            value={q}
            onChange={(e) => {
              set(0);
              search(e.target.value);
            }}
          />
          {[
            [severity, sev, "Severity", ["high", "medium", "low"]],
            [status, st, "Status", ["open", "acknowledged", "resolved"]],
          ].map(([value, change, title, options]) => (
            <select
              key={String(title)}
              aria-label={String(title)}
              value={String(value)}
              onChange={(e) => {
                set(0);
                (change as typeof sev)(e.target.value);
              }}
            >
              <option value="">All {String(title).toLowerCase()}</option>
              {(options as string[]).map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          ))}
        </div>
        <ErrorLine text={error} />
        {data ? <SignalRows rows={data} /> : <State loading={!error} />}
        <Pages offset={off} set={set} more={data?.length === 50} />
      </Panel>
    </>
  );
}
function ExplanationCard({ id }: { id: number }) {
  const [result, show] = useState<Explanation | null>(null);
  return (
    <Panel title="Analyst explanation">
      <Form
        label="Explain evidence"
        submit={async (f) =>
          show(
            await api<Explanation>("/alerts/" + id + "/explain", "POST", {
              external: f.has("external"),
            }),
          )
        }
      >
        <label className="check">
          <input type="checkbox" name="external" />
          Allow sending the rule and aggregate values to the configured model.
          Provider charges may apply.
        </label>
      </Form>
      {result && (
        <div className="explain">
          <h3>Verified findings</h3>
          <ul>
            {result.findings.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
          <h3>Hypothesis · {result.mode}</h3>
          <p>{result.hypothesis}</p>
          <h3>Investigation steps</h3>
          <ul>
            {result.investigation.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
          {result.provider_note && <Notice>{result.provider_note}</Notice>}
        </div>
      )}
    </Panel>
  );
}
function Exports({ id }: { id: number }) {
  return (
    <div className="button-row">
      {["csv", "pdf"].map((fmt) => (
        <a
          className="button"
          href={apiUrl("/reports/" + id + "." + fmt)}
          key={fmt}
        >
          <Download size={15} />
          {fmt.toUpperCase()} report
        </a>
      ))}
    </div>
  );
}
export function AlertPage({ id }: { id: number }) {
  const { data: a, error, reload } = useData<Detail>("/alerts/" + id);
  if (!a) return <State error={error} loading={!error} />;
  return (
    <>
      <Title
        name={ruleName(a.rule)}
        description={
          "Alert NS-" + String(id).padStart(4, "0") + " · " + utc(a.timestamp)
        }
        action={<button onClick={() => go("alerts")}>Back to alerts</button>}
      />
      <div className="columns">
        <Panel title="Detection evidence">
          <div className="tags">
            <Tag value={a.severity} />
            <Tag value={a.status} />
          </div>
          <p>{a.summary}</p>
          <JsonFacts
            values={{
              source: a.subject,
              capture: a.capture_id,
              confidence: a.confidence,
              ...a.evidence,
            }}
          />
          <h3>Defensive investigation</h3>
          <p>{a.recommendation}</p>
          <Allow permission="reports.export">
            <Exports id={id} />
          </Allow>
        </Panel>
        <Allow permission="alerts.manage">
          <Panel title="Analyst disposition">
            <Form
              label="Save disposition"
              onDone={reload}
              submit={(f) =>
                api("/alerts/" + id, "PATCH", {
                  expected: a.status,
                  status: f.get("status"),
                  note: f.get("note"),
                })
              }
            >
              <label>
                Status
                <select
                  aria-label="Status"
                  name="status"
                  defaultValue={a.status}
                >
                  {["open", "acknowledged", "resolved"].map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </label>
              <label>
                Investigation note
                <textarea name="note" maxLength={320} />
              </label>
            </Form>
            {a.incident_id ? (
              <button onClick={() => go("incident/" + a.incident_id)}>
                Open incident #{a.incident_id}
              </button>
            ) : (
              <Allow permission="incidents.manage">
                <Form
                  label="Open incident"
                  submit={async (f) => {
                    const i = await api<Incident>("/incidents", "POST", {
                      title: f.get("title"),
                      alert_id: id,
                    });
                    go("incident/" + i.id);
                  }}
                >
                  <label>
                    Incident title
                    <input
                      name="title"
                      required
                      minLength={3}
                      maxLength={140}
                    />
                  </label>
                </Form>
              </Allow>
            )}
          </Panel>
        </Allow>
      </div>
      <Allow permission="ai.analyze">
        <ExplanationCard id={id} />
      </Allow>
      <Panel title="Analyst history">
        {a.history.length ? (
          a.history.map((h, i) => (
            <p className="log" key={i}>
              <b>{h.username}</b> {h.message}
              <small>{utc(h.at)}</small>
            </p>
          ))
        ) : (
          <State empty="No analyst actions recorded." />
        )}
      </Panel>
    </>
  );
}
export function Incidents() {
  const [off, set] = useState(0);
  const { data, error } = useData<Incident[]>("/incidents?offset=" + off);
  return (
    <>
      <Title
        name="Incident investigation"
        description="Follow investigations opened from detection evidence."
      />
      <Panel title="Incident history">
        <ErrorLine text={error} />
        {data?.length ? (
          data.map((i) => (
            <button
              className="record-link"
              key={i.id}
              onClick={() => go("incident/" + i.id)}
            >
              <b>{i.title}</b>
              <small>
                INC-{i.id} · {utc(i.created)}
              </small>
            </button>
          ))
        ) : (
          <State
            loading={!data && !error}
            empty={
              data
                ? "Open an incident from an alert to begin an investigation."
                : undefined
            }
          />
        )}
        <Pages offset={off} set={set} more={data?.length === 50} />
      </Panel>
    </>
  );
}
export function IncidentPage({ id }: { id: number }) {
  const { data, error, reload } = useData<
    Incident & {
      alerts: Detail[];
      signals: {
        id: number;
        rule: string;
        src: string;
        dst: string;
        occurrences: number;
      }[];
    }
  >("/incidents/" + id);
  if (!data) return <State error={error} loading={!error} />;
  return (
    <>
      <Title
        name={data.title}
        description={"Incident #" + id + " · Opened " + utc(data.created)}
      />
      <Panel title="Linked alerts">
        <SignalRows rows={data.alerts} />
        <Allow permission="incidents.manage">
          <Form
            label="Link alert"
            onDone={reload}
            submit={(f) =>
              api("/incidents/" + id + "/alerts", "POST", {
                alert_id: Number(f.get("aid")),
              })
            }
          >
            <label>
              Related alert ID
              <input name="aid" type="number" min={1} required />
            </label>
          </Form>
        </Allow>
      </Panel>
      {data.signals?.length > 0 && (
        <Panel title="Linked telemetry">
          {data.signals.map((s) => (
            <p key={s.id}>
              {s.rule} · {s.src} → {s.dst} · {s.occurrences} observations
            </p>
          ))}
        </Panel>
      )}
      <Panel title="Investigation timeline">
        {data.alerts
          .flatMap((a) => a.history)
          .sort((a, b) => a.at - b.at)
          .map((v, i) => (
            <p className="log" key={i}>
              {v.username} · {v.message}
              <small>{utc(v.at)}</small>
            </p>
          ))}
      </Panel>
    </>
  );
}
type Cell = string | number | null;
export function Observations({ kind }: { kind: "flows" | "devices" }) {
  const [off, set] = useState(0),
    [q, search] = useState("");
  const device = kind === "devices";
  const { data, error } = useData<Record<string, Cell>[]>(
    "/" + kind + "?offset=" + off + "&q=" + encodeURIComponent(q),
  );
  const cols = device
    ? ["ip", "observed_mac", "packets", "captures", "last_seen"]
    : [
        "src",
        "sport",
        "dst",
        "dport",
        "protocol",
        "packets",
        "byte_count",
        "syns",
      ];
  return (
    <>
      <Title
        name={device ? "Device inventory" : "Network monitoring"}
        description={
          device
            ? "Passive observations from imported captures. Last seen is capture time."
            : "Directional conversations extracted from imported packet headers."
        }
      />
      {!device && <Host />}
      <Panel title={device ? "Observed devices" : "Historical network flows"}>
        {device && (
          <input
            aria-label="Search device IP"
            placeholder="Filter by IP address"
            value={q}
            onChange={(e) => {
              set(0);
              search(e.target.value);
            }}
          />
        )}
        <ErrorLine text={error} />
        {data?.length ? (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {cols.map((k) => (
                    <th key={k}>{k.replaceAll("_", " ")}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.map((r, i) => (
                  <tr key={i}>
                    {cols.map((k) => (
                      <td className="mono" key={k}>
                        {k === "last_seen" ? utc(Number(r[k])) : (r[k] ?? "—")}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <State
            loading={!data && !error}
            empty={data ? "No matching observations." : undefined}
          />
        )}
        <Pages offset={off} set={set} more={data?.length === 50} />
      </Panel>
    </>
  );
}
function Host() {
  const { data, error } = useData<Record<string, number>>("/host", 5000);
  return (
    <Panel title="Live host interfaces" action={<Tag value="live" />}>
      <p>
        Operating-system counters on the API host since boot. Updated every five
        seconds.
      </p>
      {data ? (
        <JsonFacts
          values={{
            "received bytes": num(data.bytes_received),
            "sent bytes": num(data.bytes_sent),
            "sample time": utc(data.sampled_at),
          }}
        />
      ) : (
        <State error={error} loading={!error} />
      )}
    </Panel>
  );
}
export function Rules({ admin }: { admin: boolean }) {
  const { data, error, reload } = useData<Rule[]>("/rules");
  return (
    <>
      <Title
        name="Threat detection"
        description="Review the rules applied to each new capture. Evidence retains the threshold used at analysis time."
      />
      <ErrorLine text={error} />
      {!data ? (
        <State loading={!error} />
      ) : (
        <div className="rule-grid">
          {data.map((r) => (
            <Panel
              key={r.key}
              title={r.title}
              action={<Tag value={r.severity} />}
            >
              <p>{r.unit} · 60-second UTC window</p>
              {admin ? (
                <Form
                  label="Save rule"
                  success="Rule updated."
                  submit={(f) =>
                    api("/rules/" + r.key, "PUT", {
                      enabled: f.has("enabled"),
                      threshold: Number(f.get("threshold")),
                    })
                  }
                  onDone={reload}
                >
                  <label>
                    Threshold
                    <input
                      name="threshold"
                      type="number"
                      defaultValue={r.threshold}
                      min={1}
                      max={r.key === "protocol_mix" ? 100 : 1e9}
                      required
                    />
                  </label>
                  <label className="check">
                    <input
                      type="checkbox"
                      name="enabled"
                      defaultChecked={r.enabled}
                    />{" "}
                    Enabled
                  </label>
                </Form>
              ) : (
                <p>
                  Threshold {num(r.threshold)} ·{" "}
                  {r.enabled ? "Enabled" : "Disabled"}
                </p>
              )}
            </Panel>
          ))}
        </div>
      )}
    </>
  );
}
export function Intel() {
  const [result, set] = useState<Record<string, unknown> | null>(null);
  return (
    <>
      <Title
        name="Threat intelligence"
        description="Check an address and keep enrichment separate from capture evidence."
      />
      <Panel title="IP reputation">
        <Form
          label="Check address"
          submit={async (f) =>
            set(
              await api<Record<string, unknown>>(
                "/intelligence/" + encodeURIComponent(String(f.get("ip"))),
                "POST",
                { external: f.has("external") },
              ),
            )
          }
        >
          <label>
            IP address
            <input name="ip" placeholder="192.0.2.10" required />
          </label>
          <label className="check">
            <input type="checkbox" name="external" />
            Allow sending this public IP to AbuseIPDB using the configured
            account.
          </label>
        </Form>
        {result && <JsonFacts values={result} />}
      </Panel>
    </>
  );
}
export function ToolsPage({ reports }: { reports: boolean }) {
  const [offset, setOffset] = useState(0),
    [selected, choose] = useState(0);
  const { data, error } = useData<Signal[]>("/alerts?offset=" + offset);
  const id = data?.find((x) => x.id === selected)?.id || data?.[0]?.id;
  return (
    <>
      <Title
        name={reports ? "Investigation reports" : "AI analyst"}
        description={
          reports
            ? "Export verified evidence, analyst history and report metadata."
            : "Review observed evidence alongside clearly labeled hypotheses."
        }
      />
      {reports && (
        <Panel title="Workspace activity">
          <a href={apiUrl("/workspace/report.csv")}>Download workspace CSV</a> ·{" "}
          <a href={apiUrl("/workspace/report.pdf")}>Download workspace PDF</a>
        </Panel>
      )}
      <Panel title="Select an alert">
        {data?.length ? (
          <label>
            Alert
            <select
              aria-label="Select an alert"
              value={id}
              onChange={(e) => choose(Number(e.target.value))}
            >
              {data.map((a) => (
                <option value={a.id} key={a.id}>
                  NS-{a.id} · {ruleName(a.rule)} · {a.subject}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <State
            error={error}
            loading={!data && !error}
            empty={
              data
                ? "Analyze a capture with a detection to select an alert."
                : undefined
            }
          />
        )}
        <Pages offset={offset} set={setOffset} more={data?.length === 50} />
      </Panel>
      {id &&
        (reports ? (
          <Panel title="Export investigation">
            <Allow permission="reports.export">
              <Exports id={id} />
            </Allow>
          </Panel>
        ) : (
          <ExplanationCard key={id} id={id} />
        ))}
    </>
  );
}
export function Settings() {
  const { data, error, reload } = useData<{
    retention_days: number;
    users: { username: string; role: string }[];
    audit: { at: number; event: string; detail: string; user_id: number }[];
  }>("/settings");
  return (
    <>
      <Title
        name="Administration"
        description="Manage analyst access, retention policy and audit history."
      />
      {!data ? (
        <State error={error} loading={!error} />
      ) : (
        <>
          <div className="columns">
            <Panel title="Workspace accounts">
              <Form
                label="Add existing member"
                onDone={reload}
                submit={(f) =>
                  api("/workspace/members", "POST", Object.fromEntries(f))
                }
              >
                <label>
                  Existing username
                  <input name="username" required maxLength={64} />
                </label>
                <label>
                  Workspace role
                  <select name="role" defaultValue="analyst">
                    {roles.map((role) => (
                      <option key={role}>{role}</option>
                    ))}
                  </select>
                </label>
              </Form>
              <Form
                label="Apply membership change"
                onDone={reload}
                submit={(f) => {
                  const name = String(f.get("target"));
                  const role = String(f.get("change"));
                  if (
                    role === "revoke" &&
                    !window.confirm("Revoke workspace access for " + name + "?")
                  )
                    throw Error("Revocation cancelled.");
                  return api(
                    "/workspace/members/" + encodeURIComponent(name),
                    role === "revoke" ? "DELETE" : "PATCH",
                    role === "revoke" ? {} : { role },
                  );
                }}
              >
                <label>
                  Member
                  <select name="target">
                    {data.users.map((u) => (
                      <option key={u.username}>{u.username}</option>
                    ))}
                  </select>
                </label>
                <label>
                  New access
                  <select name="change">
                    {roles.map((role) => (
                      <option key={role}>{role}</option>
                    ))}
                    <option value="revoke">Revoke membership</option>
                  </select>
                </label>
              </Form>
              {data.users.map((u) => (
                <div className="health" key={u.username}>
                  <b>{u.username}</b>
                  <span>{u.role}</span>
                </div>
              ))}
              <Form
                label="Create account"
                onDone={reload}
                submit={(f) => api("/users", "POST", Object.fromEntries(f))}
              >
                <label>
                  Username
                  <input
                    name="username"
                    maxLength={64}
                    pattern="[a-zA-Z0-9_.\-]+"
                    required
                  />
                </label>
                <label>
                  New password
                  <input
                    type="password"
                    name="password"
                    minLength={12}
                    maxLength={256}
                    autoComplete="new-password"
                    required
                  />
                </label>
                <label>
                  Role
                  <select name="role" defaultValue="analyst">
                    {roles.map((role) => (
                      <option key={role}>{role}</option>
                    ))}
                  </select>
                </label>
              </Form>
            </Panel>
            <Panel title="Metadata retention">
              <Form
                label="Save retention policy"
                onDone={reload}
                submit={(f) =>
                  api("/settings/retention", "PUT", {
                    days: Number(f.get("days")),
                  })
                }
              >
                <label>
                  Retention days
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    name="days"
                    defaultValue={data.retention_days}
                    required
                  />
                </label>
                <p>
                  A local operator previews eligible captures and confirms
                  removal using the retention command.
                </p>
              </Form>
            </Panel>
          </div>
          <Panel title="Recent audit events">
            {data.audit.map((a, i) => (
              <p key={i} className="log">
                <b>{a.event}</b> {a.detail}
                <small>
                  {utc(a.at)} · {a.user_id ? "User " + a.user_id : "System"}
                </small>
              </p>
            ))}
          </Panel>
        </>
      )}
    </>
  );
}
