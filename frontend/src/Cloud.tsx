import { useState } from "react";
import { api, useData, utc } from "./api";
import { Form, JsonFacts } from "./forms";
import { Panel, State, Title } from "./ui";
type Provider = {
  provider: string;
  configured: boolean;
  resources: string[];
  last_sync: ({ at: number; status: string } & Record<string, unknown>) | null;
};
function ProviderPanel({ p, reload }: { p: Provider; reload: () => void }) {
  const [kind, change] = useState(p.resources[0]),
    [page, set] = useState<{
      items: { id: string; detail: string }[];
      next: string | null;
    } | null>(null);
  const load = (cursor = "") =>
    api<{ items: { id: string; detail: string }[]; next: string | null }>(
      "/cloud/" +
        p.provider +
        "/inventory?kind=" +
        kind +
        "&cursor=" +
        encodeURIComponent(cursor),
    ).then(set);
  return (
    <Panel title={p.provider.toUpperCase()}>
      <p>
        {!p.configured
          ? "Pending operator configuration"
          : p.last_sync
            ? p.last_sync.status + " · " + utc(p.last_sync.at)
            : "Configured · awaiting first sync"}
      </p>
      {p.configured && (
        <>
          <Form label="Read inventory" submit={() => load()}>
            <label>
              Resource type
              <select
                value={kind}
                onChange={(e) => {
                  change(e.target.value);
                  set(null);
                }}
              >
                {p.resources.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </label>
          </Form>
          {page && (
            <>
              {page.items.length ? (
                page.items.map((r) => (
                  <p key={r.id}>
                    {r.id} · {r.detail}
                  </p>
                ))
              ) : (
                <p>No matching resources.</p>
              )}
              {page.next && (
                <Form
                  label="Next inventory page"
                  submit={() => load(page.next!)}
                >
                  {null}
                </Form>
              )}
            </>
          )}
          <Form
            label="Sync flow log page"
            submit={async () => {
              try {
                await api("/cloud/" + p.provider + "/sync", "POST", {});
              } finally {
                reload();
              }
            }}
          >
            {null}
          </Form>
          {p.last_sync && <JsonFacts values={p.last_sync} />}
        </>
      )}
    </Panel>
  );
}
export function CloudPage() {
  const { data, error, reload } = useData<Provider[]>("/cloud");
  return (
    <>
      <Title
        name="Cloud environment"
        description="Read-only inventory and flow telemetry using operator-configured workspace identities."
      />
      {data ? (
        data.map((p) => (
          <ProviderPanel key={p.provider} p={p} reload={reload} />
        ))
      ) : (
        <State loading={!error} error={error} />
      )}
    </>
  );
}
