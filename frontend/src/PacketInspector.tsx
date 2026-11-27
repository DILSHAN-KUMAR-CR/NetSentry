import { useState } from "react";
import { useData, utc } from "./api";
import { Panel, State, Title } from "./ui";

type Packet = {
  frame: number;
  timestamp: number;
  src: string;
  dst: string;
  sport: number | null;
  dport: number | null;
  protocol: string;
  flags: string;
  captured: number;
  wire: number;
  detail: string | null;
};
type Inspection = {
  name: string;
  status: string;
  total: number;
  limit: number;
  packets: Packet[];
  available: boolean;
};
export function PacketInspector({ id }: { id: number }) {
  const { data, error } = useData<Inspection>("/captures/" + id + "/packets");
  const [protocol, filter] = useState("");
  if (!data) return <State error={error} loading={!error} />;
  const rows = data.packets.filter((p) => !protocol || p.protocol === protocol);
  return (
    <>
      <Title
        name="Packet inspection"
        description={data.name}
        action={
          <a className="button" href="#captures">
            Back to captures
          </a>
        }
      />
      <Panel title="Decoded packet headers">
        <p>
          Showing {rows.length} of {data.packets.length} retained headers. The
          capture contains {data.total} decoded IP frames. NetSentry retains the
          first {data.limit} decoded headers per import.
        </p>
        <label>
          Protocol filter
          <select
            aria-label="Protocol filter"
            value={protocol}
            onChange={(e) => filter(e.target.value)}
          >
            <option value="">All protocols</option>
            {[...new Set(data.packets.map((p) => p.protocol))]
              .sort()
              .map((v) => (
                <option key={v}>{v}</option>
              ))}
          </select>
        </label>
        {rows.length ? (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "Frame",
                    "Time (UTC)",
                    "Source",
                    "Destination",
                    "Protocol",
                    "TCP flags",
                    "Bytes captured / wire",
                    "Metadata",
                  ].map((k) => (
                    <th key={k}>{k}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((p) => (
                  <tr key={p.frame}>
                    <td>{p.frame}</td>
                    <td title={utc(p.timestamp)}>
                      {new Date(p.timestamp * 1000).toISOString().slice(11, 23)}
                    </td>
                    <td>
                      {p.src}
                      {p.sport === null ? "" : " · " + p.sport}
                    </td>
                    <td>
                      {p.dst}
                      {p.dport === null ? "" : " · " + p.dport}
                    </td>
                    <td>{p.protocol}</td>
                    <td>{p.flags || "—"}</td>
                    <td>
                      {p.captured} / {p.wire}
                    </td>
                    <td>{p.detail || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <State
            empty={
              data.available
                ? "No matching packet headers."
                : data.status === "complete"
                  ? "This older import predates header retention. Its aggregate evidence is available in import history."
                  : "Headers become available after analysis completes."
            }
          />
        )}
      </Panel>
    </>
  );
}
