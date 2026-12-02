import { useCallback, useEffect, useState } from "react";
export interface User {
  id: number;
  username: string;
  role: string;
}
export interface Evidence {
  observed: number;
  threshold: number;
  measure: string;
  window_start: number;
  window_seconds: number;
  [key: string]: unknown;
}
export interface Signal {
  id: number;
  capture_id: number;
  rule: string;
  timestamp: number;
  severity: string;
  confidence: string;
  subject: string;
  summary: string;
  evidence: Evidence;
  recommendation: string;
  status: string;
  incident_id: number | null;
}
export interface Detail extends Signal {
  history: { at: number; username: string; message: string }[];
}
export interface Capture {
  id: number;
  name: string;
  size: number;
  status: string;
  created: number;
  digest: string;
  error: string | null;
  stats: {
    frames?: number;
    parsed?: number;
    unsupported?: number;
    malformed?: number;
    truncated?: number;
    flows?: number;
  };
}
export interface Overview {
  captures: number;
  packets: number;
  devices: number;
  open_alerts: number;
  incidents: number;
  protocols: Record<string, number>;
  severity: Record<string, number>;
  traffic: number[][];
  detections: number[][];
  recent: Signal[];
  worker: string;
  queued: number;
}
export interface Rule {
  key: string;
  title: string;
  threshold: number;
  unit: string;
  severity: string;
  enabled: boolean;
}
export interface Incident {
  id: number;
  title: string;
  created: number;
  owner_id: number;
}
export interface Explanation {
  findings: string[];
  investigation: string[];
  hypothesis: string;
  provider_note: string | null;
  mode: string;
}

export function apiUrl(path: string) {
  const id =
    typeof window === "undefined"
      ? null
      : new URLSearchParams(window.location.search).get("workspace_id");
  return (
    ((import.meta as ImportMeta & {env?:{VITE_API_BASE_PATH?:string}}).env?.VITE_API_BASE_PATH?.match(/^\/(?!\/)[A-Za-z0-9/_-]*$/)?.[0]?.replace(/\/$/,"") || "/api") +
    path +
    (id
      ? (path.includes("?") ? "&" : "?") +
        "workspace_id=" +
        encodeURIComponent(id)
      : "")
  );
}

export async function api<T>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  const file = body instanceof File;
  const res = await fetch(apiUrl(path), {
    method,
    credentials: "same-origin",
    headers: {
      "X-NetSentry-Request": "1",
      ...(body === undefined
        ? {}
        : {
            "Content-Type": file
              ? "application/octet-stream"
              : "application/json",
          }),
    },
    body: file ? body : body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let message = "Request failed (" + res.status + ")";
    try {
      const data = await res.json();
      message = data.detail || message;
    } catch {
      /* Non-JSON server error. */
    }
    if (res.status === 401 && path !== "/login")
      window.dispatchEvent(new Event("session-lost"));
    throw Error(message);
  }
  return res.json();
}
export function useData<T>(path: string, poll = 0) {
  const [data, set] = useState<T | null>(null),
    [error, fail] = useState(""),
    [version, change] = useState(0);
  const reload = useCallback(() => change((x) => x + 1), []);
  useEffect(() => {
    let active = true,
      busy = false;
    set(null);
    fail("");
    async function read() {
      if (busy) return;
      busy = true;
      try {
        const value = await api<T>(path);
        if (active) {
          set(value);
          fail("");
        }
      } catch (e) {
        if (active) fail(String((e as Error).message));
      } finally {
        busy = false;
      }
    }
    void read();
    const timer = poll ? setInterval(read, poll) : undefined;
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [path, version, poll]);
  return { data, error, reload };
}
export const num = (n: number) => new Intl.NumberFormat("en").format(n);
export const utc = (n: number) =>
  new Date(n * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
export const ruleName = (key: string) =>
  ({
    port_fanout: "Destination port fan-out",
    syn_burst: "Connection attempt burst",
    frequency: "Connection frequency shift",
    byte_volume: "Elevated traffic volume",
    protocol_mix: "ICMP-heavy traffic mix",
    resets: "Repeated TCP resets",
    dns_labels: "Long DNS question labels",
  })[key] || key;
export const go = (path: string) => {
  window.location.hash = path;
};
