import { useState, type FormEvent, type ReactNode } from "react";
import { api } from "./api";
import { Notice, State } from "./ui";
export function Form({
  children,
  submit,
  label,
  success,
  onDone,
  secondary,
}: {
  children: ReactNode;
  submit: (f: FormData) => Promise<unknown>;
  label: string;
  success?: string;
  onDone?: () => void;
  secondary?: { label: string; run: () => void };
}) {
  const [busy, set] = useState(false),
    [error, fail] = useState(""),
    [msg, show] = useState("");
  async function run(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy) return;
    set(true);
    fail("");
    show("");
    try {
      await submit(new FormData(e.currentTarget));
      if (success) show(success);
      onDone?.();
    } catch (err) {
      fail((err as Error).message);
    } finally {
      set(false);
    }
  }
  return (
    <form className="form" onSubmit={run}>
      {children}
      {error && <State error={error} />}
      <button className="primary" disabled={busy}>
        {busy ? "Working…" : label}
      </button>
      {secondary && (
        <button type="button" disabled={busy} onClick={secondary.run}>
          {secondary.label}
        </button>
      )}
      {msg && <Notice>{msg}</Notice>}
    </form>
  );
}
export function JsonFacts({ values }: { values: Record<string, unknown> }) {
  return (
    <dl className="facts">
      {Object.entries(values).map(([k, v]) => (
        <div key={k}>
          <dt>{k.replaceAll("_", " ")}</dt>
          <dd>
            {Array.isArray(v)
              ? v.join(", ")
              : typeof v === "object" && v !== null
                ? JSON.stringify(v)
                : String(v ?? "—")}
          </dd>
        </div>
      ))}
    </dl>
  );
}
export const action = (url: string, method: string, values: unknown) =>
  api(url, method, values);
