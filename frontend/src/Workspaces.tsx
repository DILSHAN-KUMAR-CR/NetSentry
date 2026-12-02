import { useEffect, useState, type ReactNode } from "react";
import { Profile } from "./Profile";
import { api, useData } from "./api";
import { Form } from "./forms";
import { Brand, State } from "./ui";

export interface Space {
  id: number;
  name: string;
  role: string;
}
export function workspaceUrl(id: number, page = "home") {
  const url = new URL(window.location.href);
  url.searchParams.set("workspace_id", String(id));
  url.hash = page;
  return url.toString();
}
export function WorkspaceGate({
  children,
  logout,
  path,
}: {
  children: (space: Space, choose: () => void) => ReactNode;
  logout: () => Promise<void>;
  path?: string;
}) {
  const { data, error, reload } = useData<Space[]>("/workspaces");
  const [choosing, choose] = useState(false);
  const [logoutError, fail] = useState("");
  const selected = new URLSearchParams(window.location.search).get(
    "workspace_id",
  );
  useEffect(() => {
    if (!selected && data?.length === 1 && !choosing) {
      const url = new URL(window.location.href);
      url.searchParams.set("workspace_id", String(data[0].id));
      window.location.replace(url.toString());
    }
  }, [selected, data, choosing]);
  if (!data || (!selected && data.length === 1 && !choosing))
    return <State loading={!error} error={error} />;
  const space = data.find((row) => String(row.id) === selected);
  if (space && !choosing) {
    return children(space, () => choose(true));
  }
  return (
    <main className="login">
      <div className="login-wrap">
        <Brand onHome={() => choose(false)} />
        {path === "profile" ? (
          <section className="login-card">
            <Profile logout={logout} />
            <a href="#home">Workspaces</a>
          </section>
        ) : (
          <section className="login-card">
            <h1>Workspaces</h1>
            {data.length === 0 && (
              <p>
                Create a workspace or ask its administrator to add your
                username.
              </p>
            )}
            {data.map((row) => (
              <p key={row.id}>
                <a
                  className="button"
                  href={workspaceUrl(row.id)}
                  onClick={() => choose(false)}
                >
                  {row.name}
                </a>
              </p>
            ))}
            <Form
              label="Create workspace"
              submit={async (f) => {
                const row = await api<Space>("/workspaces", "POST", {
                  name: f.get("name"),
                });
                window.location.assign(workspaceUrl(row.id));
              }}
            >
              <label>
                Workspace name
                <input name="name" required maxLength={100} />
              </label>
            </Form>
            <a className="button" href="#profile">
              Your profile
            </a>{" "}
            <button onClick={reload}>Refresh memberships</button>{" "}
            <button onClick={() => logout().catch((e) => fail(e.message))}>
              Sign out
            </button>
            {logoutError && <State error={logoutError} />}
          </section>
        )}
      </div>
    </main>
  );
}
