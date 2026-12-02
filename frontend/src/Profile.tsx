import { useData, api, utc } from "./api";
import { Title, Panel, State } from "./ui";
import { Form } from "./forms";
import { UserRound, LogOut } from "lucide-react";
import type { Space } from "./Workspaces";
export function Profile({ logout }: { logout: () => Promise<void> }) {
  const { data, error, reload } = useData<{
    username: string;
    name: string;
    email: string;
    created: number | null;
    role: string;
    status: string;
    memberships: Space[];
  }>("/me/profile");
  return (
    <>
      <Title
        name="Your profile"
        description="Manage your account details and review your workspace access."
      />
      {data ? (
        <div className="columns">
          <Panel title="Personal details">
            <div className="profile-head">
              <UserRound />
              <strong>{data.name || data.username}</strong>
              <span>{data.status}</span>
            </div>
            <Form
              label="Save profile"
              success="Your profile was saved."
              onDone={reload}
              submit={(f) => api("/me/profile", "PUT", Object.fromEntries(f))}
            >
              <label>
                Name
                <input
                  name="name"
                  defaultValue={data.name}
                  maxLength={100}
                  autoComplete="name"
                />
              </label>
              <label>
                Contact email
                <input
                  name="email"
                  type="email"
                  defaultValue={data.email}
                  maxLength={254}
                  autoComplete="email"
                />
              </label>
            </Form>
          </Panel>
          <div>
            <Panel title="Account">
              <dl className="facts-list">
                {Object.entries({
                  Username: data.username,
                  "Account role": data.role,
                  Created: data.created ? utc(data.created) : "Unavailable",
                }).map(([k, v]) => (
                  <div key={k}>
                    <dt>{k}</dt>
                    <dd>{v}</dd>
                  </div>
                ))}
              </dl>
            </Panel>
            <Panel title="Workspace memberships">
              {data.memberships.map((s) => (
                <div className="membership" key={s.id}>
                  <b>{s.name}</b>
                  <span>{s.role}</span>
                </div>
              ))}
            </Panel>
          </div>
        </div>
      ) : (
        <State error={error} loading={!error} />
      )}
      <button onClick={logout}>
        <LogOut size={16} />
        Sign out
      </button>
    </>
  );
}
