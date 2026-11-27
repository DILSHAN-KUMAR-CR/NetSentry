import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  AudioLines,
  Bell,
  Boxes,
  ChevronRight,
  CircuitBoard,
  FileChartColumn,
  FileUp,
  FolderOpen,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  PanelsTopLeft,
  ScanLine,
  Settings as Gear,
  Shield,
  Sparkles,
  X,
} from "lucide-react";
import { api, go, type User } from "./api";
import { Brand, OverviewPage, State } from "./ui";
import { Form } from "./forms";
import {
  AlertPage,
  Alerts,
  Captures,
  IncidentPage,
  Incidents,
  Intel,
  Observations,
  Rules,
  Settings,
  ToolsPage,
} from "./pages";
import { PacketInspector } from "./PacketInspector";
import "./style.css";

const groups = [
  {
    name: "Workspace",
    items: [
      ["overview", "Security overview", LayoutDashboard],
      ["flows", "Network monitoring", Activity],
      ["devices", "Device inventory", Network],
      ["captures", "PCAP analysis", FileUp],
    ],
  },
  {
    name: "Investigation",
    items: [
      ["rules", "Threat detection", ScanLine],
      ["alerts", "Alert management", Bell],
      ["incidents", "Incidents", FolderOpen],
      ["intel", "Threat intelligence", CircuitBoard],
      ["analyst", "AI analyst", Sparkles],
      ["reports", "Reports", FileChartColumn],
    ],
  },
  { name: "System", items: [["settings", "Administration", Gear]] },
] as const;
function Login({ done }: { done: (u: User) => void }) {
  return (
    <main className="login">
      <div className="login-wrap">
        <Brand />
        <section className="login-card">
          <div className="login-icon">
            <Shield size={27} />
          </div>
          <h1>Workspace sign in</h1>
          <p>Access your network investigations.</p>
          <Form
            label="Sign in"
            submit={async (f) =>
              done(await api<User>("/login", "POST", Object.fromEntries(f)))
            }
          >
            <label>
              Username
              <input
                name="username"
                autoComplete="username"
                required
                autoFocus
              />
            </label>
            <label>
              Password
              <input
                type="password"
                name="password"
                autoComplete="current-password"
                required
              />
            </label>
          </Form>
        </section>
      </div>
    </main>
  );
}
function screen(path: string, user: User) {
  const [p, n] = path.split("/");
  switch (p) {
    case "overview":
      return <OverviewPage />;
    case "flows":
    case "devices":
      return <Observations key={p} kind={p} />;
    case "packets":
      return <PacketInspector key={n} id={Number(n)} />;
    case "captures":
      return <Captures />;
    case "rules":
      return <Rules admin={user.role === "administrator"} />;
    case "alerts":
      return <Alerts />;
    case "alert":
      return <AlertPage key={n} id={Number(n)} />;
    case "incidents":
      return <Incidents />;
    case "incident":
      return <IncidentPage id={Number(n)} />;
    case "intel":
      return <Intel />;
    case "analyst":
    case "reports":
      return <ToolsPage key={p} reports={p === "reports"} />;
    case "settings":
      return user.role === "administrator" ? (
        <Settings />
      ) : (
        <State error="Administrator access required." />
      );
    default:
      return <State error="Page not found." />;
  }
}
function App() {
  const [user, setUser] = useState<User | null | undefined>(undefined),
    [path, setPath] = useState(location.hash.slice(1) || "overview"),
    [open, menu] = useState(false),
    [error, fail] = useState("");
  useEffect(() => {
    api<User>("/me")
      .then(setUser)
      .catch((e) => {
        if (e.message !== "Sign in to your workspace.") fail(e.message);
        setUser(null);
      });
    const lost = () => setUser(null);
    const nav = () => {
      setPath(location.hash.slice(1) || "overview");
      menu(false);
      window.scrollTo(0, 0);
    };
    window.addEventListener("session-lost", lost);
    window.addEventListener("hashchange", nav);
    return () => {
      window.removeEventListener("session-lost", lost);
      window.removeEventListener("hashchange", nav);
    };
  }, []);
  if (user === undefined) return <State loading />;
  if (!user)
    return (
      <>
        {error && <State error={error} />}
        <Login
          done={(u) => {
            setUser(u);
            fail("");
          }}
        />
      </>
    );
  const key = path.startsWith("packets/")
    ? "captures"
    : path.startsWith("alert/")
      ? "alerts"
      : path.startsWith("incident/")
        ? "incidents"
        : path;
  const label =
    groups.flatMap((g) => [...g.items]).find((i) => i[0] === key)?.[1] ||
    "Workspace";
  return (
    <div className="shell">
      <a
        className="skip"
        href="#content"
        onClick={(e) => {
          e.preventDefault();
          document.getElementById("content")?.focus();
        }}
      >
        Skip to content
      </a>
      {open && (
        <button
          aria-label="Close navigation"
          className="scrim"
          onClick={() => menu(false)}
        />
      )}
      <aside className={open ? "sidebar shown" : "sidebar"}>
        <Brand />
        <div className="workspace">
          <Boxes size={18} />
          <div>
            <b>Lab workspace</b>
            <small>Local environment</small>
          </div>
        </div>
        <nav>
          {groups.map((g) => (
            <div key={g.name}>
              {(g.name !== "System" || user.role === "administrator") && (
                <h2>{g.name}</h2>
              )}
              {g.items.map(
                ([id, title, Icon]) =>
                  (id !== "settings" || user.role === "administrator") && (
                    <a
                      key={id}
                      href={"#" + id}
                      aria-current={key === id ? "page" : undefined}
                    >
                      <Icon size={17} />
                      {title}
                    </a>
                  ),
              )}
            </div>
          ))}
        </nav>
        <div className="identity">
          <span className="avatar">
            {user.username.slice(0, 2).toUpperCase()}
          </span>
          <div>
            <b>{user.username}</b>
            <small>{user.role}</small>
          </div>
          <button
            className="icon"
            aria-label="Sign out"
            onClick={async () => {
              try {
                await api("/logout", "POST", {});
                setUser(null);
                go("overview");
              } catch (e) {
                fail((e as Error).message);
              }
            }}
          >
            <LogOut size={16} />
          </button>
        </div>
      </aside>
      <div className="main">
        <header className="top">
          <button
            className="mobile icon"
            aria-label="Toggle navigation"
            onClick={() => menu(!open)}
          >
            {open ? <X /> : <Menu />}
          </button>
          <PanelsTopLeft size={16} />
          <span>Workspace</span>
          <ChevronRight size={14} />
          <b>{label}</b>
          <div className="context">
            <AudioLines size={14} /> Analyst console
          </div>
        </header>
        <main id="content" tabIndex={-1}>
          {error && <State error={error} />} {screen(path, user)}
        </main>
      </div>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
