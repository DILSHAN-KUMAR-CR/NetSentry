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
  ChevronUp,
  House,
  Waypoints,
  Menu,
  Network,
  ScanLine,
  Settings as Gear,
  Sparkles,
  X,
} from "lucide-react";
import { api, go, type User } from "./api";
import { Brand, OverviewPage, State } from "./ui";
import { WorkspaceGate } from "./Workspaces";
import { Permissions, Allow } from "./Permissions";
import {
  AssetInventory,
  Sensors,
  Indicators,
  TelemetryPage,
  AuditPage,
} from "./Operations";
import { CloudPage } from "./Cloud";
import { Knowledge, Investigation } from "./Knowledge";
import { Login } from "./Login";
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
import { LiveMonitoring } from "./LiveMonitoring";
import { Home } from "./Home";
import { Architecture, type Graph } from "./Architecture";
import { WorkspaceMenu } from "./WorkspaceMenu";
import { Profile } from "./Profile";
import type { Space } from "./Workspaces";
import "./style.css";
import "./console.css";

const groups = [
  {
    name: "Workspace",
    items: [
      ["home", "Home", House],
      ["architecture", "Network Architecture", Waypoints],
      ["overview", "Security overview", LayoutDashboard],
      ["cloud", "Cloud environment", Boxes],
      ["knowledge", "Knowledge base", FolderOpen],
      ["monitoring", "Network monitoring", Activity],
      ["flows", "PCAP flows", Activity],
      ["devices", "Device inventory", Network],
      ["assets", "Network assets", Boxes],
      ["sensors", "Sensors", CircuitBoard],
      ["telemetry", "Telemetry", AudioLines],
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
      ["indicators", "Indicators", ScanLine],
      ["audit", "Audit log", FileChartColumn],
      ["analyst", "AI analyst", Sparkles],
      ["reports", "Reports", FileChartColumn],
    ],
  },
  { name: "System", items: [["settings", "Administration", Gear]] },
] as const;
function screen(
  path: string,
  user: User,
  space: Space,
  analysis: Graph | null,
  onResult: (g: Graph | null) => void,
  logout: () => Promise<void>,
) {
  const [p, n] = path.split("/");
  switch (p) {
    case "home":
      return <Home space={space} onResult={onResult} />;
    case "architecture":
      return <Architecture analysis={analysis} />;
    case "profile":
      return <Profile logout={logout} />;
    case "cloud":
      return (
        <Allow
          fallback={
            <State error="This page requires a different workspace permission." />
          }
          permission="integrations.manage"
        >
          <CloudPage />
        </Allow>
      );
    case "knowledge":
      return <Knowledge userId={user.id} />;
    case "assets":
      return <AssetInventory />;
    case "sensors":
      return <Sensors />;
    case "telemetry":
      return <TelemetryPage />;
    case "indicators":
      return <Indicators />;
    case "audit":
      return (
        <Allow
          fallback={
            <State error="This page requires a different workspace permission." />
          }
          permission="audit.read"
        >
          <AuditPage />
        </Allow>
      );
    case "overview":
      return <OverviewPage />;
    case "monitoring":
      return <LiveMonitoring key={space.id} />;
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
      return (
        <Allow
          fallback={
            <State error="This page requires a different workspace permission." />
          }
          permission="intel.lookup"
        >
          <Intel />
        </Allow>
      );
    case "analyst":
      return (
        <Allow
          fallback={
            <State error="This page requires a different workspace permission." />
          }
          permission="ai.analyze"
        >
          <ToolsPage key={p} reports={false} />
          <Investigation />
        </Allow>
      );
    case "reports":
      return (
        <Allow
          fallback={
            <State error="This page requires a different workspace permission." />
          }
          permission="reports.export"
        >
          <ToolsPage key={p} reports />
        </Allow>
      );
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
    [path, setPath] = useState(location.hash.slice(1) || "home"),
    [analysis, setAnalysis] = useState<Graph | null>(null),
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
      setPath(location.hash.slice(1) || "home");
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
            setAnalysis(null);
            go("home");
            setUser(u);
            fail("");
          }}
        />
      </>
    );
  async function logout() {
    await api("/logout", "POST", {});
    setUser(null);
    setAnalysis(null);
    go("home");
  }
  return (
    <WorkspaceGate key={user.id} logout={logout} path={path}>
      {(space, choose) => {
        const workspaceUser = { ...user, role: space.role };
        const key = path.startsWith("packets/")
          ? "captures"
          : path.startsWith("alert/")
            ? "alerts"
            : path.startsWith("incident/")
              ? "incidents"
              : path;
        const label =
          groups.flatMap((g) => [...g.items]).find((i) => i[0] === key)?.[1] ||
          (path === "profile" ? "Profile" : "Workspace");
        return (
          <Permissions key={space.id}>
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
                <nav>
                  {groups.map((g) => (
                    <div key={g.name}>
                      {(g.name !== "System" ||
                        workspaceUser.role === "administrator") && (
                        <h2>{g.name}</h2>
                      )}
                      {g.items.map(
                        ([id, title, Icon]) =>
                          (id !== "settings" ||
                            workspaceUser.role === "administrator") && (
                            <Allow
                              key={id}
                              permission={
                                (
                                  {
                                    cloud: "integrations.manage",
                                    audit: "audit.read",
                                    intel: "intel.lookup",
                                    analyst: "ai.analyze",
                                    reports: "reports.export",
                                    settings: "members.manage",
                                  } as Record<string, string>
                                )[id] || "workspace.read"
                              }
                            >
                              <a
                                key={id}
                                href={"#" + id}
                                aria-current={key === id ? "page" : undefined}
                              >
                                <Icon size={17} />
                                {title}
                              </a>
                            </Allow>
                          ),
                      )}
                    </div>
                  ))}
                </nav>
                <a
                  className="identity"
                  aria-label={"Open profile for " + user.username}
                  href="#profile"
                >
                  <span className="avatar">
                    {user.username.slice(0, 2).toUpperCase()}
                  </span>
                  <div>
                    <b>{user.username}</b>
                    <small>{workspaceUser.role}</small>
                  </div>
                  <ChevronUp size={16} />
                </a>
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
                  <WorkspaceMenu space={space} path={path} manage={choose} />
                  <ChevronRight size={14} />
                  <b>{label}</b>
                  <Allow permission="ai.analyze">
                    <a className="context" href="#analyst">
                      <Sparkles size={15} />
                      Analyst Console <ChevronRight size={12} />
                    </a>
                  </Allow>
                </header>
                <main id="content" tabIndex={-1}>
                  {error && <State error={error} />}{" "}
                  {screen(
                    path,
                    workspaceUser,
                    space,
                    analysis,
                    setAnalysis,
                    async () => {
                      try {
                        await logout();
                      } catch (e) {
                        fail((e as Error).message);
                      }
                    },
                  )}
                </main>
              </div>
            </div>
          </Permissions>
        );
      }}
    </WorkspaceGate>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
