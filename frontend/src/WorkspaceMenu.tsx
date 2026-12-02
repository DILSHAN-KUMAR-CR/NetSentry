import { useRef, useState, useEffect } from "react";
import { Layers3, ChevronsUpDown, Check, Settings2 } from "lucide-react";
import { type Space, workspaceUrl } from "./Workspaces";
import { useData } from "./api";
import { State } from "./ui";
export function switchPage(path: string) {
  return path.includes("/") ? "home" : path || "home";
}
export function WorkspaceMenu({
  space,
  path,
  manage,
}: {
  space: Space;
  path: string;
  manage: () => void;
}) {
  const [open, set] = useState(false);
  const host = useRef<HTMLDivElement>(null),
    trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    function close(e: PointerEvent) {
      if (!host.current?.contains(e.target as Element)) set(false);
    }
    document.addEventListener("pointerdown", close);
    return () => document.removeEventListener("pointerdown", close);
  }, [open]);
  return (
    <div
      ref={host}
      className="ws-menu"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          set(false);
          trigger.current?.focus();
        }
      }}
    >
      <button
        ref={trigger}
        aria-label={"Switch workspace: " + space.name}
        aria-expanded={open}
        onClick={() => set(!open)}
      >
        <Layers3 size={15} />
        <span>{space.name}</span>
        <ChevronsUpDown size={13} />
      </button>
      {open && (
        <Choices
          space={space}
          path={path}
          manage={() => {
            set(false);
            manage();
          }}
        />
      )}
    </div>
  );
}
function Choices({
  space,
  path,
  manage,
}: {
  space: Space;
  path: string;
  manage: () => void;
}) {
  const { data, error } = useData<Space[]>("/workspaces");
  return (
    <div className="ws-pop">
      <h3>Workspaces</h3>
      {data ? (
        data.map((s) => (
          <a
            key={s.id}
            aria-label={s.name}
            href={workspaceUrl(s.id, switchPage(path))}
            aria-current={space.id === s.id ? "true" : undefined}
          >
            <span>
              <b>{s.name}</b>
              <small>{s.role}</small>
            </span>
            {s.id === space.id && <Check size={16} />}
          </a>
        ))
      ) : (
        <State loading={!error} error={error} />
      )}
      <button onClick={manage}>
        <Settings2 size={14} />
        Manage workspaces
      </button>
    </div>
  );
}
