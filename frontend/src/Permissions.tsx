import { createContext, useContext, type ReactNode } from "react";
import { useData } from "./api";
import { State } from "./ui";
const Context = createContext<string[]>([]);
export function Permissions({ children }: { children: ReactNode }) {
  const { data, error } = useData<{ permissions: string[] }>(
    "/workspace/permissions",
  );
  return data ? (
    <Context.Provider value={data.permissions}>{children}</Context.Provider>
  ) : (
    <State loading={!error} error={error} />
  );
}
export function Allow({
  permission,
  children,
  fallback = null,
}: {
  permission: string;
  fallback?: ReactNode;
  children: ReactNode;
}) {
  return useContext(Context).includes(permission) ? (
    <>{children}</>
  ) : (
    <>{fallback}</>
  );
}
export const roles = [
  "administrator",
  "analyst",
  "junior",
  "auditor",
  "viewer",
];
