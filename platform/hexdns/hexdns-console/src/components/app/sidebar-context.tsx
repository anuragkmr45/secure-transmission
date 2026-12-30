import { createContext, useContext, useState, type ReactNode } from "react";

type Ctx = { collapsed: boolean; toggle: () => void; setCollapsed: (v: boolean) => void };
const SidebarChromeCtx = createContext<Ctx | null>(null);

export function SidebarChromeProvider({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsed] = useState(false);
  return (
    <SidebarChromeCtx.Provider
      value={{ collapsed, toggle: () => setCollapsed((v) => !v), setCollapsed }}
    >
      {children}
    </SidebarChromeCtx.Provider>
  );
}

export function useSidebarChrome() {
  const ctx = useContext(SidebarChromeCtx);
  if (!ctx) return { collapsed: false, toggle: () => {}, setCollapsed: () => {} };
  return ctx;
}
