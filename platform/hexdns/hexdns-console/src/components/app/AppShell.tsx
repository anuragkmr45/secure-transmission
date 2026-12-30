import { SidebarNav } from "./SidebarNav";
import { TopBar } from "./TopBar";
import { Breadcrumbs } from "./Breadcrumbs";
import { CurrentRouteSourceBadge } from "./SourceBadge";
import { SidebarChromeProvider, useSidebarChrome } from "./sidebar-context";
import { ForbiddenPanel } from "./ForbiddenPanel";
import { useRole, canVisitRoute } from "@/lib/role";
import { useNavigate, useRouterState } from "@tanstack/react-router";
import { cn } from "@/lib/utils";
import { useAuth } from "@/lib/api/auth";
import { isApiMode } from "@/lib/api/config";
import { useEffect, useState, type ReactNode } from "react";

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <SidebarChromeProvider>
      <AppShellFrame>{children}</AppShellFrame>
    </SidebarChromeProvider>
  );
}

function AppShellFrame({ children }: { children: ReactNode }) {
  const { collapsed } = useSidebarChrome();
  const { role } = useRole();
  const { status, can } = useAuth();
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const allowed = canVisitRoute(role, pathname, isApiMode() ? can : undefined);
  const [hydrated, setHydrated] = useState(false);

  useEffect(() => {
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (isApiMode() && status === "unauthenticated") {
      void navigate({ to: "/login" });
    }
  }, [navigate, status]);

  if (isApiMode()) {
    if (status === "loading") {
      return (
        <SessionBoundary state="loading">
          <p className="text-sm text-muted-foreground">Checking Manager API session...</p>
        </SessionBoundary>
      );
    }
    if (status === "unauthenticated") {
      return (
        <SessionBoundary state="unauthenticated">
          <p className="text-sm text-muted-foreground">
            Session unavailable. Redirecting to sign in...
          </p>
        </SessionBoundary>
      );
    }
  }

  return (
    <div
      data-testid="app-shell"
      data-hydrated={hydrated ? "true" : "false"}
      className={cn(
        "min-h-dvh w-full bg-background transition-[padding-left] duration-200 md:pl-[244px]",
        collapsed && "md:pl-[68px]",
      )}
    >
      <SidebarNav />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main className="flex-1 px-3 py-4 sm:px-5 sm:py-5 lg:px-6 lg:py-6">
          <div className="mx-auto w-full min-w-0 max-w-[1400px]">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0 max-w-full">
                <Breadcrumbs />
              </div>
              <CurrentRouteSourceBadge />
            </div>
            {allowed ? children : <ForbiddenPanel pathname={pathname} />}
          </div>
        </main>
      </div>
    </div>
  );
}

function SessionBoundary({
  state,
  children,
}: {
  state: "loading" | "unauthenticated";
  children: ReactNode;
}) {
  return (
    <div
      data-testid="session-boundary"
      data-session-state={state}
      className="flex min-h-dvh items-center justify-center bg-background px-4"
    >
      <div className="surface w-full max-w-lg p-6" aria-live="polite">
        {children}
      </div>
    </div>
  );
}
