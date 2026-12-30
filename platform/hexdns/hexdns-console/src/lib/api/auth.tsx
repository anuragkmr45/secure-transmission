import { apiRequest, clearLegacyBrowserCredentials } from "./client";
import { isApiMode } from "./config";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export interface Actor {
  id: string;
  type: "user" | "api_token" | "node" | "system";
  principalId?: string;
  displayName: string;
  roles: string[];
  scopes: string[];
  permissions: string[];
}

interface LoginResponse {
  expiresAt?: string;
  actor: Actor;
}

type AuthStatus = "loading" | "authenticated" | "unauthenticated";

interface AuthContextValue {
  actor: Actor | null;
  status: AuthStatus;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  can: (permission: string) => boolean;
}

const mockActor: Actor = {
  id: "mock-platform-admin",
  type: "user",
  displayName: "Carol Singh",
  roles: ["Platform Admin"],
  scopes: [],
  permissions: ["*"],
};

const ACTOR_TYPES = new Set<Actor["type"]>(["user", "api_token", "node", "system"]);

function parseActor(value: unknown): Actor {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Manager returned an invalid actor contract");
  }
  const candidate = value as Record<string, unknown>;
  const id = requiredActorString(candidate.id);
  const type = requiredActorString(candidate.type);
  const displayName = requiredActorString(candidate.displayName);
  const roles = requiredActorStringArray(candidate.roles);
  const scopes = requiredActorStringArray(candidate.scopes);
  const permissions = requiredActorStringArray(candidate.permissions);
  if (!ACTOR_TYPES.has(type as Actor["type"])) {
    throw new Error("Manager returned an invalid actor contract");
  }
  if (candidate.principalId !== undefined && typeof candidate.principalId !== "string") {
    throw new Error("Manager returned an invalid actor contract");
  }
  return {
    id,
    type: type as Actor["type"],
    ...(candidate.principalId ? { principalId: candidate.principalId } : {}),
    displayName,
    roles,
    scopes,
    permissions,
  };
}

function parseLoginResponse(value: unknown): LoginResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Manager returned an invalid login contract");
  }
  const candidate = value as Record<string, unknown>;
  if (candidate.expiresAt !== undefined && typeof candidate.expiresAt !== "string") {
    throw new Error("Manager returned an invalid login contract");
  }
  return {
    ...(candidate.expiresAt ? { expiresAt: candidate.expiresAt } : {}),
    actor: parseActor(candidate.actor),
  };
}

function requiredActorString(value: unknown): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error("Manager returned an invalid actor contract");
  }
  return value;
}

function requiredActorStringArray(value: unknown): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || item === "")) {
    throw new Error("Manager returned an invalid actor contract");
  }
  return [...value];
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [actor, setActor] = useState<Actor | null>(() => (isApiMode() ? null : mockActor));
  const [status, setStatus] = useState<AuthStatus>(() =>
    isApiMode() ? "loading" : "authenticated",
  );

  const refresh = useCallback(async () => {
    if (!isApiMode()) {
      setActor(mockActor);
      setStatus("authenticated");
      return;
    }
    setStatus("loading");
    try {
      const me = parseActor(await apiRequest<unknown>("/api/v1/auth/me"));
      setActor(me);
      setStatus("authenticated");
    } catch {
      setActor(null);
      setStatus("unauthenticated");
    }
  }, []);

  const clearBrowserCredentials = useCallback(() => {
    clearLegacyBrowserCredentials({ clearMockRole: isApiMode() });
  }, []);

  useEffect(() => {
    clearBrowserCredentials();
    void refresh();
  }, [clearBrowserCredentials, refresh]);

  const login = useCallback(async (username: string, password: string) => {
    clearLegacyBrowserCredentials({ clearMockRole: isApiMode() });
    if (!isApiMode()) {
      setActor(mockActor);
      setStatus("authenticated");
      return;
    }
    parseLoginResponse(
      await apiRequest<unknown>("/api/v1/auth/login", {
        method: "POST",
        body: { username, password },
      }),
    );
    try {
      const verifiedActor = parseActor(await apiRequest<unknown>("/api/v1/auth/me"));
      setActor(verifiedActor);
      setStatus("authenticated");
    } catch (error) {
      setActor(null);
      setStatus("unauthenticated");
      throw error;
    }
  }, []);

  const logout = useCallback(async () => {
    clearLegacyBrowserCredentials({ clearMockRole: isApiMode() });
    if (isApiMode()) {
      await apiRequest("/api/v1/auth/logout", { method: "POST", idempotencyKey: true });
    }
    setActor(isApiMode() ? null : mockActor);
    setStatus(isApiMode() ? "unauthenticated" : "authenticated");
  }, []);

  const can = useCallback(
    (permission: string) => {
      if (!actor) return false;
      return actor.permissions.includes("*") || actor.permissions.includes(permission);
    },
    [actor],
  );

  const value = useMemo<AuthContextValue>(
    () => ({ actor, status, login, logout, refresh, can }),
    [actor, status, login, logout, refresh, can],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
