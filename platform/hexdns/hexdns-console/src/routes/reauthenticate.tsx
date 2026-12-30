import { createFileRoute, Link } from "@tanstack/react-router";
import { useState } from "react";
import { KeyRound, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest, localReauthenticationReturnPath } from "@/lib/api/client";

export const Route = createFileRoute("/reauthenticate")({
  validateSearch: (search: Record<string, unknown>) => ({
    return_to: localReauthenticationReturnPath(search.return_to) ?? "/overview",
  }),
  head: () => ({ meta: [{ title: "Confirm your identity — HexDNS Airgap" }] }),
  component: ReauthenticatePage,
});

function ReauthenticatePage() {
  const { actor, status } = useAuth();
  const { return_to: returnTo } = Route.useSearch();
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (status !== "authenticated" || password.length === 0) return;
    setSubmitting(true);
    setError(null);
    try {
      await apiRequest("/api/v1/auth/local/step-up", {
        method: "POST",
        body: { password },
      });
      window.location.assign(returnTo);
    } catch (cause) {
      setPassword("");
      setError(apiErrorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-dvh items-center justify-center bg-background px-4 py-10">
      <section
        className="w-full max-w-md rounded-xl border bg-card p-6 shadow-sm"
        aria-labelledby="reauthenticate-title"
      >
        <div className="mb-5 flex items-start gap-3">
          <div className="rounded-lg bg-primary/10 p-2 text-primary">
            <ShieldCheck className="h-5 w-5" aria-hidden />
          </div>
          <div>
            <h1 id="reauthenticate-title" className="text-xl font-semibold">
              Confirm your identity
            </h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Re-enter the password for the current account. The interrupted action will not run
              automatically.
            </p>
          </div>
        </div>

        {status === "unauthenticated" ? (
          <div className="space-y-4" data-testid="local-reauthentication-session-required">
            <p className="text-sm text-destructive">Your session ended. Sign in again.</p>
            <Button asChild className="w-full">
              <Link to="/login">Go to sign in</Link>
            </Button>
          </div>
        ) : (
          <form className="space-y-4" onSubmit={onSubmit} data-testid="local-reauthentication-form">
            <div className="rounded-md border bg-muted/30 px-3 py-2 text-sm">
              <span className="text-muted-foreground">Current account</span>
              <div className="mt-0.5 font-medium" data-testid="local-reauthentication-actor">
                {actor?.displayName ?? "Checking session…"}
              </div>
            </div>
            <label className="block space-y-1.5">
              <span className="text-sm font-medium">Password</span>
              <div className="relative">
                <KeyRound
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground"
                  aria-hidden
                />
                <Input
                  className="pl-9"
                  type="password"
                  autoComplete="current-password"
                  autoFocus
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  disabled={submitting || status !== "authenticated"}
                  data-testid="local-reauthentication-password"
                />
              </div>
            </label>
            {error ? (
              <p className="text-sm text-destructive" role="alert">
                {error}
              </p>
            ) : null}
            <Button
              type="submit"
              className="w-full"
              disabled={submitting || status !== "authenticated" || password.length === 0}
              data-testid="local-reauthentication-submit"
            >
              {submitting ? "Confirming…" : "Confirm and return"}
            </Button>
            <p className="text-center text-xs text-muted-foreground">
              After returning, review the current state and retry the action deliberately.
            </p>
          </form>
        )}
      </section>
    </main>
  );
}
