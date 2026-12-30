import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ShieldOff, KeyRound, Lock, Fingerprint, ChevronRight, CircleDot } from "lucide-react";
import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import { useRole, type RoleId } from "@/lib/role";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { useAuth } from "@/lib/api/auth";
import { apiConfig, isApiMode, isMockMode } from "@/lib/api/config";

export const Route = createFileRoute("/login")({
  head: () => ({ meta: [{ title: "Sign in — HexDNS Airgap" }] }),
  component: LoginPage,
});

const ROLES: { id: RoleId; label: string; scope: string }[] = [
  { id: "platform-admin", label: "Platform Admin", scope: "Full cluster · all surfaces" },
  { id: "dns-admin", label: "DNS Admin", scope: "DNS · workflow · fleet · topology" },
  { id: "dns-operator", label: "DNS Operator", scope: "Operational views · limited danger" },
  { id: "auditor", label: "Auditor", scope: "Read-only audit · compliance · ops" },
  { id: "app-owner", label: "App Owner", scope: "Owned records · own requests" },
];

function LoginPage() {
  const navigate = useNavigate();
  const { role: ctxRole, setRole: setCtxRole } = useRole();
  const { login } = useAuth();
  const [user, setUser] = useState("");
  const [pw, setPw] = useState("");
  const [role, setRole] = useState<RoleId>(ctxRole);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hydrated, setHydrated] = useState(false);
  const [authMode, setAuthMode] = useState<"local" | "oidc">("local");

  useEffect(() => {
    setHydrated(true);
    if (isApiMode()) {
      void apiRequest<unknown>("/api/v1/auth/config")
        .then((value) => {
          if (
            value &&
            typeof value === "object" &&
            !Array.isArray(value) &&
            (value as { mode?: unknown }).mode === "oidc"
          ) {
            setAuthMode("oidc");
          }
        })
        .catch(() => {
          // Local recovery login remains available when mode discovery is unavailable.
        });
    }
  }, []);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hydrated) return;
    setSubmitting(true);
    setError(null);
    try {
      if (isMockMode()) {
        setCtxRole(role);
      }
      await login(user, pw);
      await navigate({ to: "/overview" });
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="relative grid min-h-dvh grid-cols-1 overflow-hidden lg:grid-cols-[1.05fr_1fr]"
      style={{
        background:
          "radial-gradient(1200px 700px at -10% -10%, rgba(153,95,47,0.22), transparent 60%)," +
          "radial-gradient(900px 600px at 110% 110%, rgba(151,143,102,0.20), transparent 60%)," +
          "linear-gradient(180deg, var(--sand-100), var(--paper-2))",
      }}
    >
      {/* ===================== LEFT — identity + topology artwork ===================== */}
      <aside
        className="relative hidden flex-col justify-between overflow-hidden p-10 text-[color:var(--parchment)] lg:flex xl:p-14"
        style={{
          background:
            "linear-gradient(160deg, var(--espresso-900) 0%, var(--espresso-800) 45%, #4A2010 100%)",
          borderRight: "1px solid rgba(228,214,169,0.10)",
        }}
      >
        {/* atmospheric layers */}
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 opacity-[0.55]"
          style={{
            background:
              "radial-gradient(600px 320px at 18% 22%, rgba(214,154,101,0.32), transparent 60%)," +
              "radial-gradient(700px 420px at 82% 78%, rgba(151,143,102,0.22), transparent 60%)",
          }}
        />
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 opacity-[0.06] mix-blend-overlay"
          style={{
            backgroundImage:
              "repeating-linear-gradient(0deg, rgba(228,214,169,0.9) 0 1px, transparent 1px 64px)," +
              "repeating-linear-gradient(90deg, rgba(228,214,169,0.9) 0 1px, transparent 1px 64px)",
          }}
        />

        {/* brand lockup */}
        <div className="relative z-10 flex items-center gap-3">
          <div
            className="flex h-11 w-11 items-center justify-center rounded-xl text-[#FFF7E8]"
            style={{
              background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))",
              boxShadow:
                "inset 0 1px 0 rgba(255,248,232,0.30), 0 8px 24px -10px rgba(153,95,47,0.85), 0 0 0 1px rgba(214,154,101,0.35)",
            }}
          >
            <ShieldOff className="h-5 w-5" />
          </div>
          <div className="leading-tight">
            <div className="text-[15px] font-semibold tracking-tight text-[#FFF7E8]">
              HexDNS
              <span className="ml-1.5 text-[color:var(--copper-300)]">Airgap</span>
            </div>
            <div
              data-testid="login-brand-product-version"
              className="font-mono text-[10px] uppercase tracking-[0.22em] text-[color:var(--olive-200)]/70"
            >
              v{apiConfig.appVersion} · offline channel
            </div>
          </div>
        </div>

        {/* topology artwork */}
        <div className="relative z-10 my-8 flex-1">
          <TopologyArt />
        </div>

        {/* tagline + chips */}
        <div className="relative z-10 space-y-5">
          <h1 className="max-w-md text-[28px] font-semibold leading-[1.15] tracking-tight text-[#FFF7E8] xl:text-[32px]">
            Private DNS control plane for
            <span className="block text-[color:var(--copper-300)]">air-gapped infrastructure.</span>
          </h1>
          <p className="max-w-md text-[13.5px] leading-relaxed text-[color:var(--olive-200)]/80">
            Authoritative, recursive and edge DNS operated entirely from your perimeter.
            Cryptographically verified offline updates, quorum-based change control, full audit
            trail. No outbound network. No public dependencies.
          </p>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {[
              "PowerDNS Auth 4.9.1",
              "Unbound 1.20.0",
              "dnsdist 1.9.5",
              "TSIG · DNSSEC validation",
            ].map((s) => (
              <span
                key={s}
                className="rounded-md border border-[rgba(228,214,169,0.18)] bg-[rgba(228,214,169,0.06)] px-2 py-1 font-mono text-[10.5px] text-[color:var(--olive-200)]/80"
              >
                {s}
              </span>
            ))}
          </div>
          <div className="pt-3 font-mono text-[10.5px] text-[color:var(--olive-200)]/50">
            © 2026 HexDNS · signed offline channel
          </div>
        </div>
      </aside>

      {/* ===================== RIGHT — glass auth card ===================== */}
      <section className="relative flex items-center justify-center p-5 sm:p-8">
        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.42, ease: [0.22, 0.61, 0.36, 1] }}
          className="relative w-full max-w-[440px]"
        >
          {/* copper halo */}
          <div
            aria-hidden
            className="pointer-events-none absolute -inset-6 -z-10 rounded-[32px] blur-2xl"
            style={{
              background:
                "radial-gradient(60% 50% at 50% 30%, rgba(153,95,47,0.28), transparent 70%)",
            }}
          />

          <div
            className="relative overflow-hidden rounded-[26px] border p-7 sm:p-8"
            style={{
              background: "linear-gradient(180deg, rgba(255,248,232,0.78), rgba(247,239,216,0.62))",
              borderColor: "var(--glass-border)",
              boxShadow:
                "inset 0 1px 0 var(--glass-inner-hi), 0 30px 80px -40px rgba(98,43,20,0.45), 0 0 0 1px rgba(214,154,101,0.18)",
              backdropFilter: "blur(20px) saturate(140%)",
            }}
          >
            {/* specular sheen */}
            <div
              aria-hidden
              className="pointer-events-none absolute -top-1/2 left-0 right-0 h-1/2"
              style={{
                background: "linear-gradient(180deg, rgba(255,248,232,0.55), transparent 80%)",
                transform: "skewY(-6deg)",
              }}
            />

            <div className="relative flex items-center justify-between">
              <div className="inline-flex items-center gap-2 rounded-full border border-[color:var(--border-warm)] bg-[rgba(228,214,169,0.35)] px-2.5 py-1 text-[10.5px] font-medium text-[color:var(--espresso-900)]">
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    background: "var(--copper-600)",
                    boxShadow: "0 0 8px var(--copper-300)",
                  }}
                />
                Air-gapped · {isApiMode() ? "Manager API auth" : "role perspective"}
              </div>
              <span
                data-testid="login-card-product-version"
                className="font-mono text-[10px] text-[color:var(--olive-700)]"
              >
                v{apiConfig.appVersion}
              </span>
            </div>

            <div className="relative mt-5">
              <h2 className="text-[22px] font-semibold tracking-tight text-[color:var(--espresso-900)]">
                Sign in to the console
              </h2>
              <p className="mt-1.5 text-[13px] text-[color:var(--olive-700)]">
                {isApiMode()
                  ? authMode === "oidc"
                    ? "Use Keycloak, or the audited local recovery path when authorized."
                    : "Use your Manager credentials for this air-gapped deployment."
                  : "Select a role perspective for the console."}
              </p>
            </div>

            <form
              className="relative mt-6 space-y-4"
              onSubmit={onSubmit}
              data-testid="login-form"
              data-hydrated={hydrated ? "true" : "false"}
            >
              {isApiMode() && authMode === "oidc" && (
                <>
                  <Button
                    type="button"
                    data-testid="keycloak-login"
                    onClick={() => window.location.assign("/api/v1/auth/oidc/login")}
                    className="h-11 w-full text-[13px] font-semibold"
                  >
                    <KeyRound className="h-4 w-4" /> Sign in with Keycloak
                  </Button>
                  <div className="flex items-center gap-3 py-1 text-[10px] uppercase tracking-[0.18em] text-[color:var(--olive-700)]">
                    <span className="h-px flex-1 bg-[color:var(--border-warm)]" />
                    Local recovery
                    <span className="h-px flex-1 bg-[color:var(--border-warm)]" />
                  </div>
                </>
              )}
              <Field
                label="Username"
                icon={<Fingerprint className="h-3.5 w-3.5" />}
                input={
                  <Input
                    data-testid="login-username"
                    value={user}
                    onChange={(e) => setUser(e.target.value)}
                    autoComplete="username"
                    className="h-11 bg-[var(--paper)] font-mono text-[13px] text-[color:var(--espresso-900)]"
                  />
                }
              />
              <Field
                label="Password"
                icon={<Lock className="h-3.5 w-3.5" />}
                trailing={
                  <button
                    type="button"
                    className="text-[11px] font-medium text-[color:var(--copper-600)] hover:text-[color:var(--espresso-800)]"
                  >
                    Recover access
                  </button>
                }
                input={
                  <Input
                    data-testid="login-password"
                    type="password"
                    value={pw}
                    onChange={(e) => setPw(e.target.value)}
                    placeholder={isApiMode() ? "Enter Manager password" : "Enter password"}
                    autoComplete="current-password"
                    className="h-11 bg-[var(--paper)] font-mono text-[13px] text-[color:var(--espresso-900)]"
                  />
                }
              />

              {/* Role selector for walkthrough mode. */}
              {isMockMode() && (
                <div
                  className="rounded-xl border border-dashed border-[color:var(--border-warm)] bg-[rgba(228,214,169,0.22)] p-3"
                  data-testid="mock-role-selector"
                >
                  <div className="mb-2 flex items-center justify-between">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-[color:var(--espresso-800)]">
                      Role perspective
                    </span>
                    <span className="rounded-full border border-[color:var(--border-warm)] bg-[var(--paper)] px-1.5 py-0.5 font-mono text-[9.5px] uppercase tracking-wider text-[color:var(--olive-700)]">
                      guided walkthrough
                    </span>
                  </div>
                  <div className="grid gap-1">
                    {ROLES.map((r) => {
                      const active = role === r.id;
                      return (
                        <button
                          type="button"
                          data-testid={`mock-role-${r.id}`}
                          key={r.id}
                          onClick={() => setRole(r.id)}
                          className="group flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-left transition"
                          style={{
                            borderColor: active ? "rgba(214,154,101,0.55)" : "transparent",
                            background: active
                              ? "linear-gradient(180deg, rgba(255,248,232,0.85), rgba(241,227,190,0.65))"
                              : "transparent",
                            boxShadow: active
                              ? "inset 0 1px 0 rgba(255,248,232,0.7), 0 0 0 1px rgba(214,154,101,0.22)"
                              : "none",
                          }}
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <CircleDot
                              className={`h-3 w-3 shrink-0 ${active ? "text-[color:var(--copper-600)]" : "text-[color:var(--olive-700)]/50"}`}
                            />
                            <div className="min-w-0">
                              <div className="text-[12px] font-medium text-[color:var(--espresso-900)]">
                                {r.label}
                              </div>
                              <div className="truncate text-[10.5px] text-[color:var(--olive-700)]">
                                {r.scope}
                              </div>
                            </div>
                          </div>
                          <ChevronRight
                            className={`h-3.5 w-3.5 shrink-0 transition ${active ? "translate-x-0.5 text-[color:var(--copper-600)]" : "text-transparent"}`}
                          />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {error && (
                <div className="rounded-xl border border-destructive/25 bg-destructive/10 px-3 py-2 text-[12px] text-destructive">
                  {error}
                </div>
              )}

              <Button
                type="submit"
                data-testid="login-submit"
                disabled={submitting || !hydrated}
                className="h-11 w-full text-[13px] font-semibold"
                style={{
                  background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))",
                  color: "#FFF7E8",
                  boxShadow:
                    "inset 0 1px 0 rgba(255,248,232,0.28), 0 10px 24px -12px rgba(153,95,47,0.75), 0 0 0 1px rgba(214,154,101,0.35)",
                }}
              >
                {submitting ? "Authenticating…" : "Sign in securely"}
              </Button>

              <Button
                type="button"
                variant="outline"
                className="h-11 w-full bg-[var(--paper)] text-[13px] font-medium text-[color:var(--espresso-900)]"
              >
                <KeyRound className="h-4 w-4" /> Use management certificate
              </Button>
            </form>

            <div className="relative mt-5 flex items-center justify-between border-t border-[color:var(--border-warm)] pt-4 text-[11px] text-[color:var(--olive-700)]">
              <span>Need access? Contact your platform administrator.</span>
              <span className="font-mono text-[10px]">DC1 · production</span>
            </div>
          </div>

          {/* tiny security caption */}
          <p className="mt-4 text-center text-[11px] text-[color:var(--olive-700)]">
            Sessions are bound to this perimeter. No telemetry leaves the cluster.
          </p>
        </motion.div>
      </section>
    </div>
  );
}

function Field({
  label,
  icon,
  input,
  trailing,
}: {
  label: string;
  icon: React.ReactNode;
  input: React.ReactNode;
  trailing?: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <label className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-[color:var(--espresso-800)]">
          <span className="text-[color:var(--copper-600)]">{icon}</span>
          {label}
        </label>
        {trailing}
      </div>
      {input}
    </div>
  );
}

/* ============== Air-gapped DNS topology — abstract artwork ============== */
function TopologyArt() {
  // Two datacenters with hidden primary, secondaries, resolver + edge pools.
  // Pure SVG, no external assets. Calm pulses, TSIG-secured arrows.
  return (
    <div
      className="relative h-full min-h-[280px] w-full overflow-hidden rounded-2xl border"
      style={{
        borderColor: "rgba(228,214,169,0.14)",
        background: "linear-gradient(180deg, rgba(228,214,169,0.04), rgba(98,43,20,0.20))",
        boxShadow: "inset 0 1px 0 rgba(228,214,169,0.10)",
      }}
    >
      <svg viewBox="0 0 600 360" className="absolute inset-0 h-full w-full">
        <defs>
          <linearGradient id="copperLine" x1="0" x2="1">
            <stop offset="0%" stopColor="#D69A65" stopOpacity="0.0" />
            <stop offset="50%" stopColor="#D69A65" stopOpacity="0.75" />
            <stop offset="100%" stopColor="#D69A65" stopOpacity="0.0" />
          </linearGradient>
          <radialGradient id="nodeGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#D69A65" stopOpacity="0.65" />
            <stop offset="100%" stopColor="#D69A65" stopOpacity="0" />
          </radialGradient>
          <filter id="soft" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="0.6" />
          </filter>
        </defs>

        {/* faint perimeter ring = airgap boundary */}
        <rect
          x="14"
          y="14"
          width="572"
          height="332"
          rx="20"
          fill="none"
          stroke="rgba(228,214,169,0.16)"
          strokeDasharray="3 6"
        />
        <text
          x="26"
          y="32"
          fontFamily="IBM Plex Mono, monospace"
          fontSize="9"
          fill="rgba(228,214,169,0.55)"
        >
          AIRGAP PERIMETER · external recursion blocked
        </text>

        {/* DC labels */}
        <text x="80" y="62" fontFamily="IBM Plex Mono, monospace" fontSize="10" fill="#D69A65">
          DC1
        </text>
        <text x="500" y="62" fontFamily="IBM Plex Mono, monospace" fontSize="10" fill="#D69A65">
          DC2
        </text>

        {/* Hidden primary (center top) */}
        <g transform="translate(285,70)">
          <circle r="22" fill="url(#nodeGlow)" />
          <circle r="11" fill="#3A1A0F" stroke="#D69A65" strokeWidth="1.2" />
          <circle r="3" fill="#D69A65">
            <animate attributeName="opacity" values="1;0.3;1" dur="2.6s" repeatCount="indefinite" />
          </circle>
        </g>
        <text
          x="300"
          y="58"
          fontFamily="IBM Plex Mono, monospace"
          fontSize="9"
          fill="rgba(228,214,169,0.75)"
        >
          hidden primary
        </text>

        {/* Secondaries */}
        {[
          { x: 120, y: 160, label: "auth-2a" },
          { x: 220, y: 200, label: "auth-2b" },
          { x: 380, y: 200, label: "auth-2c" },
          { x: 480, y: 160, label: "auth-2d" },
        ].map((n) => (
          <g key={n.label}>
            <line x1="295" y1="80" x2={n.x} y2={n.y} stroke="url(#copperLine)" strokeWidth="1.2" />
            <g transform={`translate(${n.x},${n.y})`}>
              <circle r="14" fill="rgba(151,143,102,0.18)" />
              <circle r="7" fill="#3A1A0F" stroke="#978F66" strokeWidth="1" />
            </g>
            <text
              x={n.x + 12}
              y={n.y + 4}
              fontFamily="IBM Plex Mono, monospace"
              fontSize="8.5"
              fill="rgba(228,214,169,0.6)"
            >
              {n.label}
            </text>
          </g>
        ))}

        {/* TSIG label on a transfer arrow */}
        <text x="180" y="138" fontFamily="IBM Plex Mono, monospace" fontSize="8" fill="#D69A65">
          AXFR · TSIG-secured
        </text>
        <text x="360" y="138" fontFamily="IBM Plex Mono, monospace" fontSize="8" fill="#D69A65">
          IXFR · in-sync
        </text>

        {/* Resolver pool */}
        <g>
          <rect
            x="120"
            y="248"
            width="160"
            height="62"
            rx="10"
            fill="rgba(98,43,20,0.45)"
            stroke="rgba(214,154,101,0.30)"
          />
          <text
            x="132"
            y="266"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="9"
            fill="rgba(228,214,169,0.75)"
          >
            resolver pool · unbound
          </text>
          {[0, 1, 2, 3].map((i) => (
            <circle
              key={i}
              cx={140 + i * 36}
              cy={290}
              r="6"
              fill="#3A1A0F"
              stroke="#978F66"
              strokeWidth="1"
            />
          ))}
        </g>

        {/* Edge pool (dnsdist) */}
        <g>
          <rect
            x="320"
            y="248"
            width="160"
            height="62"
            rx="10"
            fill="rgba(98,43,20,0.45)"
            stroke="rgba(214,154,101,0.30)"
          />
          <text
            x="332"
            y="266"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="9"
            fill="rgba(228,214,169,0.75)"
          >
            edge pool · dnsdist
          </text>
          {[0, 1, 2, 3].map((i) => (
            <circle
              key={i}
              cx={340 + i * 36}
              cy={290}
              r="6"
              fill="#3A1A0F"
              stroke="#D69A65"
              strokeWidth="1"
            />
          ))}
        </g>

        {/* connecting calm lines */}
        <path
          d="M200,214 C200,240 200,240 200,248"
          stroke="rgba(151,143,102,0.45)"
          fill="none"
          strokeWidth="1"
        />
        <path
          d="M400,214 C400,240 400,240 400,248"
          stroke="rgba(151,143,102,0.45)"
          fill="none"
          strokeWidth="1"
        />

        {/* corner runtime chip */}
        <g transform="translate(420,326)">
          <rect
            width="160"
            height="14"
            rx="4"
            fill="rgba(228,214,169,0.06)"
            stroke="rgba(228,214,169,0.12)"
          />
          <text
            x="8"
            y="10"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="8"
            fill="rgba(228,214,169,0.6)"
          >
            SOA serials match · lag &lt; 1s
          </text>
        </g>
      </svg>
    </div>
  );
}
