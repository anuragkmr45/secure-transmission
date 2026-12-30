import { ShieldOff } from "lucide-react";
import { Link } from "@tanstack/react-router";
import { useRole, ROLE_LABEL } from "@/lib/role";

export function ForbiddenPanel({ pathname }: { pathname: string }) {
  const { role } = useRole();
  return (
    <div className="mx-auto max-w-xl">
      <div
        data-testid="forbidden-panel"
        className="relative overflow-hidden rounded-[24px] border p-7"
        style={{
          background: "linear-gradient(180deg, rgba(255,248,232,0.78), rgba(247,239,216,0.62))",
          borderColor: "var(--glass-border)",
          boxShadow: "inset 0 1px 0 var(--glass-inner-hi), 0 24px 60px -40px rgba(98,43,20,0.40)",
          backdropFilter: "blur(20px) saturate(140%)",
        }}
      >
        <div className="flex items-center gap-3">
          <div
            className="flex h-10 w-10 items-center justify-center rounded-xl text-[#FFF7E8]"
            style={{ background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))" }}
          >
            <ShieldOff className="h-5 w-5" />
          </div>
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-[0.18em] text-[color:var(--olive-700)]">
              403 · restricted
            </div>
            <h2 className="text-[18px] font-semibold tracking-tight text-[color:var(--espresso-900)]">
              Your role can't access this surface
            </h2>
          </div>
        </div>
        <dl className="mt-5 grid grid-cols-[110px_1fr] gap-y-2 text-[13px]">
          <dt className="text-[color:var(--olive-700)]">Signed in as</dt>
          <dd className="font-medium text-[color:var(--espresso-900)]">{ROLE_LABEL[role]}</dd>
          <dt className="text-[color:var(--olive-700)]">Requested</dt>
          <dd className="font-mono text-[12px] text-[color:var(--espresso-900)]">{pathname}</dd>
          <dt className="text-[color:var(--olive-700)]">Reason</dt>
          <dd className="text-[color:var(--espresso-900)]">
            This page is outside your role's allowed surfaces. Ask a Platform Admin to grant access,
            or switch roles from <span className="font-mono">/login</span>.
          </dd>
        </dl>
        <div className="mt-6 flex gap-2">
          <Link
            to="/overview"
            className="inline-flex h-9 items-center rounded-lg px-3.5 text-[12.5px] font-semibold text-[#FFF7E8]"
            style={{
              background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))",
              boxShadow:
                "inset 0 1px 0 rgba(255,248,232,0.28), 0 8px 18px -10px rgba(153,95,47,0.65)",
            }}
          >
            Return to overview
          </Link>
          <Link
            to="/login"
            className="inline-flex h-9 items-center rounded-lg border border-[color:var(--border-warm)] bg-[var(--paper)] px-3.5 text-[12.5px] font-medium text-[color:var(--espresso-900)]"
          >
            Switch role
          </Link>
        </div>
      </div>
    </div>
  );
}
