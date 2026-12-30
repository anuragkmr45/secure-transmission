import { createFileRoute, Link, Outlet, useRouterState } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Mono } from "@/components/app/Mono";
import { ArrowRight, Building2, Palette, Scroll } from "lucide-react";
import { isApiMode } from "@/lib/api/config";

export const Route = createFileRoute("/_app/settings")({
  head: () => ({ meta: [{ title: "Settings — HexDNS" }] }),
  component: SettingsPage,
});

function SettingsPage() {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  if (pathname !== "/settings") return <Outlet />;
  return <SettingsLanding />;
}

function SettingsLanding() {
  const apiMode = isApiMode();

  if (apiMode) {
    return (
      <>
        <PageHeader
          title="Settings"
          description="Manager capability boundary and release-attribution entry points."
        />
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="surface space-y-3 p-5 lg:col-span-2">
            <div className="text-sm font-semibold">
              Manager API does not expose product settings
            </div>
            <p className="text-sm text-muted-foreground">
              Deployment identity, internal domain, DNS VIP, approval quorum, audit shipping, update
              channel, sites, and branding are not reported or configurable through the current
              Manager contract. No values are inferred by this page.
            </p>
          </div>

          <Link
            to="/settings/notices"
            className="surface group flex items-center justify-between p-5 transition-shadow hover:shadow-md"
          >
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Scroll className="h-4 w-4" /> Open Source Notices
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                View Manager release identity. Complete installed-component and SBOM evidence is not
                reported.
              </p>
            </div>
            <ArrowRight className="h-4 w-4 text-muted-foreground transition-transform group-hover:translate-x-1" />
          </Link>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Settings"
        description="Product configuration, sites, branding, and open-source attributions."
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="surface space-y-4 p-5 lg:col-span-2">
          <div className="text-sm font-semibold">Product</div>
          <Row label="Deployment name">
            <Input defaultValue="hexdns-prod-corp" className="max-w-sm font-mono" />
          </Row>
          <Row label="Internal domain">
            <Input defaultValue="corp.internal" className="max-w-sm font-mono" />
          </Row>
          <Row label="DNS VIP">
            <Input defaultValue="10.10.0.53" className="max-w-sm font-mono" />
          </Row>
          <Row label="Quorum reviewers required">
            <Input type="number" defaultValue={2} className="max-w-[120px] font-mono" />
          </Row>
          <Row label="Audit shipping (syslog RFC5424)">
            <Switch defaultChecked />
          </Row>
          <Row label="Offline update channel">
            <span className="text-sm font-mono">stable-2026</span>
          </Row>
        </div>

        <div className="surface space-y-4 p-5">
          <div className="text-sm font-semibold">Sites</div>
          <ul className="divide-y text-sm">
            {[
              { name: "DC1", role: "primary" },
              { name: "DC2", role: "secondary" },
            ].map((s) => (
              <li key={s.name} className="flex items-center justify-between py-2">
                <div className="flex items-center gap-2">
                  <Building2 className="h-4 w-4 text-muted-foreground" />
                  <Mono>{s.name}</Mono>
                </div>
                <span className="text-xs capitalize text-muted-foreground">{s.role}</span>
              </li>
            ))}
          </ul>
          <Button variant="outline" className="w-full">
            Add site
          </Button>
        </div>

        <div className="surface space-y-3 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Palette className="h-4 w-4" /> Branding
          </div>
          <p className="text-xs text-muted-foreground">
            Customize the console with your organization mark and accent color. Used on the login
            screen and printed reports.
          </p>
          <Button variant="outline" disabled>
            Upload logo
          </Button>
        </div>

        <Link
          to="/settings/notices"
          className="surface group flex items-center justify-between p-5 transition-shadow hover:shadow-md lg:col-span-2"
        >
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Scroll className="h-4 w-4" /> Open Source Notices
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              License, version and SBOM information for every bundled component.
            </p>
          </div>
          <ArrowRight className="h-4 w-4 text-muted-foreground transition-transform group-hover:translate-x-1" />
        </Link>
      </div>
    </>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 py-2 last:border-0">
      <span className="text-sm text-muted-foreground">{label}</span>
      {children}
    </div>
  );
}
