import { useRouterState } from "@tanstack/react-router";
import { cn } from "@/lib/utils";
import {
  Cable,
  Beaker,
  FileText,
  CircleCheck,
  ClockAlert,
  History,
  CircleHelp,
  Blocks,
  type LucideIcon,
} from "lucide-react";
import { apiConfig } from "@/lib/api/config";
import {
  classifyEvidence,
  resolveRouteSource,
  type EvidenceState,
  type SourceMetadata,
  type SourceOrigin,
} from "./sourceMetadata";

const SOURCE_META: Record<SourceOrigin, { label: string; icon: LucideIcon; title: string }> = {
  api: {
    label: "API",
    icon: Cable,
    title: "Content requested from the Manager API",
  },
  mock: {
    label: "Walkthrough",
    icon: Beaker,
    title: "Content supplied by the local walkthrough fixture",
  },
  static: {
    label: "Static",
    icon: FileText,
    title: "Content embedded in the console release",
  },
};

const EVIDENCE_META: Record<
  EvidenceState,
  { label: string; icon: LucideIcon; cls: string; title: string }
> = {
  observed: {
    label: "Observed",
    icon: CircleCheck,
    cls: "border-[color:var(--success)]/30 bg-[color:var(--success)]/10 text-[color:var(--success)]",
    title: "Observation time is valid and within its declared freshness window",
  },
  stale: {
    label: "Stale",
    icon: ClockAlert,
    cls: "border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 text-[color:var(--warning)]",
    title: "Observation is older than its declared freshness window",
  },
  historical: {
    label: "Historical",
    icon: History,
    cls: "border-border bg-muted text-muted-foreground",
    title: "Historical evidence; it is not a current serving-state observation",
  },
  unverified: {
    label: "Unverified",
    icon: CircleHelp,
    cls: "border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 text-[color:var(--warning)]",
    title: "No valid observation time and freshness policy are available",
  },
  foundation: {
    label: "Foundation",
    icon: Blocks,
    cls: "border-[color:var(--indigo)]/30 bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]",
    title: "Capability or configuration evidence; activation is not implied",
  },
};

export function SourceBadge({
  metadata,
  className,
}: {
  metadata: SourceMetadata;
  className?: string;
}) {
  const source = SOURCE_META[metadata.source];
  const evidenceState = classifyEvidence(metadata);
  const evidence = EVIDENCE_META[evidenceState];
  const SourceIcon = source.icon;
  const EvidenceIcon = evidence.icon;
  return (
    <span
      title={`${source.title}. ${evidence.title}. ${metadata.detail}`}
      data-status={evidenceState}
      data-testid="source-badge"
      data-source={metadata.source}
      data-evidence={evidenceState}
      data-observed-at={metadata.observedAt}
      data-actionable={metadata.source === "api" && evidenceState === "observed"}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium",
        evidence.cls,
        className,
      )}
    >
      <SourceIcon className="h-3 w-3" aria-hidden />
      <span data-source-label>{source.label}</span>
      <span aria-hidden>·</span>
      <EvidenceIcon className="h-3 w-3" aria-hidden />
      <span data-status-label>{evidence.label}</span>
      {metadata.observedAt && (evidenceState === "observed" || evidenceState === "stale") && (
        <time className="hidden xl:inline opacity-70" dateTime={metadata.observedAt}>
          · observed {metadata.observedAt}
        </time>
      )}
      <span className="hidden xl:inline opacity-70">· {metadata.detail}</span>
    </span>
  );
}

export function CurrentRouteSourceBadge({ className }: { className?: string }) {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const metadata = resolveRouteSource(pathname, apiConfig.mode);
  return <SourceBadge metadata={metadata} className={className} />;
}
