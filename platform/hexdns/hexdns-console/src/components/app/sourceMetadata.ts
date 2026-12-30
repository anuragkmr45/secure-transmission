import type { ApiMode } from "@/lib/api/config";

export type SourceOrigin = "api" | "mock" | "static";
export type EvidenceState = "observed" | "stale" | "historical" | "unverified" | "foundation";

export interface SourceMetadata {
  source: SourceOrigin;
  evidence: EvidenceState;
  detail: string;
  observedAt?: string;
  staleAfterMs?: number;
}

export interface EvidenceObservation {
  evidence?: EvidenceState;
  observedAt?: string;
  staleAfterMs?: number;
}

const EVIDENCE_STATES: ReadonlySet<EvidenceState> = new Set([
  "observed",
  "stale",
  "historical",
  "unverified",
  "foundation",
]);

function isEvidenceState(value: unknown): value is EvidenceState {
  return typeof value === "string" && EVIDENCE_STATES.has(value as EvidenceState);
}

const MAX_FUTURE_CLOCK_SKEW_MS = 60_000;

type RouteSource = {
  match: RegExp;
  source: Exclude<SourceOrigin, "mock">;
  evidence: Extract<EvidenceState, "historical" | "unverified" | "foundation">;
  detail: string;
};

// This map describes where the page obtains its primary content. It deliberately
// does not claim data-plane freshness: the Manager response envelope does not
// currently report an observation time or freshness policy for the underlying data.
const ROUTE_SOURCES: RouteSource[] = [
  {
    match: /^\/settings\/notices(?:\/|$)/,
    source: "api",
    evidence: "foundation",
    detail: "Manager release identity; complete installed-component evidence is not reported",
  },
  {
    match: /^\/settings(?:\/|$)/,
    source: "static",
    evidence: "foundation",
    detail: "Console configuration guidance; no Manager settings endpoint is queried",
  },
  {
    match: /^\/audit(?:\/|$)/,
    source: "api",
    evidence: "historical",
    detail: "Historical audit records returned by the Manager",
  },
  {
    match: /^\/(?:security|integrations|dnssec|secure-dns)(?:\/|$)/,
    source: "api",
    evidence: "foundation",
    detail: "Manager capability status; data-plane activation is not established by this page",
  },
  {
    match:
      /^\/(?:overview|dns-ops|zones|records\/search|resolver|workflows|requests|fleet|nodes|topology|security-compliance|backup-dr|backups|ops)(?:\/|$)/,
    source: "api",
    evidence: "unverified",
    detail:
      "Manager control-plane response; observation and serving-state freshness are not reported",
  },
];

const UNKNOWN_ROUTE: SourceMetadata = {
  source: "static",
  evidence: "unverified",
  detail: "No explicit source metadata is registered for this route",
};

export function resolveRouteSource(pathname: string, mode: ApiMode): SourceMetadata {
  const route = ROUTE_SOURCES.find((candidate) => candidate.match.test(pathname));
  if (!route) return { ...UNKNOWN_ROUTE };

  if (mode === "mock" && route.source === "api") {
    return {
      source: "mock",
      evidence: "unverified",
      detail: "Walkthrough data; no Manager request or data-plane observation is claimed",
    };
  }

  return { ...route };
}

export function classifyEvidence(
  observation: EvidenceObservation,
  nowMs = Date.now(),
): EvidenceState {
  // Metadata can cross an untyped API or fixture boundary at runtime. Treat an
  // unknown evidence label as unverified instead of allowing it to inherit the
  // timestamp path and become an actionable `observed` result.
  const evidence = observation.evidence as unknown;
  if (evidence !== undefined && !isEvidenceState(evidence)) return "unverified";
  if (evidence === "historical" || evidence === "foundation") {
    return evidence;
  }
  if (evidence === "unverified") return "unverified";

  if (
    !observation.observedAt ||
    observation.staleAfterMs == null ||
    !Number.isFinite(observation.staleAfterMs) ||
    observation.staleAfterMs <= 0 ||
    !Number.isFinite(nowMs)
  ) {
    return "unverified";
  }

  const observedAtMs = Date.parse(observation.observedAt);
  if (!Number.isFinite(observedAtMs) || observedAtMs > nowMs + MAX_FUTURE_CLOCK_SKEW_MS) {
    return "unverified";
  }

  const ageMs = Math.max(0, nowMs - observedAtMs);
  return ageMs > observation.staleAfterMs ? "stale" : "observed";
}

export function evidenceAllowsDangerousAction(
  metadata: SourceMetadata,
  nowMs = Date.now(),
): boolean {
  return metadata.source === "api" && classifyEvidence(metadata, nowMs) === "observed";
}
