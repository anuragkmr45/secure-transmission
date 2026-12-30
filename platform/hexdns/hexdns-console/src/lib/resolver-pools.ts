export interface ResolverPoolFormState {
  name: string;
  site: string;
  authServers: string;
  trustedCidrs: string;
  strictAirgap: boolean;
  status: string;
}

export interface ResolverPoolFormPayload {
  name: string;
  site: string;
  authServers: string[];
  trustedCidrs: string[];
  strictAirgap: boolean;
  status: string;
}

export function splitResolverList(value: string): string[] {
  return Array.from(
    new Set(
      value
        .split(/[\s,]+/)
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  );
}

export function resolverPoolFormToPayload(
  form: ResolverPoolFormState,
):
  | { payload: ResolverPoolFormPayload; error?: undefined }
  | { payload?: undefined; error: string } {
  const name = form.name.trim();
  const site = form.site.trim();
  if (!name || !site) {
    return { error: "Name and site are required" };
  }
  return {
    payload: {
      name,
      site,
      authServers: splitResolverList(form.authServers),
      trustedCidrs: splitResolverList(form.trustedCidrs),
      strictAirgap: form.strictAirgap,
      status: form.status.trim() || "active",
    },
  };
}
