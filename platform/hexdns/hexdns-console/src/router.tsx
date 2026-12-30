import { QueryClient } from "@tanstack/react-query";
import { createRouter } from "@tanstack/react-router";
import { createIsomorphicFn } from "@tanstack/react-start";
import { INTERNAL_CSP_NONCE_HEADER, normalizeCspNonce } from "../csp-nonce.mjs";
import { routeTree } from "./routeTree.gen";

const getServerCspNonce = createIsomorphicFn()
  .client(() => undefined)
  .server(async (): Promise<string | undefined> => {
    const { getRequestHeader } = await import("@tanstack/react-start/server");
    return normalizeCspNonce(getRequestHeader(INTERNAL_CSP_NONCE_HEADER));
  });

export const getRouter = async () => {
  const queryClient = new QueryClient();
  const nonce = await getServerCspNonce();

  const router = createRouter({
    routeTree,
    context: { queryClient },
    scrollRestoration: true,
    defaultPreloadStaleTime: 0,
    ...(nonce ? { ssr: { nonce } } : {}),
  });

  return router;
};
