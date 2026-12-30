import 'fastify';
import '@fastify/cookie';
import type { Principal } from './types.js';

declare module 'fastify' {
  interface FastifyRequest {
    principal: Principal | null;
  }
}
