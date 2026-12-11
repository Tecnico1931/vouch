import { serve } from '@hono/node-server';
import app from './index.js';

const PORT = Number(process.env.VOUCH_BRIDGE_PORT ?? 4200);
const HOST = process.env.VOUCH_BRIDGE_HOST ?? '127.0.0.1';

serve({ fetch: app.fetch, port: PORT, hostname: HOST }, () => {
  console.log(`Personal Vouch Bridge running on http://localhost:${PORT}`);
  console.log(`  Remote Streamable HTTP MCP: http://localhost:${PORT}/mcp`);
  console.log(`  Direct Vouch Inbound:       http://localhost:${PORT}/vouch/message`);
  console.log(`  A2A JSON-RPC Inbound:       http://localhost:${PORT}/a2a`);
});
