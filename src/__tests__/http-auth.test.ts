import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { startHttpServer } from '../http.js';

const secret = 'cork-http-test-signing-key-123456789';
let server: Server | undefined;

beforeEach(() => {
  vi.stubEnv('MCP_HTTP_PORT', '0');
  vi.stubEnv('MCP_HTTP_HOST', '127.0.0.1');
  vi.stubEnv('MCP_ALLOW_INSECURE_DEV', undefined);
  vi.stubEnv('CONDUIT_S2S_SECRET', secret);
  vi.stubEnv('AUTH_MODE', undefined);
});

afterEach(async () => {
  vi.unstubAllEnvs();
  if (server) {
    const listener = server;
    server = undefined;
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});

async function listen() {
  server = await startHttpServer();
  const { address, port } = server.address() as AddressInfo;
  expect(address).toBe('127.0.0.1');
  return `http://127.0.0.1:${port}`;
}

function ping(url: string, key?: string) {
  const headers = new Headers({
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  });
  if (key) {
    const message = `t=${Math.floor(Date.now() / 1000)}`;
    const signature = createHmac('sha256', key).update(message).digest('hex');
    headers.set('X-Gateway-S2S', `${message},v1=${signature}`);
  }
  return fetch(`${url}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  });
}

describe('HTTP authentication', () => {
  it.each([undefined, '', '   '])('rejects a missing or blank secret (%s)', async (value) => {
    vi.stubEnv('CONDUIT_S2S_SECRET', value);
    await expect(listen()).rejects.toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([undefined, '1'])('rejects placeholders with dev flag %s', async (flag) => {
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', flag);
    vi.stubEnv('CONDUIT_S2S_SECRET', ' ChangeMe ');
    await expect(listen()).rejects.toThrow(/^CONDUIT_S2S_SECRET is a known placeholder\.$/);
  });

  it.each([undefined, '1'])('rejects a trimmed 31-character secret with dev flag %s', async (flag) => {
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', flag);
    vi.stubEnv('CONDUIT_S2S_SECRET', ` ${'x'.repeat(31)} `);
    await expect(listen()).rejects.toThrow(/^CONDUIT_S2S_SECRET must be at least 32 characters after trimming\.$/);
  });

  it('starts and verifies signatures with a 32-character secret', async () => {
    const key = 'x'.repeat(32);
    vi.stubEnv('CONDUIT_S2S_SECRET', key);
    expect((await ping(await listen(), key)).status).toBe(200);
  });

  it('rejects unknown AUTH_MODE even in local development', async () => {
    vi.stubEnv('AUTH_MODE', 'gatewy');
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', '1');
    vi.stubEnv('CONDUIT_S2S_SECRET', '');
    await expect(listen()).rejects.toThrow(/Invalid AUTH_MODE.*env.*gateway/);
  });

  it('allows unsigned requests only on loopback in local development', async () => {
    vi.stubEnv('AUTH_MODE', '');
    vi.stubEnv('MCP_HTTP_HOST', undefined);
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', '1');
    vi.stubEnv('CONDUIT_S2S_SECRET', '');
    expect((await ping(await listen())).status).toBe(200);
  });

  it('rejects a public bind without a secret', async () => {
    vi.stubEnv('MCP_HTTP_HOST', '0.0.0.0');
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', '1');
    vi.stubEnv('CONDUIT_S2S_SECRET', '');
    await expect(listen()).rejects.toThrow(/loopback/);
  });

  it.each([undefined, '1'])('requires a valid signature with dev flag %s', async (flag) => {
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', flag);
    const url = await listen();
    expect((await fetch(`${url}/health`)).status).toBe(200);
    expect((await ping(url)).status).toBe(401);
    expect((await ping(url, 'different-key-for-http-test-signing')).status).toBe(401);
    const response = await ping(url, secret);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ jsonrpc: '2.0', id: 1, result: {} });
  });
});
