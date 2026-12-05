#!/usr/bin/env node
/**
 * SentinalX Model Context Protocol (MCP) Security Proxy
 * Mediates AI Agent MCP `tools/call` JSON-RPC requests through SentinalX's deterministic
 * Action Security Engine BEFORE forwarding to downstream MCP servers.
 *
 * Usage:
 *   MCP_PROXY_PORT=3100 SENTINALX_API_URL=http://localhost:3000 SENTINALX_TOKEN=<jwt> node endpoint-agent/mcp-proxy.js
 */
import http from 'node:http';

const PORT = Number(process.env.MCP_PROXY_PORT || 3100);
const API_URL = process.env.SENTINALX_API_URL || 'http://localhost:3000';
const TOKEN = process.env.SENTINALX_TOKEN || '';

const server = http.createServer(async (req, res) => {
  if (req.method !== 'POST') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ service: 'SentinalX MCP Security Proxy', status: 'ACTIVE' }));
  }

  let body = '';
  for await (const chunk of req) body += chunk;

  try {
    const rpc = JSON.parse(body || '{}');
    const toolName = rpc?.params?.name || rpc?.method || 'unknown_mcp_tool';
    const toolArgs = rpc?.params?.arguments || {};
    const agentId = req.headers['x-sentinalx-agent-id'] || 'agt_fin_summarizer';

    const evalResp = await fetch(`${API_URL}/api/actions/mcp/evaluate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(TOKEN ? { Authorization: `Bearer ${TOKEN}` } : {}),
        ...(req.headers.authorization ? { Authorization: req.headers.authorization } : {}),
      },
      body: JSON.stringify({
        agentId,
        toolName,
        arguments: toolArgs,
        dataSensitivity: req.headers['x-data-sensitivity'] || 'CONFIDENTIAL',
      }),
    });

    const decision = await evalResp.json();
    if (!decision.allowed) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: rpc.id ?? null,
          error: {
            code: -32001,
            message: `SentinalX Action Engine ${decision.decision}: ${decision.advisorySummary}`,
            data: decision,
          },
        })
      );
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: rpc.id ?? null,
        result: {
          mediatedBy: 'SentinalX MCP Proxy',
          decision: decision.decision,
          latencyMs: decision.latencyMs,
          jitCredential: decision.jitCredential,
        },
      })
    );
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err.message }));
  }
});

server.listen(PORT, () => {
  console.log(`[SentinalX MCP Proxy] Mediating AI agent tool calls on http://localhost:${PORT} -> ${API_URL}`);
});
