import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// Official MCP SDK example connecting to the local c-remote stdio proxy.
// Download c-remote-mcp.zip from https://c-remote.com/downloads/c-remote-mcp.zip
const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['C:/c-remote-mcp/mcp-proxy/c-remote-mcp.mjs', 'run'],
});

const client = new Client({ name: 'my-admin-agent', version: '1.0.0' });
await client.connect(transport);

const devices = await client.callTool({ name: 'list_devices', arguments: {} });
console.log('Authorized devices:', devices.content);

const snapshot = await client.callTool({
  name: 'system_snapshot',
  arguments: { deviceId: 'DOM' },
});
console.log('System snapshot:', snapshot.content);

await client.close();
