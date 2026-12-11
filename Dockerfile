FROM node:22-alpine

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev

COPY mcp-proxy ./mcp-proxy
COPY README.txt ./

ENV C_REMOTE_MCP_DISABLE_UPDATE=1

ENTRYPOINT ["node", "mcp-proxy/c-remote-mcp.mjs", "run"]
