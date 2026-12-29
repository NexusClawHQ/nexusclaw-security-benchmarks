FROM node:22-alpine

WORKDIR /app

COPY package.json README.md ./
COPY bin/ ./bin/
COPY src/ ./src/

RUN chmod +x /app/bin/mcp-browser-action-guard.mjs && adduser -D -u 10001 nexusclaw
USER nexusclaw

ENV NODE_ENV=production
ENV NEXUSCLAW_ALLOWLISTED_ORIGINS=https://erp.corp.example,https://crm.corp.example,https://portal.corp.example
ENV NEXUSCLAW_TENANT_ID=tenant-east

ENTRYPOINT ["node", "/app/bin/mcp-browser-action-guard.mjs"]
