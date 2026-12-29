FROM node:22-alpine

WORKDIR /app

COPY package.json README.md ./
COPY bin/ ./bin/
COPY src/ ./src/

RUN chmod +x /app/bin/mcp-shell-sandbox-guard.mjs && adduser -D -u 10001 nexusclaw
USER nexusclaw

ENV NODE_ENV=production
ENV NEXUSCLAW_WORKSPACE_ROOT=/workspace/app

ENTRYPOINT ["node", "/app/bin/mcp-shell-sandbox-guard.mjs"]
