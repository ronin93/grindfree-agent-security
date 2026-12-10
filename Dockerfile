# stdio MCP server for GrindFree agent-security APIs.
# The caller's Base USDC wallet is supplied at runtime via X402_PRIVATE_KEY, or a prepaid WARD_PASS.
# Never bake a key into the image.
# Base pinned by digest (node:22-alpine, multi-arch index, resolved 2026-12-10). Refresh with:
#   docker buildx imagetools inspect node:22-alpine
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498

WORKDIR /app

COPY mcp-server/package.json mcp-server/npm-shrinkwrap.json ./
RUN npm ci --omit=dev

COPY mcp-server/src ./src
COPY LICENSE README.md server.json ./

ENV NODE_ENV=production
USER node

ENTRYPOINT ["node", "src/index.js"]
