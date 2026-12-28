# syntax=docker/dockerfile:1

# ─────────────────────────────────────────────────────────────────────────────
# Bal Jyoti E-Commerce — Single-Container Production Image
# Mirrors start.js / RAILWAY.md:
#   • Express API + EJS Admin Panel → internal port 5001 (not exposed)
#   • Next.js Client                → public port $PORT (default 3000)
# ─────────────────────────────────────────────────────────────────────────────

# Stage 1: Install server production dependencies
FROM node:20-alpine AS server-deps
WORKDIR /app/server
COPY server/package.json server/package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Stage 2: Build Next.js client
FROM node:20-alpine AS client-build
WORKDIR /app/client
COPY client/package.json client/package-lock.json ./
RUN npm ci --include=dev

COPY client/ ./

# Build-time public client env vars (override with --build-arg)
ARG NEXT_PUBLIC_RAZORPAY_KEY_ID=""
ARG NEXT_PUBLIC_API_URL=""
ENV NEXT_PUBLIC_RAZORPAY_KEY_ID=${NEXT_PUBLIC_RAZORPAY_KEY_ID}
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL}
ENV NEXT_TELEMETRY_DISABLED=1

RUN npm run build && npm prune --omit=dev && npm cache clean --force

# Stage 3: Final slim production runtime
FROM node:20-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV API_PORT=5001
ENV NEXT_TELEMETRY_DISABLED=1

# Root launcher & metadata
COPY --chown=node:node package.json start.js ./

# Server source + production node_modules
COPY --chown=node:node server/ ./server/
COPY --chown=node:node --from=server-deps /app/server/node_modules ./server/node_modules

# Built Next.js client + runtime node_modules
COPY --chown=node:node --from=client-build /app/client/package.json ./client/package.json
COPY --chown=node:node --from=client-build /app/client/next.config.mjs ./client/next.config.mjs
COPY --chown=node:node --from=client-build /app/client/public ./client/public
COPY --chown=node:node --from=client-build /app/client/.next ./client/.next
COPY --chown=node:node --from=client-build /app/client/node_modules ./client/node_modules

# Ensure uploads directory exists and is writable by non-root user
RUN mkdir -p /app/server/public/uploads && chown -R node:node /app/server/public/uploads

USER node

EXPOSE 3000

# Verify both Next.js (public :3000) and Express (internal :5001) respond
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "Promise.all([fetch('http://127.0.0.1:' + (process.env.PORT || 3000)), fetch('http://127.0.0.1:' + (process.env.API_PORT || 5001))]).then(r => process.exit(r.every(x => x.ok) ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "start.js"]
