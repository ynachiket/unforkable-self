# The Unforkable Self — Node 24 slim, no dev dependencies.
FROM node:24-slim

WORKDIR /app

# Install production dependencies first (cached layer).
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy only what the server needs to run.
COPY src ./src
COPY public ./public
COPY docs ./docs

# SQLite lives in /app/data. Mount a volume there in production so
# passports and receipts survive container restarts; otherwise the
# four seeded personas are re-created with fresh keys on each start.
RUN mkdir -p /app/data && chown -R node:node /app
VOLUME ["/app/data"]

# Production defaults. DEMO_SIGNING is OFF unless explicitly set to 1 —
# never set it to 1 in production. RATE_LIMIT_MAX is the per-IP,
# per-minute limit on /api/verify and /api/receipts.
# The issuer key is NOT baked in: provide ISSUER_PRIVATE_KEY or mount a
# PEM and set ISSUER_KEY_PATH at run time. With NODE_ENV=production the
# server refuses to start without one (demo SQLite custody is refused).
ENV NODE_ENV=production \
    PORT=3000 \
    DEMO_SIGNING=0 \
    RATE_LIMIT_MAX=60 \
    DB_PATH=/app/data/unforkable.db

USER node
EXPOSE 3000
CMD ["node", "src/server.js"]
