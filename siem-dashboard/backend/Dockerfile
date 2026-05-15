# ─── Stage 1: dependencies ────────────────────────────────────────────────────
FROM node:20-alpine AS deps

WORKDIR /app

# Copy manifests only — layer-cached unless deps change
COPY package.json package-lock.json* ./

# Install production dependencies only
RUN npm ci --omit=dev --ignore-scripts

# ─── Stage 2: production image ────────────────────────────────────────────────
FROM node:20-alpine AS runner

# Security: run as non-root
RUN addgroup -S siem && adduser -S siem -G siem

WORKDIR /app

# Copy installed modules from deps stage
COPY --from=deps /app/node_modules ./node_modules

# Copy application source
COPY . .

# Remove dev/test files that shouldn't be in the image
RUN rm -f .env.example .env.production

# Set ownership
RUN chown -R siem:siem /app

USER siem

# Expose API port
EXPOSE 3001

# Health check — hits the /api/health endpoint
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD wget -qO- http://localhost:3001/api/health || exit 1

# Production start command
CMD ["node", "--max-old-space-size=512", "server.js"]
