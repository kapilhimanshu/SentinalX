# Multi-stage production Dockerfile for Hostinger VPS / Docker Hosting
FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000

# Create non-root security user
RUN addgroup -S sentinalx && adduser -S sentinalx -G sentinalx

COPY --from=builder /app/package*.json ./
RUN npm ci --omit=dev
COPY --from=builder /app/server ./server
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/endpoint-agent ./endpoint-agent

RUN mkdir -p /app/data && chown -R sentinalx:sentinalx /app
USER sentinalx

EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1

CMD ["node", "server/index.js"]
