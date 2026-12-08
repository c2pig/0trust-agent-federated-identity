# Stage 1: Build TypeScript server bundle
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --no-audit --no-fund

COPY tsconfig.server.json ./
COPY server ./server
COPY services ./services
COPY functions ./functions
COPY src ./src
RUN npm run build:server

# Stage 2: Minimal production runtime (non-root)
FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8080

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --omit=dev --no-audit --no-fund && \
    npm cache clean --force

COPY --from=builder --chown=node:node /app/dist-server ./dist-server

USER node
EXPOSE 8080

CMD ["node", "dist-server/index.mjs"]
