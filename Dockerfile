FROM node:26-alpine AS builder
WORKDIR /app
COPY package*.json tsconfig.base.json ./
COPY packages ./packages
RUN npm ci && npm run build

FROM node:26-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8787
ENV QH_DB_PATH=/data/quantum-hygiene.db
COPY --from=builder /app/package*.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/core/package.json ./packages/core/
COPY --from=builder /app/packages/core/dist ./packages/core/dist
COPY --from=builder /app/packages/server/package.json ./packages/server/
COPY --from=builder /app/packages/server/dist ./packages/server/dist
COPY --from=builder /app/packages/web/dist ./packages/web/dist
VOLUME ["/data"]
EXPOSE 8787
CMD ["node", "packages/server/dist/index.js"]
