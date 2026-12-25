FROM node:26-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
# Next's image optimizer isn't used, so its native libraries are left out.
RUN npm run build \
 && rm -rf .next/standalone/node_modules/sharp .next/standalone/node_modules/@img .next/standalone/node_modules/@emnapi

FROM node:26-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0 ROOTFERRET_DATA_DIR=/data ROOTFERRET_KEY_FILE=/key/secret.key
# npm is only needed to build
RUN addgroup -S nodejs && adduser -S nextjs -G nodejs && mkdir /data /key && chown nextjs:nodejs /data /key && chmod 700 /data /key \
 && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
COPY backup.mjs ./
USER nextjs
VOLUME ["/data", "/key"]
EXPOSE 3000
LABEL org.opencontainers.image.title="RootFerret" org.opencontainers.image.licenses="PolyForm-Internal-Use-1.0.0"
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1
CMD ["node", "server.js"]
