FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
# Build, then drop devDependencies so only runtime packages reach the final image.
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
# node:22-alpine already ships a 'node' user with uid/gid 1000; reuse it.
# npm isn't needed at runtime, so remove it to shrink the attack surface.
RUN apk upgrade --no-cache && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
USER node
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node", "dist/index.js"]
