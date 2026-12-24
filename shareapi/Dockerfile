# syntax=docker/dockerfile:1
# =============================================================================
#  ghcr.io/maxkuminov/tdf-lab-share-api - the ciphertext-only file store.
#
#  Build:   docker build -t tdf-lab-share-api shareapi/
#
#  Configuration is environment only (no file, no secret): OIDC_ISSUER,
#  OIDC_AUDIENCE, OIDC_JWKS_URL (optional, derived from the issuer),
#  ALLOWED_AZP, DATA_DIR, PORT and the MAX_* quotas - see README.md.
#  Runs as uid 10001 with a read-only root filesystem; DATA_DIR (/data) is the
#  only thing it writes and must be a volume. HOME=/tmp for node's own needs.
# =============================================================================
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
LABEL org.opencontainers.image.title="tdf-lab-share-api" \
      org.opencontainers.image.description="TDF Lab share API: stores sealed .tdf files, never plaintext" \
      org.opencontainers.image.licenses="MIT"
ENV NODE_ENV=production \
    HOME=/tmp \
    PORT=3000 \
    DATA_DIR=/data
# Same as web/Dockerfile: the base is pinned by digest and Alpine ships fixes faster than it is
# rebuilt, so take them at build time (the Trivy gate fails on any fixable HIGH/CRITICAL).
RUN apk upgrade --no-cache
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
 && npm cache clean --force \
 # npm itself (and its bundled deps) is not needed at runtime; dropping it
 # removes the largest source of scanner findings in the base image.
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /root/.npm \
 # /data owned by the runtime uid: a fresh named volume copies this ownership,
 # so no out-of-band chown is needed.
 && mkdir -p /data && chown 10001:10001 /data
COPY src/ ./src/
USER 10001:10001
VOLUME ["/data"]
EXPOSE 3000
CMD ["node", "src/server.js"]
