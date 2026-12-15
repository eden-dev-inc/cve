FROM docker.io/library/node:24.24.0-bookworm-slim@sha256:987aaf3d2df4ec9686fff519d7a4f88b30843b1eed8576c14a045db49fcced96
WORKDIR /opt/study
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --omit=dev --no-fund --no-audit --no-update-notifier
USER node
CMD ["node", "-p", "require('./node_modules/@strapi/strapi/package.json').version"]
