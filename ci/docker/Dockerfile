# scanx worker image, built from the scanx repository root:
#   docker build -f ci/docker/Dockerfile -t scanx-worker .
# No secrets are baked in: the worker reads them from the environment (compose env_file).
FROM node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/scanx
COPY . .
RUN npm ci && npx tsc -b
RUN useradd --system --create-home --home-dir /var/lib/scanx scanx \
 && mkdir -p /var/lib/scanx/.scanx-work \
 && chown -R scanx:scanx /var/lib/scanx
USER scanx
WORKDIR /var/lib/scanx
ENTRYPOINT ["node", "/opt/scanx/packages/cli/dist/main.js"]
CMD ["worker", "--path", "/var/lib/scanx"]
