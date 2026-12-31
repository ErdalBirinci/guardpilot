# GuardPilot Fleet server image. Build context is the repository root:
#   docker build -f fleet/deployment/Dockerfile -t guardpilot-fleet-server .
FROM node:22-bookworm-slim AS ui
WORKDIR /src
COPY apps/fleet-console/ui/package*.json ./
RUN npm ci
COPY apps/fleet-console/ui/ ./
RUN npm run build

FROM rust:1.85-bookworm AS server
WORKDIR /src
COPY . .
RUN cargo build --release -p guardpilot-fleet-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data --shell /usr/sbin/nologin guardpilot \
    && mkdir -p /data /opt/guardpilot/console && chown -R guardpilot:guardpilot /data
COPY --from=server /src/target/release/guardpilot-fleet-server /usr/local/bin/guardpilot-fleet-server
COPY --from=ui /src/dist /opt/guardpilot/console
USER guardpilot
ENV FLEET_DATA_DIR=/data \
    FLEET_ADMIN_BIND=0.0.0.0:8443 \
    FLEET_AGENT_BIND=0.0.0.0:8444 \
    FLEET_CONSOLE_DIST=/opt/guardpilot/console
EXPOSE 8443 8444
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/guardpilot-fleet-server"]
