FROM golang:1.27 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags '-s -w' -o /dms-password-bridge ./cmd/dms-password-bridge

# CA bundle for the optional IMAP_SSL_VERIFY path; the binary itself is
# fully static.
FROM scratch

# Image metadata, injected by the build (docker build --build-arg ...).
ARG BUILD_DATE
ARG BUILD_VERSION
ARG BUILD_REVISION

LABEL \
  org.opencontainers.image.title="dms-password-bridge" \
  org.opencontainers.image.description="[docker-mailserver](https://github.com/docker-mailserver/docker-mailserver) password-change sidecar for Roundcube webmail using file accounts. Go implementation." \
  org.opencontainers.image.authors="Wu-Wu" \
  org.opencontainers.image.created="${BUILD_DATE}" \
  org.opencontainers.image.version="${BUILD_VERSION}" \
  org.opencontainers.image.ref.name="${BUILD_REVISION}" \
  org.opencontainers.image.revision="${BUILD_REVISION}" \
  org.opencontainers.image.licenses="MIT" \
  org.opencontainers.image.url="https://hub.docker.com/r/wuwux/dms-password-bridge" \
  org.opencontainers.image.source="https://github.com/Wu-Wu/dms-password-bridge" \
  org.opencontainers.image.documentation="https://github.com/Wu-Wu/dms-password-bridge#readme" \
  org.opencontainers.image.vendor="Wu-Wu"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /dms-password-bridge /dms-password-bridge

# Override with `user:` in compose if the mounted accounts volume has a
# different owner (write access to the accounts file is required).
USER 10001:10001

EXPOSE 8080

# The binary probes its own /healthz - nothing else is in the image.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD ["/dms-password-bridge", "-healthcheck"]

ENTRYPOINT ["/dms-password-bridge"]
