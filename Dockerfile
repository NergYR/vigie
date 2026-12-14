# syntax=docker/dockerfile:1
# Multi-arch, static, non-root image (~17 MB).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/vigie ./cmd/vigie \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="Vigie" \
      org.opencontainers.image.description="Real-time vulnerability watch board" \
      org.opencontainers.image.source="https://github.com/NergYR/vigie" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/vigie /vigie
COPY --from=build --chown=65532:65532 /out/data /data
ENV VIGIE_DB=/data/vigie.db
EXPOSE 8080
USER 65532:65532
VOLUME ["/data"]
ENTRYPOINT ["/vigie"]
CMD ["serve"]
