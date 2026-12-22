# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/pass-sync ./cmd/pass-sync \
    && mkdir -p /out/data /out/backups \
    && chmod 0700 /out/data /out/backups \
    && chown 65532:65532 /out/data /out/backups

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/pass-sync /pass-sync
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --from=builder --chown=65532:65532 /out/backups /backups

USER 65532:65532
EXPOSE 8088

ENV PASS_SYNC_DB=/data/pass-sync.db \
    PASS_SYNC_LISTEN=0.0.0.0:8088

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/pass-sync", "healthcheck"]

ENTRYPOINT ["/pass-sync"]
CMD ["serve"]
