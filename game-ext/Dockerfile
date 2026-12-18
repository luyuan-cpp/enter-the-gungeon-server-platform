FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/platform-ext ./cmd/platform-ext

FROM alpine:3.20
RUN adduser -D -u 10001 appuser && mkdir -p /app/data && chown -R appuser:appuser /app
WORKDIR /app
COPY --from=builder /out/platform-ext /app/platform-ext
USER appuser
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/app/platform-ext"]
