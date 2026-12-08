FROM golang:1.25-alpine AS builder

WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/identity-api ./cmd/api \
 && CGO_ENABLED=0 GOOS=linux go build -o /out/identity-worker ./cmd/worker \
 && CGO_ENABLED=0 GOOS=linux go build -o /out/iamctl ./cmd/iamctl

FROM alpine:3.21 AS worker
RUN apk add --no-cache ca-certificates && adduser -D -H appuser
WORKDIR /app
COPY --from=builder /out/identity-worker /app/identity-worker
COPY configs/ /app/configs/
USER appuser
ENTRYPOINT ["/app/identity-worker"]

FROM alpine:3.21 AS api
RUN apk add --no-cache ca-certificates && adduser -D -H appuser
WORKDIR /app
COPY --from=builder /out/identity-api /app/identity-api
COPY --from=builder /out/iamctl /usr/local/bin/iamctl
COPY configs/ /app/configs/
RUN mkdir -p /app/keys && chown -R appuser:appuser /app
USER appuser
EXPOSE 8080 8081
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/app/identity-api"]
