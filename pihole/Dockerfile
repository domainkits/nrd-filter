# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nrds-dns ./cmd/nrds-dns

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 nrds && mkdir -p /data && chown nrds:nrds /data
COPY --from=builder /out/nrds-dns /usr/local/bin/nrds-dns
USER nrds
EXPOSE 5353/udp 5353/tcp 8080/tcp
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/nrds-dns"]
