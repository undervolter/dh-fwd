FROM golang:1.25-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/dh-fwd \
    .

FROM alpine:3.22

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 dhfwd \
    && adduser -S -D -H -u 10001 -G dhfwd dhfwd \
    && mkdir -p /data \
    && chown dhfwd:dhfwd /data

COPY --from=builder /out/dh-fwd /usr/local/bin/dh-fwd

USER dhfwd
WORKDIR /data

ENTRYPOINT ["/usr/local/bin/dh-fwd"]
