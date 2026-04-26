FROM golang:1.23-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go env -w GONOSUMDB=* && go env -w GOFLAGS=-mod=mod
RUN go mod download
COPY *.go ./
RUN go build -o /app/detector .

FROM alpine:latest
RUN apk add --no-cache iptables
WORKDIR /app
COPY --from=builder /app/detector /app/detector
CMD ["/app/detector"]
