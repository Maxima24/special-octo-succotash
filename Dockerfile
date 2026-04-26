from golang:1.22-alpine  AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
RUN go build -o detector .

FROM alpine:latest
RUN apk add --no-cache iptables
WORKDIR /app
COPY --from=builder /app/detector .
COPY config.yaml .
CMD["./detector"]