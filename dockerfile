FROM golang:1.27.5-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -o app ./cmd/main/main.go


FROM alpine:latest

WORKDIR /app

COPY --from=builder /app/app .

ENV NORRY_DATA_DIR=/var/lib/norry

RUN mkdir -p /var/lib/norry

VOLUME ["/var/lib/norry"]

EXPOSE 8443

CMD ["./app"]
