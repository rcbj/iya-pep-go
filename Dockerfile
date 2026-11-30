FROM golang:1.27-bookworm AS test
WORKDIR /src
COPY . .
RUN go test ./...
