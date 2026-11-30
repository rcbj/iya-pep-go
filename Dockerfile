FROM golang:1.27-bookworm AS test
WORKDIR /src
COPY . .
# The race detector runs over the whole suite, with and without the
# iyapep build tag, so the TestConcurrency tests can see a data race.
RUN go vet ./... && go test -race ./... && go test -race -tags iyapep ./...
