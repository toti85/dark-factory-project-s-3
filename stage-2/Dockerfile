# Build stage: compiles and tests the service (network is available here).
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY testdata ./testdata
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
RUN go vet ./... && go test ./... && go build -trimpath -ldflags="-s -w" -o /exposure .

# Run stage: a static binary; state lives in /data inside the container.
FROM alpine:3.20
RUN mkdir -p /data
COPY --from=build /exposure /usr/local/bin/exposure
ENV DATA_DIR=/data PORT=8080
EXPOSE 8080
CMD ["/usr/local/bin/exposure"]
