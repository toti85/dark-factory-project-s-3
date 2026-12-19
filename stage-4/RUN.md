# Exposure — stage 4

An HTTP service written in Go with no third-party dependencies. `GET /dashboard` serves the
operations dashboard (open http://localhost:8080/dashboard and enter the ops token). The image build compiles the
binary and runs the unit tests. The running service needs no network.

## Build and start

From this folder:

```sh
docker build -t exposure-stage-4 . && docker rm -f exposure-stage-4 2>/dev/null; docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
```

The service is ready once `GET http://localhost:8080/health` returns `200`, which takes about
a second.

## State

The service keeps its state in `/data` inside the container (`DATA_DIR` overrides the
location). Each change is written to an append-only journal and fsynced before the response
is sent. Resets and imports are written as an atomic snapshot. This means
`docker restart exposure-stage-4`, or `docker kill` followed by `docker start`, comes back
with every acknowledged change.

## Tests

```sh
docker run --rm -v "$PWD":/src -w /src golang:1.23-alpine go test ./...
```

The same tests run during `docker build`.
