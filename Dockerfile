# syntax=docker/dockerfile:1
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ \
    ./cmd/scopelock-gateway ./cmd/scopelock-admin ./cmd/mock-tool-server ./cmd/scopelock-demo

# One small image holding all four static binaries; each compose service
# picks its own entrypoint. No shell, no package manager, non-root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/scopelock-gateway"]
