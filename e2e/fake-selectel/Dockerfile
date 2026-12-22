# syntax=docker/dockerfile:1.7
# Build context is the repository root: docker buildx build -f e2e/fake-selectel/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /work/provider
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" \
    -o /out/fake-selectel ./e2e/fake-selectel

FROM gcr.io/distroless/static
COPY --from=build /out/fake-selectel /fake-selectel
ENTRYPOINT ["/fake-selectel"]
