# syntax=docker/dockerfile:1.7
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=0.0.0-dev
WORKDIR /work/provider
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/version.Version=${VERSION}" \
    -o /out/provider ./cmd/provider

FROM gcr.io/distroless/static
COPY --from=build /out/provider /provider
ENTRYPOINT ["/provider"]
