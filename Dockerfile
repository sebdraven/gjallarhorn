# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gjallarhorn ./cmd/gjallarhorn

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gjallarhorn /gjallarhorn
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/gjallarhorn"]
