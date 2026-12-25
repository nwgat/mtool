# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod ./
COPY *.go ./

RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o /out/mtool .

FROM scratch

COPY --from=builder /out/mtool /mtool

WORKDIR /app
EXPOSE 21022

ENTRYPOINT ["/mtool"]
