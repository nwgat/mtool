FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY *.go ./

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mtool .

FROM scratch

COPY --from=builder /out/mtool /mtool

WORKDIR /app
EXPOSE 21022

ENTRYPOINT ["/mtool"]
