# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG BUILD_DATE=unknown
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
    -X github.com/voidrunr/gophkeeper/internal/buildinfo.Version=${VERSION} \
    -X github.com/voidrunr/gophkeeper/internal/buildinfo.Date=${BUILD_DATE} \
    -X github.com/voidrunr/gophkeeper/internal/buildinfo.Commit=${COMMIT}" \
    -o /out/gophkeeperd ./cmd/gophkeeperd && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
    -X github.com/voidrunr/gophkeeper/internal/buildinfo.Version=${VERSION} \
    -X github.com/voidrunr/gophkeeper/internal/buildinfo.Date=${BUILD_DATE} \
    -X github.com/voidrunr/gophkeeper/internal/buildinfo.Commit=${COMMIT}" \
    -o /out/gophkeeper ./cmd/gophkeeper

FROM alpine:3.21 AS server
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/gophkeeperd /usr/local/bin/gophkeeperd
COPY --from=build /out/gophkeeper /usr/local/bin/gophkeeper
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gophkeeperd"]
