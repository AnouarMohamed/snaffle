FROM golang:1.25-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=1 go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/snaffle ./cmd/snaffle \
    && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags="-s -w" \
      -o /out/selftest ./cmd/selftest \
    && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags="-s -w" \
      -o /out/crackxor ./cmd/crackxor

FROM debian:bookworm-slim AS base
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.source="https://github.com/AnouarMohamed/snaffle" \
      org.opencontainers.image.licenses="MIT"

FROM base AS snaffle
COPY --from=build /out/snaffle /usr/local/bin/snaffle
ENTRYPOINT ["snaffle"]

FROM base AS selftest
COPY --from=build /out/selftest /usr/local/bin/selftest
ENTRYPOINT ["selftest"]

FROM base AS crackxor
COPY --from=build /out/crackxor /usr/local/bin/crackxor
ENTRYPOINT ["crackxor"]
