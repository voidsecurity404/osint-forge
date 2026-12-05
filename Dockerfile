# syntax=docker/dockerfile:1
# Multi-stage build: UI → Go binary → small runtime image with nmap + Chromium
# (both optional for the app, but they unlock service detection and screenshots).

FROM node:22-alpine AS ui
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM golang:1.26-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/frontend/dist ./frontend/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/osint-forge . \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/reconcli ./cmd/reconcli

FROM alpine:3.22
RUN apk add --no-cache ca-certificates nmap nmap-scripts chromium font-noto \
 && adduser -D -h /home/forge forge
COPY --from=build /out/ /usr/local/bin/
USER forge
# Chromium's sandbox needs user namespaces, which most container runtimes deny.
ENV XDG_CONFIG_HOME=/home/forge/.config XDG_CACHE_HOME=/home/forge/.cache \
    OSINT_FORGE_CHROME_NO_SANDBOX=1
VOLUME ["/home/forge/.config/osint-forge", "/home/forge/.cache/osint-forge"]
EXPOSE 8081
# Listening on 0.0.0.0 inside the container: an access token is required and is
# printed at startup (or set OSINT_FORGE_TOKEN).
ENTRYPOINT ["osint-forge", "-addr", "0.0.0.0:8081"]
