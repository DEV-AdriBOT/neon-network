FROM node:25-alpine AS panel
WORKDIR /panel
COPY panel/package*.json ./
RUN npm ci
COPY panel/ ./
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=panel /internal/app/panel/ ./internal/app/panel/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/neon-network ./cmd/neon-network
FROM alpine:3.22
RUN addgroup -g 1000 -S neon && adduser -u 1000 -S -G neon neon && apk add --no-cache ca-certificates su-exec
COPY --from=build /out/neon-network /usr/local/bin/neon-network
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
EXPOSE 8080
ENTRYPOINT ["entrypoint.sh"]
