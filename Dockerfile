# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS build
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sen .
RUN mkdir -p /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=10001:10001 /out/data /data
COPY --from=build /out/sen /sen
COPY web /web
COPY deploy/config.docker.json /config.json
USER 10001:10001
EXPOSE 18080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD ["/sen","healthcheck"]
ENTRYPOINT ["/sen","--config","/config.json"]
