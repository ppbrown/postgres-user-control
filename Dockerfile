FROM golang:1.27.2-alpine AS build

RUN apk add --no-cache ca-certificates-bundle

WORKDIR /src
COPY go.mod go.sum ./
COPY main.go ./
COPY auth.go ./
COPY config.go ./
COPY postgres.go ./
COPY templates ./templates
COPY static ./static
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/postgres-user-control .

FROM scratch
ARG BUILD_ID
ENV BUILD_ID=$BUILD_ID
COPY --from=build --chown=65532:65532 /out/postgres-user-control /postgres-user-control
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/postgres-user-control"]
