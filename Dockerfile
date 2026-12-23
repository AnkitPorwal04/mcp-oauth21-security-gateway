FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS build

ARG TARGETOS TARGETARCH
ARG VERSION=dev

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/gateway \
    ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=build /out/gateway /app/gateway
COPY --from=build /src/configs/policy.example.json /app/configs/policy.example.json

USER 65532:65532
EXPOSE 8080 9090

ENTRYPOINT ["/app/gateway"]
