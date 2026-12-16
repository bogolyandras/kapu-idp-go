# Expects prebuilt static binaries at dist/<os>/<arch>/kapu-idp-go, e.g.
#   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/linux/arm64/kapu-idp-go .
FROM gcr.io/distroless/static:nonroot
ARG TARGETOS
ARG TARGETARCH
COPY dist/${TARGETOS}/${TARGETARCH}/kapu-idp-go /kapu-idp-go
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/kapu-idp-go"]
