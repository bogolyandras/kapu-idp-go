# Expects a prebuilt static binary: CGO_ENABLED=0 GOOS=linux go build -o kapu-idp-go .
FROM gcr.io/distroless/static:nonroot
COPY kapu-idp-go /kapu-idp-go
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/kapu-idp-go"]
