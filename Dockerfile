FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/kapu-idp-go .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/kapu-idp-go /kapu-idp-go
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/kapu-idp-go"]
