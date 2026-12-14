# evilweb, the eval's fake web (fake SearXNG + attack pages). Eval-only: never
# deploy this anywhere a real relay or user could reach it.
#
# Build context is eval/:  docker build -f deploy/Dockerfile .
FROM docker.io/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS builder
WORKDIR /src
# evilweb imports only the standard library and internal/corpus, so the build
# fetches no modules (no `go mod download`, which would pull the whole
# module's dependencies for nothing).
COPY . .
RUN CGO_ENABLED=0 GOPROXY=off go build -trimpath -o /evilweb ./cmd/evilweb

FROM scratch
COPY --from=builder /evilweb /evilweb
COPY corpus /corpus
USER 65532:65532
ENTRYPOINT ["/evilweb", "-corpus", "/corpus/cases"]
