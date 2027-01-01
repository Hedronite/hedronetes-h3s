# syntax=docker/dockerfile:1
# Repack the pinned upstream multi-arch CoreDNS binary into a scratch image
# without the security.capability xattr (cap_net_bind_service=+ep).
ARG COREDNS_VERSION=v1.11.3
FROM --platform=$TARGETPLATFORM registry.k8s.io/coredns/coredns:${COREDNS_VERSION} AS upstream
FROM --platform=BUILDPLATFORM alpine:3.21 AS repack
COPY --from=upstream /coredns /tmp/coredns
RUN apk add --no-cache ca-certificates
RUN cat /tmp/coredns > /coredns && chmod 0555 /coredns && cmp /tmp/coredns /coredns
RUN rm -f /tmp/coredns
FROM scratch
COPY --from=repack /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=repack /coredns /coredns
USER 65532:65532
EXPOSE 1053 1053/udp 8080 8181 9153
ENTRYPOINT ["/coredns"]
