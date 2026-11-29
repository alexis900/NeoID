FROM alpine:3.22

RUN apk add --no-cache openssl

COPY generate.sh /usr/local/bin/generate-certs
COPY renew.sh /usr/local/bin/renew-certs

ENTRYPOINT ["/bin/sh", "/usr/local/bin/generate-certs"]
