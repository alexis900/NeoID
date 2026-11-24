FROM alpine:3.22

RUN apk add --no-cache openssl

COPY generate.sh /usr/local/bin/generate-certs

ENTRYPOINT ["/bin/sh", "/usr/local/bin/generate-certs"]
