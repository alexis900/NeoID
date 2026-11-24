#!/bin/sh
# Generates a private CA and a server certificate for the `db` service.
# Idempotent: an existing CA and certificate are kept.
set -eu

if [ -s /certs/ca.crt ] && [ -s /certs/server.crt ] && [ -s /certs/server.key ]; then
    exit 0
fi

mkdir -p /certs
cd /certs

openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 3650 \
    -keyout ca.key -out ca.crt -subj "/CN=NeoID internal CA" >/dev/null 2>&1

openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout server.key -out server.csr -subj "/CN=db" >/dev/null 2>&1

cat >san.cnf <<'EOF'
subjectAltName=DNS:db
extendedKeyUsage=serverAuth
EOF

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 825 -sha256 -extfile san.cnf >/dev/null 2>&1

rm -f server.csr ca.key ca.srl san.cnf

# postgres in the Alpine image runs as uid 70; the app only reads ca.crt.
chown 70:70 server.key server.crt ca.crt
chmod 600 server.key
chmod 644 server.crt ca.crt

echo "database certificates generated in /certs"
