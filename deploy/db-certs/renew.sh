#!/bin/sh
# Reissues the PostgreSQL server certificate with the existing internal CA.
# Run before the 397-day certificate expires; the CA key is kept in /certs.
set -eu

if [ ! -s /certs/ca.key ] || [ ! -s /certs/ca.crt ]; then
    echo "missing /certs/ca.key or /certs/ca.crt" >&2
    exit 1
fi

cd /certs
openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout server.key -out server.csr -subj "/CN=db" >/dev/null 2>&1
cat >san.cnf <<'EOF'
subjectAltName=DNS:db
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 397 -sha256 -extfile san.cnf >/dev/null 2>&1
rm -f server.csr ca.srl san.cnf
chown 70:70 server.key server.crt
chmod 600 server.key
chmod 644 server.crt
echo "database certificate renewed in /certs"
