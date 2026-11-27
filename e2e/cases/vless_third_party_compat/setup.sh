#!/usr/bin/env bash
set -euo pipefail
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
 -subj /CN=VLESS-test-CA -addext basicConstraints=critical,CA:TRUE \
 -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem
# Give the daemon one system root, separate from the CA that signs the peers.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
 -subj /CN=VLESS-test-system-CA -addext basicConstraints=critical,CA:TRUE \
 -addext keyUsage=critical,keyCertSign,cRLSign -keyout /dev/null -out system-ca.pem
cat ca.pem ca.key > ca-pair.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
 -subj /CN=vless.test -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
 -extfile <(printf 'subjectAltName=DNS:vless.test,DNS:other.test,DNS:www.less.test,DNS:www.vless.test\nextendedKeyUsage=serverAuth\n') -out server.pem
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 1 \
 -extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') -out ech-resolver.pem
for name in vless.test other.test; do
 openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 1 \
  -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$name") -out "ech-$name.pem"
done
# Size the TLS Certificate record for the ML-DSA-65 signature.
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 1 \
 -extfile <(printf 'subjectAltName=DNS:vless.test,DNS:other.test\n1.2.3.4=ASN1:UTF8String:%s\n' "$(head -c 4096 /dev/zero | tr '\0' x)") -out signed-target.pem
python3 fixture.py
