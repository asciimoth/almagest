#!/usr/bin/env bash
set -euo pipefail
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
 -subj /CN=VLESS-test-CA -addext basicConstraints=critical,CA:TRUE \
 -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem
cat ca.pem ca.key > ca-pair.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
 -subj /CN=vless.test -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
 -extfile <(printf 'subjectAltName=DNS:vless.test,DNS:other.test,DNS:www.less.test,DNS:www.vless.test\nextendedKeyUsage=serverAuth\n') -out server.pem
python3 fixture.py
