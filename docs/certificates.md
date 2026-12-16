# ML-DSA-87 certificates with OpenSSL

The server authenticates its TLS handshake with an ML-DSA-87 certificate chain and nothing else, and the client trusts only the root you give it. This page builds that chain: a root, an intermediate and a leaf per server, with OpenSSL 3.5 or newer (`openssl version`; 3.5 is the first release with ML-DSA). The commands below were run with OpenSSL 3.6 and 4.0 and the result was checked against the server and the client.

Every key and every signature in the chain must be ML-DSA-87. Do not pass a digest option such as `-sha256` to any command; ML-DSA signs without one.

## 1. Keys

```bash
openssl genpkey -algorithm ML-DSA-87 -out root.key
openssl genpkey -algorithm ML-DSA-87 -out intermediate.key
openssl genpkey -algorithm ML-DSA-87 -out leaf.key
```

Each file is a PKCS#8 `PRIVATE KEY` PEM block holding the seed and the expanded key. The server rebuilds the key from the seed, so a seed-only file works too:

```bash
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out leaf.key
```

Keep `root.key` off the server, ideally off any networked machine; it is needed only to issue intermediates. Keep every key readable by its owner only (`chmod 600`).

## 2. Root

Self-signed CA. Clients get it out of band and never see it on the wire. The dausos-cli example calls the file `pqs-root.pem`; Surfshark publishes its own root as `surfshark-ml-dsa-root.pem` in the dausos repository.

```bash
openssl req -new -x509 -key root.key -out root.crt -days 3650 \
  -subj "/CN=Example Dausos Root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
```

## 3. Intermediate

A CA that may sign leaves and nothing below them, signed by the root.

```bash
cat > intermediate.ext <<'EXT'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EXT

openssl req -new -key intermediate.key -out intermediate.csr -subj "/CN=Example Dausos Intermediate"
openssl x509 -req -in intermediate.csr -CA root.crt -CAkey root.key -CAcreateserial \
  -out intermediate.crt -days 1825 -extfile intermediate.ext
```

## 4. Leaf

One per server. The subject alternative name must be the hostname clients put in `server_hostname`; the common name is not used. The client's TLS library accepts a leaf with no extended key usage or one that includes `serverAuth`; set `serverAuth`.

```bash
cat > leaf.ext <<'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:vpn.example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EXT

openssl req -new -key leaf.key -out leaf.csr -subj "/CN=vpn.example.com"
openssl x509 -req -in leaf.csr -CA intermediate.crt -CAkey intermediate.key -CAcreateserial \
  -out leaf.crt -days 365 -extfile leaf.ext
```

For several hostnames: `subjectAltName = DNS:vpn.example.com, DNS:vpn2.example.com`.

## 5. Check

```bash
openssl verify -CAfile root.crt -untrusted intermediate.crt leaf.crt
openssl x509 -in leaf.crt -noout -text | grep -E "Algorithm|DNS:"
```

The first prints `leaf.crt: OK`; the second shows `ML-DSA-87` for the signature and the public key, and the hostname.

## 6. Install

Server, in the options file:

```json
"private_key_file": "/etc/dausos/leaf.key",
"leaf_cert_file": "/etc/dausos/leaf.crt",
"intermediate_cert_file": "/etc/dausos/intermediate.crt"
```

Client: `root.crt` as `pqs_root_file` (`/etc/dausos/pqs-root.pem` in the dausos-cli example). The server reads the first PEM block of each of its files; the client reads every block of its root file, so a file with two roots trusts both.

The server does not check at start-up that the key matches the leaf or that the leaf names the host; a mismatch shows up as a failed handshake on the client. Test a fresh chain with one client before rolling it out.

## Rotation

- Leaf: issue a new one from the same intermediate and restart the server. Clients notice nothing.
- Intermediate: issue a new one from the root, then new leaves from it. Clients notice nothing.
- Root: ship a root file with the old and the new root to every client first, then issue a new intermediate and leaves from the new root, then drop the old root from the clients' files. A root that is not in the clients' file before it signs anything is a flag day.
