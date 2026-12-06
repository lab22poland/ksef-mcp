# Test certificates for the XAdES unit tests

**Test-only material. Never use these keys for anything else.**

Self-signed seal certificates for the fictitious NIP 1111111111 (`organizationIdentifier =
VATPL-1111111111`), with keys encrypted the way Aplikacja Podatnika saves them: PKCS#8 PBES2,
PBKDF2-HMAC-SHA256 with 100,000 iterations, AES-256-CBC. The password is `test-password-123`.

Generated on 2026-12-05 with OpenSSL 4.1.0:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out plain.pem   # or RSA, 2048 bits
openssl req -x509 -new -key plain.pem -sha256 -days 3650 -set_serial 0x0123456789ABCDEF01 \
  -subj "/CN=Test Seal ec/O=Test Company/2.5.4.97=VATPL-1111111111/C=PL" -out ec.crt
openssl pkcs8 -topk8 -in plain.pem -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 100000 \
  -passout pass:test-password-123 -out ec.key
rm plain.pem
```
