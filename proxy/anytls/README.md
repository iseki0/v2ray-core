# AnyTLS outbound

AnyTLS uses the core's TCP transport with TLS. This legacy JSON example shows
an outbound that uses normal Go TLS certificate verification.

```json
{
  "protocol": "anytls",
  "settings": {
    "address": "proxy.example.com",
    "port": 443,
    "password": "replace-this-password"
  },
  "streamSettings": {
    "network": "tcp",
    "security": "tls",
    "tlsSettings": {
      "serverName": "proxy.example.com"
    }
  }
}
```

For JSONv5, use `transport` instead of `network` and put the TLS options in
`securitySettings`. The address, port, and password belong to the AnyTLS
settings in both formats.

TCP and connected UDP over TCP v2 are supported. The outbound negotiates
padding with the proxy and reuses idle sessions. The optional settings
`idleSessionCheckInterval` and `idleSessionTimeout` default to 30 and 60
seconds. `minIdleSession` is the minimum number of already-idle sessions
the periodic check preserves, up to the pool capacity of 64.

Add `pinnedPeerCertificatePublicKeySha256` to the TLS options to verify
the SHA-256 digest of the leaf certificate's DER SubjectPublicKeyInfo.
Pass one or more base64-encoded SHA-256 digests. By default this check
runs in addition to normal TLS verification. For a server that presents a
self-signed certificate, `allowInsecureIfPinnedPeerCertificate: true`
uses pin verification in place of the normal PKI check. Obtain the pin
through a trusted channel before using this mode.
