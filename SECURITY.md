# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities **privately**. Do not open a public
issue, pull request, or discussion for a suspected security problem.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/XukuLLC/attesto_client/security/advisories/new

(From the repository's **Security** tab, choose **Report a vulnerability**.)

Reports are acknowledged as quickly as possible, and you will be kept informed
while the issue is investigated and a fix is prepared. Please allow a
reasonable period for a fix to ship before any public disclosure.

For coordinated disclosure and CVE assignment across the Erlang/Elixir
ecosystem, you may also contact the Erlang Ecosystem Foundation's CNA at
cna@erlef.org.

## Supported Versions

Security fixes are applied to the latest release on
[Hex](https://hex.pm/packages/attesto_client). Please upgrade to the latest version before
reporting an issue.

## Runtime floor

Every outbound TLS connection this package makes (discovery, JWKS, and the
token, PAR, introspection, and revocation requests) rides Erlang/OTP `ssl`, and
X.509 certificate-chain validation (`AttestoClient.Wallet.Presentation.CertificateTrust`,
`AttestoClient.Wallet.PresentationRequest`, and HAIP credential trust via
`Attesto.X509`) validates paths with `:public_key.pkix_path_validation`. Earlier
2026 OTP advisories let a TLS client skip server authentication: CVE-2026-55953
(TLS 1.2 and DTLS client accepts an unoffered anonymous cipher suite; fixed in
OTP 27.3.4.15, 28.5.0.4, 29.0.4) and CVE-2026-89422 (TLS 1.3 client skips server
authentication on an unsolicited `pre_shared_key` extension; fixed in OTP
27.3.4.18, 28.5.0.7, 29.1.1). December 2026 OTP advisories add further
`public_key`, `ssl`, and `inet_drv` fixes: CVE-2026-129343 (`public_key`
`pkix_path_validation` computes permitted name-constraint subtree intersections
wrongly, affecting certificate-path validation and TLS verification),
CVE-2026-130425 (`public_key` reads the outer unsigned `signatureAlgorithm`
without comparing it against the signed field or issuer key for EdDSA, ML-DSA,
and SLH-DSA issuers), CVE-2026-123639 (`ssl` performs quadratic signature
verifications over unordered or extra peer certificates before a trust
decision), CVE-2026-128875 (`inet_drv` TCP heap buffer overflow with
`{read_ahead, false}` and `asn1`/`line`/`http` packet modes), and
CVE-2026-133565 (`{packet, 4}` length wrap when `packet_size` is near
`UINT_MAX`). Run this package on OTP 27.3.4.21, 28.5.0.10, or 29.2 or later,
which carry the October and December 2026 fixes. OTP 26 has received no
security patches since OTP 29.0 shipped and has no fix for CVE-2026-128875.

## Post-quantum deployment posture

For new deployments, prefer a fully patched OTP 29 runtime linked to OpenSSL
3.5 or later and RFC 10024 hybrid TLS. RFC 9964 ML-DSA DPoP proofs are opt-in;
generic signed-response verification and the FAPI and HAIP allowlists remain
classical. Wallet encryption remains on its standardized classical algorithms,
and this package does not define a private ML-KEM JWE format. Use the
[`attesto` runtime audit and rollout guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md)
to inventory the effective stack.
