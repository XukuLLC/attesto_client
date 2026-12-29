# Signing algorithms and post-quantum deployment

Three signatures are chosen independently in an authorization flow: the
issuer's signature on the ID Token, the client's signature on its
authentication assertion, and the client's signature on DPoP proofs. Setting
one does not set the others. This guide says which option selects each, what
the FAPI and HAIP profiles allow, and where RFC 9964 ML-DSA is available.

## ID Token algorithm

`id_token_alg` on `AttestoClient.AuthorizationCode.start/2` is the algorithm
registered for the client. It is checked against the provider's metadata and
is then the only algorithm accepted for the ID Token. It defaults to
`"RS256"`.

The RFC 9864 identifiers `Ed25519` and `Ed448` are accepted only with an
issuer JWK on the matching curve. The legacy `EdDSA` identifier is accepted
with either curve. Detached `at_hash` and `c_hash` validation uses the
verified key to tell Ed25519's SHA-512 profile from Ed448's SHAKE256 profile.
Ed448 needs a JOSE Curve448 and SHAKE256 backend; see the
[README requirements](../README.md#requirements).

The selected algorithm is stored with the transaction and with the token set
(`tokens.id_token_alg`), and refresh reuses it. See
[Refresh rotation](authorization-code.md#refresh-rotation).

Outside FAPI, a client can select `id_token_alg: "ES384"` with a P-384 issuer
key when the provider advertises it and the client registration permits it.

### Under FAPI

With `fapi?: true` and no `id_token_alg`, the client selects the first
algorithm the issuer advertises from ES256, PS256, Ed25519, EdDSA, in that
order. An explicit algorithm outside the FAPI set fails locally. Verification
also checks the selected issuer key against FAPI's algorithm and key-strength
rules.

The ES256-first order exists for interoperability with existing
registrations. It is not a deployment recommendation. When the issuer
advertises PS256 and the client registration permits it, set
`id_token_alg: "PS256"` to use the RSA-PSS profile.

## Client authentication algorithm

`{:private_key_jwt, jwk}` infers the algorithm from the key. For an RSA key
the inferred algorithm is RS256, which FAPI does not allow. Under
`fapi?: true`, pass the algorithm with an RSA key:

```elixir
client_auth: {:private_key_jwt, client_private_jwk, [alg: "PS256"]}
```

## DPoP proof algorithm

The DPoP algorithm is inferred from the DPoP key, or set with `:alg` next to
`:dpop`. Under FAPI and HAIP the algorithm must satisfy the profile; an EC
P-256 or Ed25519 key does.

For a stronger classical proof, use ES384 with a new P-384 key, or PS256 with
a new RSA-3072 key. Do this only when both the authorization server and the
resource server accept the choice.

## Access-token verification

`AttestoClient.ResourceServer` takes a mandatory `accepted_algs` list. The
operator chooses it; it is never derived from discovery or from a token
header. See the [resource-server guide](resource-server.md#supervision).

## Post-quantum deployment

ES384 and PS256 are classical algorithms. They are migration steps, not
post-quantum protection.

RFC 9964 ML-DSA is available for DPoP proof generation, in the generic flows
and in `AttestoClient.MCPAuthorization`, and only with an explicit
`post_quantum: true` option. When an authorization server or protected
resource publishes `dpop_signing_alg_values_supported`,
`AttestoClient.MCPAuthorization` requires the list to include the selected
ML-DSA algorithm.

Everything else stays on the classical algorithm policy:

- ID Token, JARM, UserInfo and signed-introspection verification.
- The FAPI and HAIP profiles, including their DPoP proofs.
- Wallet response encryption, which uses the standardized ECDH-ES/P-256 path.
  This package does not define a private ML-KEM JWE encoding.

For transport protection, prefer a patched OTP 29 runtime with RFC 10024
hybrid TLS.

The `attesto`
[post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md)
describes the runtime audit and rollout.
