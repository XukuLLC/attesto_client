# AttestoClient

[![Hex.pm](https://img.shields.io/hexpm/v/attesto_client)](https://hex.pm/packages/attesto_client)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto_client)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![OpenID RP Certified — Attesto 1.0 (2026-07-07)](https://img.shields.io/badge/OpenID_RP-Certified_(v1.0,_2026--07--07)-F78C40)](https://openid.net/certification/certified-openid-relying-parties-profiles/)
[![OpenID4VCI 1.0 + HAIP 1.0 Wallet Certified — Attesto Client 2.7.0 / Attesto 2.3.1 (2026-10-08)](https://img.shields.io/badge/OpenID4VCI_1.0_%2B_HAIP_1.0-Wallet_Certified_(v2.7.0_/_v2.3.1,_2026--10--08)-F78C40)](https://openid.net/certification/certified-oid4vci-haip-final/)
[![OpenID4VP 1.0 + HAIP 1.0 Wallet Certified — Attesto Client 2.7.0 / Attesto 2.3.1 (2026-10-08)](https://img.shields.io/badge/OpenID4VP_1.0_%2B_HAIP_1.0-Wallet_Certified_(v2.7.0_/_v2.3.1,_2026--10--08)-F78C40)](https://openid.net/certification/certified-oid4vp-haip-final/)

<a href="https://openid.net/certification/certified-openid-relying-parties-profiles/"><img src="https://openid.net/wordpress-content/uploads/2016/04/oid-l-certification-mark-l-rgb-150dpi-90mm.png" alt="OpenID Certified" width="180" align="right"></a>

AttestoClient is the client side of OAuth 2.0 and OpenID Connect for Elixir.
It runs the Authorization Code flow with PKCE, refreshes and revokes tokens,
verifies the tokens and signed responses a client receives, and builds the
signed artifacts a client sends. The same package covers three neighbouring
roles: an MCP client authorizing against a protected resource, a resource
server verifying access tokens from a remote issuer, and an OpenID4VCI /
OpenID4VP wallet holder.

## What it is and is not

AttestoClient is the counterpart to [`attesto`](https://hex.pm/packages/attesto).
`attesto` verifies client artifacts and issues server artifacts with the
authorization server's keystore. AttestoClient builds artifacts signed with
the client's own key and verifies the server artifacts a client receives.

It does not make authorization decisions or own application sessions. The
host application:

- decides whether a verified identity may use the application, and creates
  and ends its own sessions;
- persists token sets, compare-and-swapping each rotation result;
- supplies a shared transaction store and refresh serialization when it runs
  on more than one node. The included ETS store keeps only short-lived
  protocol correlation data on one node, and the refresh coordinator keeps no
  token set after a refresh completes.

It is not an MCP SDK: `AttestoClient.MCPAuthorization` coordinates
authorization and leaves JSON-RPC and HTTP session handling to the MCP client.
It is not a general DPoP request plugin: `AttestoClient.DPoP` generates RFC
9449 proofs for this package's own token, credential and MCP resource
requests, and [`req_dpop`](https://hex.pm/packages/req_dpop) binds arbitrary
outgoing Req requests.

The rest of the Attesto family:

- [`attesto`](https://hex.pm/packages/attesto): the transport-neutral OAuth,
  OIDC, FAPI, DPoP, and mTLS engine beneath this package.
- [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix): a
  Phoenix/Ecto authorization server built on `attesto`.
- [`attesto_mcp`](https://hex.pm/packages/attesto_mcp): the OAuth
  resource-server boundary for custom MCP integrations.
- [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server): an
  authenticated Model Context Protocol server.

## Installation

```elixir
def deps do
  [
    {:attesto_client, "~> 2.31"}
  ]
end
```

Two dependencies are optional. Add them only for the features that use them:

```elixir
{:plug, "~> 1.21"},  # AttestoClient.ResourceServer.Plug
{:cbor, "~> 1.0"}    # mso_mdoc credentials in AttestoClient.Wallet
```

AttestoClient requires Elixir 1.18 or later. See
[Requirements](#requirements) for the Attesto and JOSE ranges.

## Sign a user in

Start the transaction store under the application's supervisor:

```elixir
children = [
  {AttestoClient.AuthorizationTransaction.Store.ETS, name: MyApp.OIDCTransactions}
]
```

Begin the flow and redirect the browser to `request.url`. `browser_binding`
is a random value the application keeps in its own secure, HttpOnly session:

```elixir
store = {AttestoClient.AuthorizationTransaction.Store.ETS, MyApp.OIDCTransactions}

{:ok, request} =
  AttestoClient.AuthorizationCode.start(store,
    issuer: "https://accounts.example.com",
    client_id: "my-client",
    redirect_uri: "https://app.example.com/oidc/callback",
    browser_binding: browser_binding,
    scopes: ["openid", "profile", "email"]
  )
```

At the redirect URI, pass the raw query string and the same binding:

```elixir
{:ok, %{tokens: tokens, id_token_claims: claims}} =
  AttestoClient.AuthorizationCode.callback(store, conn.query_string,
    browser_binding: browser_binding,
    client_auth: {:client_secret_basic, client_secret}
  )
```

`start/2` fetches and validates the issuer's discovery metadata and creates
state, a nonce and an S256 PKCE pair. `callback/3` consumes the state once,
exchanges the code, and verifies the ID Token's signature, issuer, audience,
nonce and times. `claims` are verified protocol facts; deciding that this
subject may use the application is the next step, and it belongs to the
application.

The [Authorization Code guide](guides/authorization-code.md) continues from
here: refresh, revocation, logout, clustering, PAR, DPoP, plain OAuth, and the
FAPI and HAIP profiles.

## Capabilities

### Authorization Code flow and token lifecycle

- `AttestoClient.AuthorizationCode`: OAuth or OIDC Authorization Code flow
  with S256 PKCE, one-time state, browser-session binding, issuer checks,
  Pushed Authorization Requests (RFC 9126), DPoP (RFC 9449) and resource
  indicators (RFC 8707).
- `AttestoClient.AuthorizationTransaction.Store`: the behaviour for the
  transaction store, with `AttestoClient.AuthorizationTransaction.Store.ETS`
  as a bounded, expiring, single-node implementation.
- `AttestoClient.Token` and `AttestoClient.RefreshCoordinator`: single-flight
  refresh rotation, the client-credentials grant, and RFC 7009 revocation,
  each within a deadline.
- `AttestoClient.Logout`: RP-Initiated Logout request URLs.

Guide: [Authorization Code + PKCE](guides/authorization-code.md).

### Verifying an issuer's tokens and signed responses

- `AttestoClient.IDToken`: ID Token verification, including nonce, `max_age`,
  and `at_hash`, `c_hash` and `s_hash`.
- `AttestoClient.UserInfo`: signed UserInfo responses, bound to a verified ID
  Token subject when one is supplied.
- `AttestoClient.JARM`: signed authorization responses (FAPI 2.0 Message
  Signing §5.4).
- `AttestoClient.SignedIntrospection`: RFC 9701 signed introspection
  responses.
- `AttestoClient.Issuer`: a supervised cache of one issuer's discovery
  metadata and JWKS, refreshed on a schedule and on an unknown `kid`. Pass
  `issuer: {AttestoClient.Issuer, name}` wherever an `:issuer` string is
  accepted.
- `AttestoClient.Discovery`: authorization-server metadata and JWKS (RFC 8414,
  OpenID Connect Discovery 1.0) with issuer validation, and the authorization
  server for a protected resource from its RFC 9728 metadata.
- `AttestoClient.WWWAuthenticate`: `WWW-Authenticate` challenges, including
  the RFC 9728 `resource_metadata` pointer.

### Client authentication and signed requests

- `AttestoClient.ClientAssertion`: `private_key_jwt` assertions (RFC 7523,
  OpenID Connect Core §9).
- `AttestoClient.RequestObject`: signed authorization request objects (JAR,
  RFC 9101).
- `AttestoClient.IdentityAssertion`: Identity Assertion JWT Authorization
  Grant assertions (ID-JAG) for the JWT-bearer grant.
- `AttestoClient.DPoP`: RFC 9449 proofs.
- `AttestoClient.PKCE`: S256 verifier and challenge pairs.
- `AttestoClient.DynamicClientRegistration`: a minimal RFC 7591 registration
  request and response validation.

The flow modules call these for you. Use them directly when the application
sends its own token, PAR or introspection request:

```elixir
{:ok, assertion} =
  AttestoClient.ClientAssertion.build(client_private_jwk,
    client_id: "my-client",
    audience: "https://op.example.com"
  )

# client_assertion_type = AttestoClient.ClientAssertion.assertion_type()
# client_assertion      = assertion
```

### MCP client authorization

`AttestoClient.MCPAuthorization` takes an MCP client from a protected
resource's 401 challenge to an authorized request: RFC 9728 and RFC 8414
discovery, an issuer-bound client registration (pre-registered, Client ID
Metadata Document, or opt-in dynamic registration), code + PKCE with RFC 8707
resource binding, Bearer or DPoP presentation, bounded `insufficient_scope`
step-up, refresh, and authorization-server migration.

Guide: [MCP authorization](guides/mcp-authorization.md).

### Protecting an API with a remote issuer's tokens

`AttestoClient.ResourceServer` verifies RFC 9068 JWT access tokens from an
issuer the application does not run, with coordinated JWKS rotation, bounded
stale-key use during an issuer outage, and exact scope checks.
`AttestoClient.ResourceServer.Plug` authenticates Bearer, DPoP and mTLS
requests and assigns the verified claims.

Guide: [Remote issuer resource server](guides/resource-server.md).

### Credential wallet (OpenID4VCI and OpenID4VP)

`AttestoClient.Wallet` is the holder role: it receives a credential offer,
proves the holder key, requests and verifies SD-JWT VC, `jwt_vc_json` and ISO
18013-5 mdoc credentials, and builds presentations that disclose only the
requested claims. `AttestoClient.Wallet.Presentation` and
`AttestoClient.Wallet.PresentationRequest` verify a signed OpenID4VP request,
match its DCQL query, and build a `direct_post` or encrypted `direct_post.jwt`
response. `AttestoClient.Wallet.CredentialOffer` parses and fetches offers, and
`AttestoClient.Wallet.Proof` builds the holder key proof on its own.
`AttestoClient.WalletAttestation` and `AttestoClient.KeyAttestation`
build the attestation-based client authentication and key attestations that
HAIP uses. The application owns consent, key storage, credential storage and
trust policy.

Guide: [Credential wallet](guides/credential-wallet.md). The
[wallet Livebook](guides/digital_wallet.livemd) runs issuance, selective
disclosure and an encrypted presentation locally, with no HTTP server.

### Cross-cutting

- `AttestoClient.Error.project/1` reduces any error from this package to a
  fixed code and an optional HTTP status, with no provider text, for logging
  or rendering.
- `AttestoClient.Outbound` documents the `:outbound` option. By default every
  issuer and endpoint must be an `https` URL that resolves only to public
  addresses, and redirects are not followed. The option names the two
  exceptions: private CIDR blocks, and loopback `http` for development.
- [Signing algorithms and post-quantum deployment](guides/algorithms.md)
  covers which algorithm each option selects, the FAPI and HAIP limits, and
  where RFC 9964 ML-DSA is available.

## Certification

AttestoClient is OpenID Certified, run against the OpenID Foundation's
conformance suite, in three roles:

| Role | Profiles | Certified version | Date |
| --- | --- | --- | --- |
| [Relying Party](https://openid.net/certification/certified-openid-relying-parties-profiles/) | Basic, Config, Dynamic | Attesto 1.0 | 2026-07-07 |
| [OpenID4VCI 1.0 + HAIP 1.0 Wallet](https://openid.net/certification/certified-oid4vci-haip-final/) | SD-JWT VC and ISO mdoc; wallet-initiated, issuer-initiated and pre-authorized code issuance | Attesto Client 2.7.0 / Attesto 2.3.1 | 2026-10-08 |
| [OpenID4VP 1.0 + HAIP 1.0 Wallet](https://openid.net/certification/certified-oid4vp-haip-final/) | SD-JWT VC and ISO mdoc; `direct_post.jwt` presentations | Attesto Client 2.7.0 / Attesto 2.3.1 | 2026-10-08 |

A certification covers the listed version and profiles. The wallet
certifications are separate from the RP certification and from `attesto`'s
issuer and verifier certifications.

## Testing and assurance

Artifacts this package builds are checked, where practical, against an
independent non-Elixir implementation (PyJWT or Node's native crypto), so
correctness does not rest only on this library and `attesto` agreeing with
each other. That covers exact and legacy Ed25519/Ed448 signatures and the
curve-dependent OIDC hash construction. Modules that mirror an `attesto`
issuer or verifier also have interop tests against it. The external-reference
tests skip when their toolchain is absent; [CONTRIBUTING](CONTRIBUTING.md)
shows how to run them.

## Requirements

- Elixir 1.18 or later. Both this package and `attesto` use Elixir's built-in
  `JSON` module, so neither works on an earlier Elixir.
- Attesto `>= 2.42.0 and < 3.0.0`. Attesto supplies the shared JWS verifier,
  DPoP proof builder, URI and outbound-address policies, X.509 path validator,
  and strict CBOR decoder.
- JOSE 1.11.13 or later within the 1.x line.
- Ed448 verification and the OIDC hash claims for Ed448 keys need a JOSE
  Curve448 and SHAKE256 backend: native OTP crypto support in a later JOSE
  1.x release, an installed backend, or JOSE's fallback. Operations fail
  closed when the capability is unavailable.

## Versioning

The public API follows [semantic versioning](https://semver.org/). Minor and
patch releases in the `2.x` line are backward-compatible, and breaking changes
wait for a new major version. Pin to `~> 2.31`. The
[CHANGELOG](CHANGELOG.md) records each release.
