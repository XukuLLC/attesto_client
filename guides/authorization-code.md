# Authorization Code + PKCE

`AttestoClient.AuthorizationCode` runs the protocol: discovery validation,
S256 PKCE, state and nonce correlation, code exchange, and ID Token
verification. `AttestoClient.Token` refreshes and revokes, and
`AttestoClient.Logout` builds the logout request. The application owns
authorization, durable token persistence, and session policy.

For a browser frontend, use this server-side client as the backend for
frontend described in [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html).
Keep OAuth tokens on the backend, protect the browser session with secure,
HttpOnly cookies and CSRF defenses, and authenticate the backend as a
confidential client. A browser session should end when its usable grant
expires.

The first five sections are the path every integration takes. The sections
after [Revocation and logout](#revocation-and-logout) each cover one option or
profile and can be read in any order.

## Supervision

The included transaction store and each refresh coordinator process are
node-local. Start them under your supervisor:

```elixir
children = [
  {AttestoClient.AuthorizationTransaction.Store.ETS,
   name: MyApp.OIDCTransactions, max_entries: 10_000},
  {AttestoClient.RefreshCoordinator, name: MyApp.OIDCRefreshes}
]
```

Login starts can allocate store capacity before authentication. Rate-limit the
start endpoint per client and network/user signal. At `max_entries` (default
**10,000**), the ETS store evicts the oldest live transaction and emits
`[:attesto_client, :authorization_transaction, :evicted]` with
`%{count: 1}` and `%{reason: :capacity}`. Monitor that event; the bound limits
memory but does not replace admission controls.

### Running on more than one node

If callbacks can land on different nodes, implement
`AttestoClient.AuthorizationTransaction.Store` over a shared database or cache.
Its `put_new/4` and `take/2` operations must be atomic, and `take/2` must delete
before returning.

Single-flight refresh protection covers callers sharing one coordinator
process. In a cluster, route each token-record key to one coordinator or place
a distributed lock around refresh; independent coordinators cannot prevent
cross-node reuse of the same refresh token.

## Start authorization

```elixir
store = {AttestoClient.AuthorizationTransaction.Store.ETS, MyApp.OIDCTransactions}

# Generate this once per initiating browser session and retain it only in the
# application's secure, HttpOnly session. Do not put it in the redirect URL.
browser_binding = application_browser_session_binding

{:ok, request} =
  AttestoClient.AuthorizationCode.start(store,
    issuer: "https://accounts.example.com",
    client_id: "my-client",
    browser_binding: browser_binding,
    redirect_uri: "https://app.example.com/oidc/callback",
    scopes: ["openid", "profile", "email"],
    id_token_alg: "RS256"
  )

# Redirect the user agent to request.url.
```

The browser binding is mandatory protocol correlation: a callback created in
one browser session cannot establish a login in another. AttestoClient treats
it as an opaque value and does not create, retain, or authorize the application
session. A fresh random value with at least 256 bits of entropy retained in the
server-side session (or protected by the framework's secure session mechanism)
is a suitable binding.

`id_token_alg` must be the exact algorithm registered for the client. It is
checked against provider metadata and then used as the only accepted ID Token
algorithm. It defaults to `"RS256"`. See
[Signing algorithms](algorithms.md#id-token-algorithm) for the other choices.

HTTPS redirect URIs are required for web clients. HTTP is accepted only for
loopback redirects (`127.0.0.0/8`, `[::1]`, or `localhost`) used by native
clients.

The transaction expires after 10 minutes unless `:transaction_ttl_ms` sets
another lifetime. `request.expires_in` reports the seconds remaining.

Discovery is fetched on each start unless `:metadata` supplies an
already-validated document. To fetch it once and keep the JWKS warm, run an
`AttestoClient.Issuer` process and pass `issuer: {AttestoClient.Issuer, name}`
to `start/2`, `callback/3` and `Token.refresh/4`.

## Handle the callback

Pass the original callback URI or raw URL-encoded query whenever it is
available. The client rejects repeated names before building a map, including
equivalent percent-encoded names such as `code` and `co%64e`:

```elixir
{:ok, completed} =
  AttestoClient.AuthorizationCode.callback(store, conn.query_string,
    browser_binding: browser_binding_from_secure_session,
    client_auth: {:private_key_jwt, client_private_jwk},
    timeout: 10_000
  )

claims = completed.id_token_claims
tokens = completed.tokens
```

A string-keyed parameter map is also accepted for framework integrations. A map
cannot reveal duplicate names that the framework already collapsed, so the host
must reject duplicates before parsing when the original URI or body is not
passed to `callback/3`.

State is consumed before the token request, including for provider errors and
invalid responses. An ambiguous encoded response is rejected before state is
consumed.

A timeout means the token endpoint outcome is unknown. The code and transaction
have already been consumed and must not be retried.

Successful verification establishes protocol facts such as issuer, audience,
nonce, signature, and time validity. It does not decide that the subject may
access your application. Apply authorization before creating a session.

### What to persist

Persist the whole `AttestoClient.TokenSet`, not only the token strings. It
carries `profile`, `client_auth_binding`, `client_id`, `issuer`,
`id_token_alg` and `dpop_jkt`. These values come from the trusted transaction,
never from token-endpoint JSON, and refresh and the wallet's HAIP issuance
check them.

## Refresh rotation

Use a stable, non-secret key that includes the exact issuer, client identifier,
and token-record identifier. Concurrent calls using the same key share one
request and result:

```elixir
{:ok, result} =
  AttestoClient.Token.refresh(
    MyApp.OIDCRefreshes,
    {metadata["issuer"], "my-client", token_record_id},
    tokens,
    token_endpoint: metadata["token_endpoint"],
    issuer: metadata["issuer"],
    metadata: metadata,
    client_id: "my-client",
    client_auth: {:private_key_jwt, client_private_jwk},
    subject: verified_subject,
    id_token_alg: "RS256",
    timeout: 10_000
  )
```

Compare-and-swap the stored token set with `result.tokens` against the prior
record version or refresh token, rejecting stale results. The coordinator does
not retain it after returning. If the response contains an ID Token,
`result.id_token_claims` contains its verified claims; issuer, audience,
subject, algorithm, time, and any `at_hash` are checked.

Refresh uses the algorithm retained in `tokens.id_token_alg`, so the
`id_token_alg` option can be omitted. A conflicting explicit option returns
`{:error, :id_token_alg_mismatch}` before discovery or token HTTP. Successful
refreshes retain the algorithm even when no ID Token is returned, and shared
results must match each caller's algorithm. A token set without a retained
algorithm uses the explicit option, or PS256 for FAPI and RS256 otherwise, and
retains that selection for later refreshes.

### DPoP-bound tokens

Pass `dpop: original_private_key`. A missing signing key, a public-only key,
or a key that differs from the locally recorded `tokens.dpop_jkt` fails before
discovery or token HTTP. A requested or previous DPoP token cannot accept a
Bearer response; token-type comparison is case insensitive. Successful refresh
carries the local thumbprint across rotation, including nonce retries. A
coalesced result is checked against each caller's key; another caller's key
cannot be adopted under the same record key.

A manually assembled DPoP token set without `dpop_jkt` still requires a
signing key. Its earlier key continuity cannot be checked; after a successful
DPoP refresh the supplied key is recorded for later refreshes.

### Refresh-token and grant lifetimes

When the provider implements
[refresh-expiration draft03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-refresh-token-expiration-03),
`result.tokens.refresh_token_timeout` and `authorization_expires_in` carry
validated, literal durations in seconds. Record the response time when deriving
deadlines; a retry must not restart a previously recorded grant deadline.
Absent fields stay `nil`, and credentials may expire earlier through revocation.

## Revocation and logout

```elixir
:ok =
  AttestoClient.Token.revoke(tokens.refresh_token,
    revocation_endpoint: metadata["revocation_endpoint"],
    issuer: metadata["issuer"],
    client_id: "my-client",
    client_auth: {:private_key_jwt, client_private_jwk},
    token_type_hint: "refresh_token"
  )

{:ok, logout_url} =
  AttestoClient.Logout.url(
    issuer: metadata["issuer"],
    metadata: metadata,
    id_token_hint: tokens.id_token,
    client_id: "my-client",
    post_logout_redirect_uri: "https://app.example.com/logged-out",
    state: application_generated_logout_state
  )
```

The application correlates logout state and decides when to terminate its local
session. Revocation and provider logout do not substitute for local policy.

## Client authentication

`:client_auth` accepts:

- `:none` for a public client;
- `{:client_secret_basic, secret}` or `{:client_secret_post, secret}`;
- `{:private_key_jwt, jwk}`, or `{:private_key_jwt, jwk, assertion_opts}` with
  `:alg`, `:kid`, `:audience`, `:lifetime`, `:now` and `:jti` for a
  registration whose assertion differs from the defaults;
- `{:client_attestation, attestation, instance_key, options}` for OAuth
  attestation-based client authentication. See the
  [Credential wallet guide](credential-wallet.md#wallet-and-key-attestation).

The same option applies to the PAR request at start, the token request at
callback, refresh, and revocation.

## Plain OAuth

Use `protocol: :oauth` for an authorization server that does not provide an
OIDC login, including OID4VCI issuance. Discovery uses RFC 8414 metadata;
`openid`, a nonce and an ID Token are not required. The callback returns
`id_token_claims: nil`. State, browser binding, S256 PKCE and issuer checks
still apply, and the selected protocol is pinned in the stored transaction.

The Credential wallet guide has a complete plain OAuth and PAR example under
[Authorization-code issuance](credential-wallet.md#authorization-code-issuance).

## Pushed Authorization Requests

Pass `par: true` to push the bound request to the advertised PAR endpoint
(RFC 9126) before redirecting. `:client_auth` and `:dpop` apply to that
request. The default `par: :auto` uses PAR when metadata requires it. A failed
PAR, or a transaction that expires during PAR, is removed. Successful PAR
requires HTTP **201**, and the returned `expires_in` reflects both the
remaining transaction and PAR lifetimes.

## DPoP

Pass a private key as `dpop:` to `start/2` to sender-constrain the tokens
(RFC 9449). Its thumbprint is sent as `dpop_jkt`. Retain the same private key
for the callback: a different or missing key fails before code exchange, and a
Bearer token response is rejected. `:alg` and `:kid` configure the proofs; see
[DPoP proof algorithm](algorithms.md#dpop-proof-algorithm).

## Response issuer and provider mix-up

When provider metadata advertises
`authorization_response_iss_parameter_supported: true`, the callback requires
the authorization response's `iss` parameter (RFC 9207 §2.4, §3), and a
returned issuer that differs from the transaction's is always rejected.

Set `require_response_issuer: true` on `start/2` when every issuer must
advertise that support. Without the metadata flag, start returns
`{:error, :response_issuer_not_supported}` before storing state or sending a
PAR request. The transaction retains the requirement, so a callback with no
`iss` is `:missing_response_issuer` and a callback option cannot disable it.
Both OAuth and OIDC flows support this option.

When several providers share a client, prefer a distinct registered redirect
URI for each provider. This prevents provider mix-up when an older provider
does not return `iss`.

## Resource indicators and protected-resource discovery

`resource:` is the RFC 8707 resource indicator: the authorization server mints
the token with that audience, so a token obtained for one resource is refused
at another. It is sent on the authorization request (or the pushed request),
pinned in the transaction, and repeated on the token request. Pass a list to
request several; `callback/3` can then narrow the token request to a subset
with its own `resource:` option. A `"resource"` entry in `:authorization_params`
is read as the same indicator and also reaches the token request; supply it in
one place only.

A client that holds only a resource server's URL, or has just received its
401, can learn the issuer from the resource's RFC 9728 metadata instead of
configuration. `AttestoClient.Discovery.authorization_server/2` reads that
document, from the `resource_metadata` pointer in the challenge when there is
one and otherwise from the well-known location derived from the resource
identifier, selects the advertised issuer, and fetches the issuer's metadata:

```elixir
{:ok, %{issuer: issuer, authorization_server: metadata, resource: resource}} =
  AttestoClient.Discovery.authorization_server("https://rs.example/mcp",
    www_authenticate: Req.Response.get_header(response, "www-authenticate")
  )

{:ok, request} =
  AttestoClient.AuthorizationCode.start(store,
    protocol: :oauth,
    issuer: issuer,
    metadata: metadata,
    client_id: "my-client",
    browser_binding: browser_binding,
    redirect_uri: "https://app.example.com/oauth/callback",
    scopes: resource["scopes_supported"] || [],
    resource: resource["resource"]
  )
```

A document whose `resource` differs from the identifier it was requested for
is refused whichever URL advertised it. When the resource lists several
issuers the call returns `{:error, {:select_authorization_server, issuers}}`;
pass the chosen one as `:issuer`.

For an MCP server, `AttestoClient.MCPAuthorization` wraps these steps; see the
[MCP authorization guide](mcp-authorization.md).

## Extra authorization parameters

`:authorization_params` adds request values. They cannot override bound
protocol fields or client authentication. This includes bracket aliases such
as `state[value]` and `client_assertion[]`, which web frameworks decode under
the protected root. The original query strings of discovered authorization,
PAR and token endpoints are checked too: protected exact names, bracket
aliases, and duplicate decoded roots are rejected before merging or making a
request. Other fixed endpoint parameters are kept.

## FAPI and HAIP profiles

Select exactly one of `fapi?: true` or `haip: true`; selecting both is an
error. The profile is stored with the transaction and cannot be downgraded by
callback flags. Both profiles require:

- an authenticated PAR request. An absent PAR endpoint fails locally, and
  `par: false` cannot override the profile;
- an authenticated token exchange;
- a retained DPoP private key;
- the authorization response's `iss`.

These requirements are checked even when metadata omits their flags. Missing
authentication or signing material fails before discovery; a changed method,
client identifier, authentication key, or DPoP key fails before token HTTP.

This API does not establish an mTLS client-certificate binding. TLS request
options or a flag cannot substitute for the required DPoP key.

### FAPI

FAPI uses `private_key_jwt` with a FAPI-compatible algorithm and key, and the
DPoP key's algorithm must satisfy the profile as well. For FAPI OIDC, an
omitted `id_token_alg` selects an advertised compliant algorithm.
[Signing algorithms](algorithms.md) gives the selection order and the settings
for RSA keys.

### HAIP

HAIP authorization requests require a nonempty credential-type scope. The
application chooses a scope the issuer maps to the requested credential
configuration.

HAIP supports authenticated methods according to the issuer's ecosystem
policy, including client attestation. With client attestation:

- Retain the client subject and instance key through callback and refresh,
  with `sub` matching `client_id`, `cnf` matching that key, and the PoP
  audience matching the authorization server issuer.
- A refreshed challenge may be supplied without changing that identity.
  Renewed attestations may change their timestamps, JWT identifier, signature,
  provider certificate or optional `iss` claim while retaining the client
  subject, instance key and PoP algorithm.
- HAIP's Appendix E format requires an `x5c` header. This client accepts
  **1–8** base64 DER certificates, each at most **64 KiB** decoded, and checks
  complete DER certificate structure before HTTP.
- The authorization server still verifies attester signatures, certificate
  trust and attestation validity. Local consistency checks do not authenticate
  the provider.

## ID Token checks and the clock

`callback/3` and `Token.refresh/4` accept two stricter ID Token checks:

- `require_typ: true` requires a JOSE `typ` of `JWT` or `application/jwt`,
  ignoring case. Missing or other types return `:unexpected_typ`. The default
  is `false`: `typ` is optional under RFC 7519 §5.1, and this check alone
  cannot distinguish all JWT purposes (RFC 8725 §3.11).
- `require_auth_time: true` requires a positive integer authentication time.
  Zero and negative integers return `:auth_time_required`, including with
  `:max_age`. This is stricter than OIDC Core §2's time encoding.

For deterministic time checks, pass `now: unix_seconds` or
`now: fn -> unix_seconds end` to callback or refresh. The same clock controls
ID Token expiry, issuance time, not-before, token age, and authentication time.

- The verifier reads a function after key resolution and signature
  verification, so slow key retrieval cannot leave those checks using an
  earlier clock reading.
- Callback also uses it for the transaction's Unix-millisecond deadline,
  reading it after the initial key lookup and before spending the code.
- DPoP proofs read it when they are created.
- Store TTLs, cache lifetimes, and HTTP and coordinator timeouts continue to
  use elapsed time. An override cannot restore expired state already removed
  by a store.

A malformed clock is `:invalid_time`; a malformed `require_typ` is
`:invalid_require_typ`. Both are checked before callback takes state or
refresh starts. A function must return integer seconds each time.

`AttestoClient.AuthorizationCode.callback/3` documents the remaining
verification options, including `:trusted_audiences`, `:issuer_aliases`,
`:require_kid` and the clock-skew tolerances.

## Without a store, and the token request alone

`start/2` with `:return` in place of a store stores nothing and returns the
transaction for the application to keep, for example in an encrypted cookie;
`callback/3` takes it back as `transaction:`. The application then provides
the confidentiality and single use that a store provides.
`AttestoClient.AuthorizationCode.exchange/2` is the code-for-token request on
its own, for an application that ran the authorization request itself; it
performs none of the state, `iss` or ID Token checks. Both are documented on
`AttestoClient.AuthorizationCode.start/2` and `exchange/2`.

## Issuers at private or loopback addresses

Issuers and their endpoints must be `https` URLs that resolve to public
addresses. `outbound: [allowed_cidrs: [...]]` admits an issuer on a private
network, and `outbound: [allow_loopback_http: true]` admits a loopback `http`
issuer in development. The option is not stored in the transaction; pass the
same value to `start/2`, `callback/3` and refresh. See `AttestoClient.Outbound`.

## Pending transactions across a library upgrade

A shared transaction store can hold transactions written by an earlier
release. Pending generic transactions that lack the profile fields are still
accepted. Pending protected transactions with the earlier issuer-protection
flag but no explicit profile must be restarted; the client rejects them
locally and does not infer an authentication policy.
