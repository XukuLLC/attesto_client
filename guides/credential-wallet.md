# Credential wallet

AttestoClient implements the holder side of OpenID4VCI and OpenID4VP. It
requests and verifies credentials, evaluates presentation queries, creates
holder proofs and handles encrypted exchanges. Your application supplies the
user interface, consent, secure key storage, credential persistence and trust
policy. A protocol library does not establish that a key is hardware protected;
that assurance comes from your wallet provider and key-attestation issuer.

This guide follows a credential through the wallet: receive an offer, request
the credential, keep it, and present it. HAIP's certificate trust and
attestation come after that, and the last section is reference material. The
[wallet Livebook](digital_wallet.livemd) runs a local SD-JWT VC example with
selective disclosure and an encrypted response, with no HTTP server.

## Dependencies

```elixir
{:attesto_client, "~> 2.31"},
{:attesto, ">= 2.42.0 and < 3.0.0"}
```

AttestoClient depends on Attesto `>= 2.42.0 and < 3.0.0` and uses its shared
verification and decoding functions for every wallet operation. List `attesto`
yourself when your code calls its modules directly, as the verifier side of
the examples does. Add `{:cbor, "~> 1.0"}` when accepting or presenting
`mso_mdoc` credentials.

## Receive a credential offer

Offers may be JSON, an `openid-credential-offer://` link containing an offer, or
a link containing an offer URI:

```elixir
offer_result = AttestoClient.Wallet.CredentialOffer.parse(incoming_offer)

{:ok, offer} =
  case offer_result do
    {:ok, offer} -> {:ok, offer}
    {:fetch, uri} -> AttestoClient.Wallet.CredentialOffer.fetch(uri)
    {:error, reason} -> {:error, reason}
  end
```

Fetch and validate Credential Issuer metadata against `offer.credential_issuer`.
Establish issuer trust separately; metadata or a remote JWKS alone is not a
trust decision. If an offer names an authorization server, require it to
belong to the Credential Issuer's advertised `authorization_servers`. Keep
exact issuer matching throughout discovery.

## Request a credential

Select an advertised credential configuration and its format. The following
example uses a pre-authorized offer; supply `tx_code:` when the offer requires
a transaction code:

```elixir
{:ok, result} =
  AttestoClient.Wallet.request_credential(offer, holder_key,
    credential_issuer_metadata: validated_issuer_metadata,
    credential_configuration_id: "pid",
    token_endpoint: validated_as_metadata["token_endpoint"],
    client_id: wallet_client_id,
    client_auth: wallet_client_auth,
    format: "dc+sd-jwt",
    trusted: trusted_issuer_keys,
    dpop: dpop_key
  )
```

`format` is `"dc+sd-jwt"`, `"jwt_vc_json"` or `"mso_mdoc"`. Endpoint options
can be omitted when present in Credential Issuer metadata; conflicting
overrides fail. The token endpoint comes from the selected authorization
server's validated metadata.

`request_credential/3` builds the OID4VCI holder key proof itself, with
`proof_alg:` and `proof_kid:` selecting its algorithm and key identifier
separately from the DPoP proof's `alg:` and `kid:`. An application that sends
its own Credential Request builds the proof with
`AttestoClient.Wallet.Proof.build/2`.

The wallet checks what it receives:

- When metadata includes `credential_configurations_supported`, the wallet
  checks the selected configuration and format before requesting issuance,
  then checks the returned SD-JWT `vct` or mdoc document type against that
  configuration. If you omit configuration metadata, your application must
  check the expected credential type itself. In both cases, your trust policy
  must authorize the issuer to issue that type of credential.
- When an SD-JWT VC or JWT VC includes `iss`, it must equal the offer's
  Credential Issuer Identifier.
- A credential with a status reference is checked against its status list
  before it is returned. See [Credential status](#credential-status).

`result.credentials` contains verified held credentials, or pending markers
for a [deferred](#deferred-issuance) response that was not polled. A batch may
contain fewer credentials than requested; each returned credential is checked
against the holder keys, and extra or duplicate key bindings fail.

Pass `notification_endpoint:` to acknowledge issuance with an OID4VCI §11
Notification when the response carried a `notification_id`. A failed
Notification does not discard the credentials; the result reports the reason
in `:notification_error`.

### Authorization-code issuance

For authorization-code offers, obtain the access token before calling
`Wallet.request_credential/3`. Use an atomic transaction store and an opaque
binding retained in the initiating browser's secure application session:

```elixir
{:ok, pid} = AttestoClient.AuthorizationTransaction.Store.ETS.start_link()
store = {AttestoClient.AuthorizationTransaction.Store.ETS, pid}

{:ok, started} =
  AttestoClient.AuthorizationCode.start(store,
    protocol: :oauth,
    haip: true,
    issuer: authorization_server,
    metadata: validated_as_metadata,
    client_id: wallet_client_id,
    redirect_uri: callback_uri,
    browser_binding: browser_binding,
    scopes: [credential_scope],
    authorization_params: offer_authorization_params,
    par: true,
    dpop: dpop_key,
    client_auth: wallet_client_auth
  )
```

Redirect the browser to `started.url`. `offer_authorization_params` may include
the offer's `issuer_state` and JSON-encoded `authorization_details` required by
the issuer. Choose these from the validated offer and metadata. The library
pins state, PKCE, client ID, redirect URI and the DPoP key; those parameters
cannot be overridden.

At the callback, pass the original URI or encoded form body so duplicate
parameter names remain detectable:

```elixir
{:ok, %{tokens: tokens, id_token_claims: nil}} =
  AttestoClient.AuthorizationCode.callback(store, original_callback,
    browser_binding: browser_binding,
    dpop: dpop_key,
    client_auth: wallet_client_auth
  )
```

Then supply `access_token: tokens` to `request_credential/3` in place of the
token-endpoint options, with the same DPoP key. Plain OAuth mode does not
request an OIDC ID Token.

Both the authorization-code and pre-authorized flows reject a Bearer token
response when DPoP was requested, before credential HTTP. Their token sets
retain a locally derived `dpop_jkt`; persist the whole token set and use the
same private key for refresh.

The [Authorization Code guide](authorization-code.md) covers the rest of this
flow: [PAR](authorization-code.md#pushed-authorization-requests), what
`haip: true` [requires and pins](authorization-code.md#fapi-and-haip-profiles),
and the store to use
[on more than one node](authorization-code.md#running-on-more-than-one-node).

### Encryption

`credential_encryption: :auto`, the default, uses the issuer's advertised
encryption capabilities. Set `:required` to require encrypted requests and
responses. `:disabled` fails when the issuer requires encryption. Supported
suites are ECDH-ES with P-256 and A128GCM or A256GCM. Request encryption is
also required when requesting an encrypted response. The wallet generates a
fresh response key unless you supply `credential_response_encryption_key:`;
retain its private part securely for the operation.

### Deferred issuance

Deferred responses use HTTP 202 and a positive integer interval in seconds.
With an advertised deferred endpoint, polling defaults to **10** attempts
within **120** seconds. Customize `deferred_max_attempts:` (1–100) and
`deferred_timeout:` (milliseconds, at most one hour) for the issuer's expected
delay. Polling will not wait past its deadline, even when an issuer returns a
much longer interval.

Set `deferred_poll: false` to return a pending marker. The same marker is
returned when no deferred endpoint is supplied. This marker is informational:
it contains no polling interval, access token or generated encryption private
key, and there is no public resume API. Prefer automatic polling for a
complete exchange. Durable continuation requires an application-owned deferred
transport and credential verification, a separately retained access token and
sender-constraining key, an explicitly supplied response encryption key, and
the issuer's polling timing.

## Keep held credentials

Store each entry of `result.credentials` whole, securely, with the
corresponding holder key. An SD-JWT VC entry looks like this:

```elixir
%{
  format: "dc+sd-jwt",
  credential: credential,
  claims: verified_claims,
  holder_binding: verified_claims["cnf"],
  issuer_key: issuer_public_key
}
```

The wallet adds `:issuer_key`, and under certificate trust
`:issuer_trusted_certificates`, `:issuer_certificate_chain` and
`:authority_key_identifiers`; an mdoc entry also carries `:doc_type` and
`:credential_status`. Presentation uses these fields. Never treat unverified
JWT claims as a held credential.

### Credential status

The wallet fetches and enforces status references for SD-JWT VC and mdoc
credentials, at issuance and again before every presentation. A revoked or
suspended credential, an invalid status list, and a failed fetch are each
refused. No option turns this off.

- `resolve_status:` replaces the default fetcher (`Attesto.StatusList.fetch/3`)
  with a 1- or 2-arity function.
- An issuer has to publish the list entry before it returns the credential, or
  issuance fails.
- Verifying the status token uses the held credential's `:issuer_key` or
  trusted certificates. A held map that has a status reference and neither is
  refused with `:missing_status_trust` unless the presentation call passes
  `trusted:` or `trusted_certificates:`.

Freshness policy beyond the status list, and any other revocation source,
belong to the application.

## Present a credential

### Verify the request

Verify the incoming presentation request before displaying the verifier or
requested claims. For a pre-registered verifier, pass its trusted verification
key material and its registered `client_id`. Without `client_id` the request is
refused with `:missing_expected_client_id`:

```elixir
{:ok, request} =
  AttestoClient.Wallet.PresentationRequest.from_uri(incoming_uri, verifier_jwks,
    client_id: verifier_client_id,
    audience: wallet_identifier,
    verifier_metadata: %{
      "vp_formats_supported" => %{
        "dc+sd-jwt" => %{
          "sd-jwt_alg_values" => ["ES256"],
          "kb-jwt_alg_values" => ["ES256"]
        }
      }
    }
  )
```

`verifier_client_id` and `wallet_identifier` are the expected client
identifier and audience established by your registration, not values copied
from an unverified request.

A wallet with several registered verifiers does not know which one sent a link
until it is read. Pass a lookup function in place of the keys, returning the
keys registered for exactly the identifier it receives:

```elixir
AttestoClient.Wallet.PresentationRequest.from_uri(
  incoming_uri,
  fn client_id -> fetch_registered_verifier_jwks(client_id) end,
  audience: wallet_identifier
)
```

The function returns `{:ok, jwks}`, or `:error` for an unregistered verifier.
Do not return the keys of any other verifier: the signature is what proves the
identity shown to the user.

Pass `verifier_metadata` only from your trusted registration record. Its fields
override signed metadata. Otherwise the verified request must carry a nonempty
`client_metadata.vp_formats_supported` object. The wallet checks the selected
format and advertised issuer/holder algorithms before generation and submission.

HAIP verifiers are identified by certificate instead; see
[HAIP presentation requests](#haip-presentation-requests).

### Select and obtain consent

```elixir
{:ok, proposed} =
  AttestoClient.Wallet.Presentation.select(request.dcql_query, held_credentials)
```

`select/2` proposes a selection; it does not obtain consent or send anything.
A DCQL `vct_values` entry matches an SD-JWT VC's `vct` and also its `aka_vcts`.

Show the authenticated verifier, the credential format and the actual claims
that would be disclosed.

- When a query omits `claims`, only mandatory presentation contents are
  returned, without selectively disclosable claims.
- Claims embedded in the issuer's signed JWT cannot be removed by selective
  disclosure.
- An indivisible disclosure may itself contain several nested fields; show its
  actual contents rather than assuming every disclosure contains only one
  requested field.

### Build and submit

After the user approves, build and submit the selection with the keys
corresponding to the DCQL query IDs:

```elixir
{:ok, vp_token} =
  AttestoClient.Wallet.Presentation.build_vp_token(proposed, request,
    holder_keys: %{"pid" => holder_key}
  )

{:ok, response} =
  AttestoClient.Wallet.Presentation.submit(request, vp_token)
```

The example assumes the selected query ID is `"pid"`. A selection for multiple
query IDs needs a holder key for each. Explicit selections are checked against
the DCQL constraints, including required credential sets and claim alternatives.

Both response modes map each query ID to a nonempty presentation array.
For example, `vp_token["pid"]` is `[presentation]`, and the verified result from
`Attesto.VpToken.verify/2` is also a list. Scalar plaintext responses are rejected.
With `response_mode: "direct_post.jwt"`, the response is encrypted to a key
from the verifier's authenticated metadata, and the credentials and state are
never sent in plaintext.

For a consent preview or a transport you own, call `build_response/3` instead
of `submit/3`. It returns the form body without network access. Do not log the
plaintext credentials or response body.

When a verifier's `direct_post` response includes `redirect_uri`, `submit/3`
accepts only valid `https` URIs by default and returns
`{:error, :invalid_redirect_uri}` otherwise; pass
`allowed_redirect_schemes: [...]` for same-device app-to-app flows. Open an
accepted `redirect_uri` in the user's browser or platform app-link handler
according to application policy; do not fetch it from your backend or pass it
to a shell command.

## HAIP

HAIP replaces registered keys with X.509 trust, requires DPoP and
authenticated token requests, and uses attestations for the wallet instance
and its keys.

### HAIP presentation requests

HAIP presentation requests use `x509_hash` client identifiers and encrypted
`direct_post.jwt`. Resolve the incoming request using explicitly trusted DER
certificate anchors:

```elixir
{:ok, request} =
  AttestoClient.Wallet.PresentationRequest.from_uri(incoming_uri, nil,
    haip: true,
    trusted_certificates: [trusted_verifier_root_der]
  )
```

The embedded certificate chain must validate to an anchor; it cannot appoint
itself trusted. An optional `certificate_trust:` callback can impose additional
policy after chain validation. Choose anchors through your trust framework,
and plan how you distribute updates and apply certificate revocation policy.
Do not derive trusted-authority identifiers from an unverified `x5c` header.
The credential's `authority_key_identifiers`, when used to match a DCQL trusted
authority, must come from a verified issuer chain.

Certificate-bound requests must provide all verifier metadata in signed
`client_metadata`, including `vp_formats_supported`. Caller-supplied
`verifier_metadata` cannot fill omissions there.

### HAIP issuance

Enable the corresponding issuer-chain policy during issuance:

```elixir
{:ok, result} =
  AttestoClient.Wallet.request_credential(offer, holder_key,
    access_token: tokens,
    credential_issuer_metadata: validated_issuer_metadata,
    credential_configuration_id: "pid",
    format: "dc+sd-jwt",
    haip: true,
    trusted_certificates: [trusted_issuer_root_der],
    dpop: dpop_key,
    key_attestation: provider_key_attestation
  )
```

Pass the complete `TokenSet` returned by the authenticated HAIP token flow;
bare access-token strings lack the local profile and key-binding information.
Retain `profile`, `client_auth_binding`, `client_id`, `issuer` and `dpop_jkt`
along with the tokens when persisting them. These fields are set locally and
are never accepted from token-endpoint JSON.

This mode requires an issuer certificate chain in the SD-JWT VC or mdoc,
validates it to the supplied anchors, and verifies the credential with the
leaf key. It does not fall back to fixed `trusted:` keys. Successful held
credentials include the verified `issuer_certificate_chain` and
`authority_key_identifiers`; failed signature or holder-binding checks never
produce a held credential.

Certificate-identified SD-JWT credentials may omit `iss`. A present issuer
must equal the offer's Credential Issuer Identifier. Use `certificate_trust:`
to bind certificate subjects to the issuer identities allowed by your
ecosystem policy.

### Wallet and key attestation

For issuance, the wallet provider supplies a Client Attestation binding the
wallet instance key, and the key-storage provider supplies key attestations
for the holder keys. Configure client authentication as:

```elixir
wallet_client_auth =
  {:client_attestation, provider_attestation, wallet_instance_key,
   [audience: authorization_server]}
```

The HTTP layer creates a fresh Client Attestation PoP for each request and
supports the server's attestation-challenge retry. The PoP's `audience:` is
the intended authorization server from trusted metadata.

- Keep the instance key distinct from the DPoP key and the credential holder
  key.
- Client Attestations built with
  `AttestoClient.WalletAttestation.attestation/2` should include the trusted
  attester's `issuer:` identifier, which identifies the attester.
- Pass a provider-issued key attestation, or a callback producing one for the
  current keys and nonce, as `key_attestation:` during issuance.
- A synthetic attestation generated with a test key is appropriate for a test
  harness. It is not evidence of secure storage.

The Authorization Code guide lists what the client checks locally about an
attestation and what stays with the authorization server, under
[HAIP](authorization-code.md#haip).

### Attestation challenge

If the authorization server advertises a `challenge_endpoint`, obtain its
attestation challenge before starting PAR. Use the endpoint from the selected
server's validated metadata:

```elixir
{:ok, challenge} =
  AttestoClient.WalletAttestation.fetch_challenge(
    validated_as_metadata["challenge_endpoint"]
  )

wallet_client_auth =
  {:client_attestation, provider_attestation, wallet_instance_key,
   [audience: authorization_server, challenge: challenge.challenge]}
```

Pass `client_auth: wallet_client_auth` and `dpop_nonce: challenge.dpop_nonce`
alongside the DPoP key in the subsequent PAR or token request. The helper makes
an unauthenticated empty POST, validates the challenge response and preserves
an optional DPoP nonce. Keep these values scoped to the server that issued
them; use newly received values on later requests. It does not discover the
endpoint or establish trust in an authorization server.

## Reference

### Certificate path rules

These rules apply to verifier chains and issuer chains alike.
`AttestoClient.Wallet.Presentation.CertificateTrust` exposes the validator,
delegating to `Attesto.X509`.

- Each certificate in the selected path, including the anchor, must use a
  supported key and signature and contain each extension OID at most once.
  Every configured anchor must meet the same requirements. Unrelated
  unsupported anchors do not invalidate another valid path.
- RSA verification requires at least **2048** bits under every algorithm
  policy (RFC 7518 §3.3).
- RSA-PSS-constrained public keys are rejected throughout the selected path,
  including the used trust anchor. `rsaEncryption` parameters must be NULL;
  absent parameters are accepted for interoperability.
- When a leaf certificate declares KeyUsage, it must permit
  `digitalSignature`. Ecosystem EKU requirements are a separate policy from
  permission to sign.
- A leaf with `cA` set to `TRUE` is eligible only as the selected anchor
  (RFC 5280).
- Use a nonempty allowlist to narrow the supported wallet algorithms. Select
  `enforce_fapi_alg_policy: true` when the ecosystem also requires FAPI's
  narrower signature algorithm set.

### Signed presentation requests

- Requests require `typ: oauth-authz-req+jwt`, an explicit supported
  `response_mode` (`direct_post` or `direct_post.jwt`), and URL-safe ASCII
  nonce and state values.
- The verified `client_id` binds the verifier; `iss` is ignored.
- Every advertised encryption key must have a unique nonempty `kid` of at most
  256 bytes.
- Aggregate VP-token data and the encoded response are limited to **1 MiB**.
- In `vp_formats_supported`, SD-JWT uses `sd-jwt_alg_values` and
  `kb-jwt_alg_values`; mdoc uses integer COSE identifiers in
  `issuerauth_alg_values` and `deviceauth_alg_values`. Advertised optional
  algorithm arrays must be nonempty. The mdoc ES256/P-256 implementation
  matches either COSE `-7` or the fully specified identifier `-9`.

### Fetching and response requirements

By-reference `request_uri` and `credential_offer_uri` fetching sends only
protocol-owned headers. Caller cookies, authentication, API keys, custom
headers and routing options are not forwarded, and the `:outbound` option is
refused for these calls and for presentation submission, because another
party wrote the address.

| Request | Required response |
| --- | --- |
| Request URI | HTTP 200, `application/oauth-authz-req+jwt` |
| Credential offer URI | HTTP 200, `application/json` |
| Presentation response | HTTP 200, a JSON object with `application/json` |

Charset parameters are accepted. Malformed and duplicate JSON are rejected.

### CBOR decoding

mdoc decoding refuses repeated map keys, including in nested maps, COSE
protected headers, and embedded mdoc items (RFC 9052 §3; RFC 8949 §5.6), and
applies byte limits and a nesting limit of **32**.

## Certifying a wallet

AttestoClient's own wallet certifications are listed in the
[README](../README.md#certification). A certification covers a versioned,
runnable implementation in the selected OID4VCI/HAIP or OID4VP/HAIP profiles,
so a wallet built on this library is certified separately. See the OpenID
Foundation's
[VCI testing instructions](https://openid.net/certification/conformance-testing-for-openid-for-verifiable-credential-issuance/)
and [VP testing instructions](https://openid.net/certification/conformance-testing-for-openid-for-verifiable-presentations/).

Run conformance against one frozen source or released dependency set. Record
the implementation versions and suite revision, and finish one complete plan
per selected profile. Review the suite's manual evidence, including the
credential format and actual displayed or disclosed contents, before filing.
