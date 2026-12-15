defmodule AttestoClient.IDToken do
  @moduledoc """
  Verify OpenID Connect ID Tokens issued by an authorization server.

  This is the client-side mirror of `Attesto.IDToken.mint/4`. A relying party
  receives an ID Token from the server, fetches (or supplies) the server JWKS,
  and verifies the signed JWT plus the OIDC claims that bind it to the client
  and the authorization response.

  ## Checks

    * signature verifies against the issuer JWKS, selected by `kid`, with
      Attesto's supported asymmetric algorithms. A missing `kid` is refused
      with `:missing_kid` when the issuer's complete key set has more than one
      entry, even if only one is eligible. `require_kid: true` requires it
      for a single key too; the default is `false`.
    * JOSE `typ`, when present, must be `"JWT"` or `"application/jwt"`,
      case-insensitively; an access-token type such as `"at+jwt"` is rejected.
      `require_typ: true` also rejects an absent `typ` with `:unexpected_typ`.
    * `iss` equals `:issuer`, or one of `:issuer_aliases` when the caller
      opted into that deviation (see "Issuer aliases").
    * `aud` equals, or is an all-string array containing, `:client_id`. Any
      other entry must be listed in `:trusted_audiences` (see "Additional
      audiences").
    * `azp` equals `:client_id` whenever present, and is required when `aud`
      contains multiple audiences.
    * `sub`, `exp`, and `iat` are present and well-typed; `exp` must be in the
      future and `iat` / optional `nbf` must not be meaningfully in the future.
    * a supplied `:nonce` must match the token's `nonce` claim.
    * `auth_time`, when present, must not be meaningfully in the future; a
      supplied `:max_age` requires `auth_time` and enforces the age.
      `require_auth_time: true` requires the claim even without `:max_age`
      (OIDC Core §3.1.3.7 item 13), for a client that registered
      `require_auth_time` or otherwise depends on the claim. Under this option,
      a non-positive integer counts as missing (`:auth_time_required`), even
      with `:max_age`. This is a local policy, not an OIDC NumericDate rule.
    * a supplied `:max_token_age_seconds` rejects a token whose `iat` is
      older than that many seconds, plus `:clock_skew_seconds`
      (§3.1.3.7 item 10), with `{:error, :token_too_old}`. It is the option
      `AttestoClient.ResourceServer` takes, with the same rule.
    * supplied `:access_token`, `:code`, and `:state` are checked against
      `at_hash`, `c_hash`, and `s_hash` respectively using the ID Token signing
      algorithm and the verified issuer key's left-half hash construction.

  `:jwks` may be supplied directly. Otherwise the verifier can fetch through
  `AttestoClient.Discovery`: pass `:metadata`, `:jwks_uri`, or just `:issuer`
  with optional `:req_options` / `:well_known`. Those fetches happen on every
  call. To cache the keys, start an `AttestoClient.Issuer` and pass
  `issuer: {AttestoClient.Issuer, name}`: the keys come from that process,
  which refreshes them once when a token names a `kid` it does not hold, and
  the expected `iss` is the issuer the process was started with.

  ## Issuer aliases

  OIDC Core §3.1.3.7 item 2 says the issuer identifier "MUST exactly match" the
  `iss` claim, and that is what this module does by default. Some providers
  break the rule and put more than one value in `iss`. Google issues ID Tokens
  with both `https://accounts.google.com` and `accounts.google.com`; the
  second is not a valid issuer identifier at all, since it has no `https`
  scheme. `:issuer_aliases` is an opt-in interop workaround for such a
  provider: a list of extra exact strings accepted as `iss`. It deviates from
  §3.1.3.7 and is empty by default. Discovery, the JWKS, and the RFC 9207
  authorization-response `iss` check all stay pinned to `:issuer`; an alias
  only widens the comparison against the ID Token's `iss` claim.

  ## Additional audiences

  OIDC Core §3.1.3.7 item 3 says the ID Token MUST be rejected if it "contains
  additional audiences not trusted by the Client". `:trusted_audiences` is the
  list of audiences this client trusts besides itself; it is empty by
  default, so an `aud` array naming anything but `:client_id` fails with
  `{:error, :untrusted_audience}`. List an audience here only when the
  provider is known to issue ID Tokens for that party together with this
  client. The `azp` rules are unchanged: with more than one audience `azp` is
  required, and it must equal `:client_id` whenever present.

  ## Fetching keys

  Without `:jwks` (or an issuer cache) the issuer's metadata and JWKS are
  fetched over HTTPS from public addresses only. `:outbound` names a
  deliberate exception for an issuer at a private address or a loopback
  `http` development issuer; see `AttestoClient.Outbound`.

  ## Clock tolerance

  `:clock_skew_seconds` bounds how far in the future `iat`, `nbf`, and
  `auth_time` may lie. It defaults to `60`. `:expiry_leeway_seconds` is how
  long past `exp` a token is still accepted (RFC 7519 §4.1.4); it defaults to
  `0`, so an expired token is rejected at `exp`. Each is an integer from `0`
  to `300`. `AttestoClient.ResourceServer` takes the same two options with the
  same meanings.

  `:now` accepts Unix seconds, a zero-arity function returning integer Unix
  seconds, or a `DateTime` (retained for compatibility). The live clock or
  function is read after key resolution and signature verification, immediately
  before the time checks. Invalid options or function results return
  `{:error, :invalid_time}`. `:require_typ` must be a boolean; other values
  return `{:error, :invalid_require_typ}`. It defaults to `false` because OIDC
  does not require `typ` (RFC 7519 §5.1). Requiring generic JWT typing does not
  distinguish all JWT purposes (RFC 8725 §3.11).

  ## Unsigned ID Tokens (`alg: "none"`)

  The IANA JOSE registry has marked `none` Deprecated since 2026-11-16.
  By default an unsigned ID Token is rejected. OIDC Core §3.1.3.7 permits a
  client to skip signature validation only when the ID Token was received
  directly from the token endpoint over TLS **and** the client registered
  `id_token_signed_response_alg` `none`. Pass `allow_unsigned: true` to opt
  into that case: a token whose JOSE header `alg` is exactly `"none"` (with an
  empty signature part) is then accepted without signature verification, while
  **all claim checks still run**. The option has no effect on signed tokens,
  and never applies to artifacts received through the front channel.
  """

  alias Attesto.{AuthorizationRequest, NumericDate, SecureCompare, SigningAlg}
  alias AttestoClient.{ClaimValidation, Issuer, Verifier}

  @clock_skew_seconds NumericDate.default_clock_skew_seconds()
  @id_token_typ "JWT"

  @type jwks :: %{optional(String.t()) => term()} | [map()] | map()

  @type verify_opt ::
          {:issuer, String.t() | Issuer.ref()}
          | {:client_id, String.t()}
          | {:jwks, jwks()}
          | {:metadata, map()}
          | {:jwks_uri, String.t()}
          | {:nonce, String.t()}
          | {:subject, String.t()}
          | {:max_age, non_neg_integer()}
          | {:require_auth_time, boolean()}
          | {:require_typ, boolean()}
          | {:require_kid, boolean()}
          | {:max_token_age_seconds, non_neg_integer()}
          | {:issuer_aliases, [String.t()]}
          | {:trusted_audiences, [String.t()]}
          | {:outbound, AttestoClient.Outbound.t()}
          | {:clock_skew_seconds, 0..300}
          | {:expiry_leeway_seconds, 0..300}
          | {:auth_time_allowance_seconds, 0..300}
          | {:access_token, String.t()}
          | {:require_at_hash, boolean()}
          | {:code, String.t()}
          | {:require_c_hash, boolean()}
          | {:state, String.t()}
          | {:accepted_algs, [SigningAlg.alg()]}
          | {:enforce_fapi_alg_policy, boolean()}
          | {:allow_unsigned, boolean()}
          | {:now, integer() | DateTime.t() | (-> integer())}
          | {:req_options, keyword()}
          | {:well_known, AttestoClient.Discovery.well_known()}

  @type error ::
          :missing_issuer
          | :missing_client_id
          | :invalid_jwks
          | :invalid_metadata
          | :issuer_mismatch
          | :unsupported_alg
          | :invalid_token
          | :invalid_signature
          | :ambiguous_key
          | :missing_kid
          | :invalid_require_kid
          | :weak_key
          | :unsupported_critical_header
          | :unexpected_typ
          | :invalid_issuer
          | :invalid_issuer_aliases
          | :invalid_clock_skew_seconds
          | :invalid_expiry_leeway_seconds
          | :invalid_auth_time_allowance_seconds
          | :invalid_max_token_age_seconds
          | :invalid_require_auth_time
          | :invalid_require_typ
          | :invalid_time
          | :token_too_old
          | :invalid_audience
          | :invalid_trusted_audiences
          | :untrusted_audience
          | :missing_azp
          | :invalid_azp
          | :invalid_claims
          | :subject_mismatch
          | :missing_exp
          | :expired
          | :invalid_iat
          | :not_yet_valid
          | :invalid_nbf
          | :nonce_required
          | :nonce_mismatch
          | :invalid_max_age
          | :auth_time_required
          | :invalid_auth_time
          | :max_age_exceeded
          | :missing_at_hash
          | :invalid_at_hash
          | :missing_c_hash
          | :invalid_c_hash
          | :missing_s_hash
          | :invalid_s_hash
          | Issuer.refresh_error()
          | AttestoClient.Discovery.error()

  @doc """
  Verify `id_token`, returning `{:ok, claims}` or `{:error, reason}`.

  Required options:

    * `:issuer` - expected OpenID Provider issuer, or
      `{AttestoClient.Issuer, name}` to take the issuer and its keys from a
      running cache.
    * `:client_id` - this relying party's client id.

  Pass `:subject` when a later ID Token (for example, from refresh) must remain
  bound to the subject of an earlier verified ID Token.

  JWKS options:

    * `:jwks` - a JWKS map/list supplied by the caller.
    * `:metadata` - discovery metadata containing matching `issuer` and
      `jwks_uri`.
    * `:jwks_uri` - fetch only the JWKS.
    * no JWKS option - fetch discovery from `:issuer`, then fetch its JWKS;
      with an `AttestoClient.Issuer`, use its cached keys.
  """
  @spec verify(String.t(), [verify_opt()]) :: {:ok, map()} | {:error, error()}
  def verify(id_token, opts) when is_binary(id_token) and is_list(opts) do
    with :ok <- Verifier.validate_now_option(opts, allow_datetime: true),
         :ok <- validate_require_typ(opts),
         :ok <- validate_require_kid(opts),
         {:ok, opts} <- Issuer.expand_option(opts),
         {:ok, issuer} <- Verifier.require_string(opts, :issuer, :missing_issuer),
         {:ok, client_id} <- Verifier.require_string(opts, :client_id, :missing_client_id),
         :ok <- AttestoClient.Outbound.validate(opts),
         :ok <- AttestoClient.Outbound.check_issuer(issuer, opts),
         {:ok, aliases} <- issuer_aliases(opts),
         {:ok, trusted_audiences} <- trusted_audiences(opts),
         {:ok, skew} <-
           tolerance(opts, :clock_skew_seconds, @clock_skew_seconds, :invalid_clock_skew_seconds),
         {:ok, leeway} <-
           tolerance(opts, :expiry_leeway_seconds, 0, :invalid_expiry_leeway_seconds),
         {:ok, claims, header, verified_jwk} <- verify_or_decode(id_token, opts, issuer),
         :ok <- check_header_typ(header, Keyword.get(opts, :require_typ, false)),
         :ok <- check_token_purpose(claims),
         :ok <- check_issuer(claims, [issuer | aliases]),
         :ok <- check_audience_and_azp(claims, client_id, trusted_audiences),
         :ok <- check_required_claims(claims),
         :ok <- check_subject(claims, Keyword.get(opts, :subject)),
         {:ok, now} <- Verifier.read_now(opts),
         :ok <-
           ClaimValidation.expiration(claims, now,
             missing_error: :missing_exp,
             invalid_error: :missing_exp,
             expired_error: :expired,
             leeway: leeway
           ),
         :ok <-
           ClaimValidation.issued_at(claims, now,
             missing_error: :invalid_iat,
             invalid_error: :invalid_iat,
             future_error: :not_yet_valid,
             skew: skew
           ),
         :ok <-
           ClaimValidation.not_before(claims, now,
             invalid_error: :invalid_nbf,
             future_error: :not_yet_valid,
             skew: skew
           ),
         :ok <-
           ClaimValidation.issued_within(
             claims["iat"],
             now,
             Keyword.get(opts, :max_token_age_seconds),
             skew,
             too_old_error: :token_too_old,
             invalid_error: :invalid_max_token_age_seconds
           ),
         :ok <- check_nonce(claims, Keyword.get(opts, :nonce)),
         :ok <- check_max_age(claims, opts, now, skew),
         :ok <-
           check_detached_hash(
             claims,
             header,
             verified_jwk,
             "at_hash",
             :access_token,
             opts
           ),
         :ok <- check_detached_hash(claims, header, verified_jwk, "c_hash", :code, opts),
         :ok <- check_detached_hash(claims, header, verified_jwk, "s_hash", :state, opts) do
      {:ok, claims}
    end
  end

  def verify(_id_token, _opts), do: {:error, :invalid_token}

  @doc false
  # The `:issuer_aliases` option, validated: a list of non-empty strings, `[]`
  # when absent. Shared with `AttestoClient.AuthorizationCode.start/2`, which
  # pins the aliases on the transaction.
  @spec issuer_aliases(keyword()) :: {:ok, [String.t()]} | {:error, :invalid_issuer_aliases}
  def issuer_aliases(opts) when is_list(opts) do
    case Keyword.get(opts, :issuer_aliases) do
      nil ->
        {:ok, []}

      aliases when is_list(aliases) ->
        if Enum.all?(aliases, &(is_binary(&1) and &1 != "")),
          do: {:ok, aliases},
          else: {:error, :invalid_issuer_aliases}

      _invalid ->
        {:error, :invalid_issuer_aliases}
    end
  end

  # The signature path resolves the issuer JWKS and verifies against it. The
  # unsigned path is taken only under the explicit `allow_unsigned: true`
  # opt-in AND a header alg of exactly "none" (OIDC Core §3.1.3.7, token
  # endpoint over TLS); it needs no JWKS. A signed token is never affected by
  # the opt-in, and an unsigned token without the opt-in falls through to the
  # signature path, where it fails.
  defp verify_or_decode(id_token, opts, issuer) do
    if Keyword.get(opts, :allow_unsigned, false) == true and Verifier.unsigned?(id_token) do
      with {:ok, claims, header} <- Verifier.decode_unsigned(id_token),
           :ok <-
             Attesto.Key.validate_kid([], Map.get(header, "kid"),
               require_kid: Keyword.get(opts, :require_kid, false)
             ) do
        {:ok, claims, header, nil}
      end
    else
      with {:ok, algs} <- Verifier.accepted_algs(opts) do
        Issuer.verify_signature(
          id_token,
          opts,
          issuer,
          algs,
          signature_options(opts)
        )
      end
    end
  end

  defp signature_options(opts) do
    policy = if Keyword.get(opts, :require_kid, false), do: true, else: :multiple
    opts |> Keyword.take([:enforce_fapi_alg_policy]) |> Keyword.put(:require_kid, policy)
  end

  @doc false
  @spec validate_require_typ(keyword()) :: :ok | {:error, :invalid_require_typ}
  def validate_require_typ(opts),
    do: AttestoClient.InputValidation.boolean_option(opts, :require_typ, :invalid_require_typ)

  @doc false
  @spec validate_require_kid(keyword()) :: :ok | {:error, :invalid_require_kid}
  def validate_require_kid(opts),
    do: AttestoClient.InputValidation.boolean_option(opts, :require_kid, :invalid_require_kid)

  defp check_header_typ(%{"typ" => typ}, _required) do
    if Attesto.Claims.typ_matches?(typ, [@id_token_typ], normalization: :application_subtype),
      do: :ok,
      else: {:error, :unexpected_typ}
  end

  defp check_header_typ(_header, true), do: {:error, :unexpected_typ}
  defp check_header_typ(_header, false), do: :ok

  defp check_token_purpose(claims) do
    cond do
      Map.has_key?(claims, "scope") -> {:error, :unexpected_typ}
      Map.get(claims, "typ") in ["access", "refresh"] -> {:error, :unexpected_typ}
      true -> :ok
    end
  end

  # OIDC Core §3.1.3.7 item 2: `iss` MUST exactly match the issuer identifier.
  # `accepted_issuers` is that one value unless the caller opted into
  # `:issuer_aliases`.
  defp check_issuer(%{"iss" => iss}, accepted_issuers) when is_binary(iss) do
    if iss in accepted_issuers, do: :ok, else: {:error, :invalid_issuer}
  end

  defp check_issuer(_claims, _issuer), do: {:error, :invalid_issuer}

  # The `:trusted_audiences` option, validated: a list of non-empty strings,
  # `[]` when absent.
  defp trusted_audiences(opts) do
    case Keyword.get(opts, :trusted_audiences) do
      nil ->
        {:ok, []}

      audiences when is_list(audiences) ->
        if Enum.all?(audiences, &(is_binary(&1) and &1 != "")),
          do: {:ok, audiences},
          else: {:error, :invalid_trusted_audiences}

      _invalid ->
        {:error, :invalid_trusted_audiences}
    end
  end

  defp check_audience_and_azp(claims, client_id, trusted_audiences) do
    with {:ok, audience_count} <- check_audience(claims, client_id, trusted_audiences) do
      check_azp(claims, client_id, audience_count)
    end
  end

  defp check_audience(%{"aud" => aud}, client_id, _trusted) when aud == client_id, do: {:ok, 1}

  # OIDC Core §3.1.3.7 item 3: the client must be an audience, and every other
  # audience must be one the client trusts.
  defp check_audience(%{"aud" => auds}, client_id, trusted) when is_list(auds) do
    cond do
      not (Enum.all?(auds, &is_binary/1) and client_id in auds) -> {:error, :invalid_audience}
      Enum.all?(auds, &(&1 == client_id or &1 in trusted)) -> {:ok, length(auds)}
      true -> {:error, :untrusted_audience}
    end
  end

  defp check_audience(_claims, _client_id, _trusted), do: {:error, :invalid_audience}

  defp check_azp(%{"azp" => azp}, client_id, _audience_count) do
    if azp == client_id, do: :ok, else: {:error, :invalid_azp}
  end

  defp check_azp(_claims, _client_id, audience_count) when audience_count > 1,
    do: {:error, :missing_azp}

  defp check_azp(_claims, _client_id, _audience_count), do: :ok

  defp check_required_claims(claims) do
    cond do
      not non_empty_binary?(Map.get(claims, "sub")) -> {:error, :invalid_claims}
      not non_negative_integer?(Map.get(claims, "iat")) -> {:error, :invalid_iat}
      true -> :ok
    end
  end

  defp check_subject(_claims, nil), do: :ok

  defp check_subject(%{"sub" => actual}, expected)
       when is_binary(actual) and is_binary(expected) and expected != "" do
    if SecureCompare.equal?(actual, expected), do: :ok, else: {:error, :subject_mismatch}
  end

  defp check_subject(_claims, _expected), do: {:error, :subject_mismatch}

  defp check_nonce(_claims, nil), do: :ok

  defp check_nonce(claims, expected) when is_binary(expected) and expected != "" do
    case Map.get(claims, "nonce") do
      actual when is_binary(actual) ->
        if SecureCompare.equal?(actual, expected), do: :ok, else: {:error, :nonce_mismatch}

      nil ->
        {:error, :nonce_required}

      _other ->
        {:error, :nonce_mismatch}
    end
  end

  defp check_nonce(_claims, _expected), do: {:error, :nonce_mismatch}

  defp tolerance(opts, key, default, error) do
    case ClaimValidation.tolerance(opts, key, default) do
      {:ok, seconds} -> {:ok, seconds}
      :error -> {:error, error}
    end
  end

  defp check_max_age(claims, opts, now, skew) do
    with :ok <-
           AttestoClient.InputValidation.boolean_option(
             opts,
             :require_auth_time,
             :invalid_require_auth_time
           ),
         :ok <- require_positive_auth_time(claims, Keyword.get(opts, :require_auth_time, false)),
         {:ok, allowance} <-
           tolerance(opts, :auth_time_allowance_seconds, 0, :invalid_auth_time_allowance_seconds) do
      check_auth_time(claims, opts, now, skew, allowance)
    end
  end

  defp require_positive_auth_time(%{"auth_time" => value}, true)
       when is_integer(value) and value <= 0,
       do: {:error, :auth_time_required}

  defp require_positive_auth_time(_claims, _required), do: :ok

  defp check_auth_time(claims, opts, now, skew, allowance) do
    case Keyword.get(opts, :max_age) do
      nil ->
        check_unbounded_auth_time(claims, Keyword.get(opts, :require_auth_time, false), now, skew)

      max_age when is_integer(max_age) and max_age >= 0 ->
        AuthorizationRequest.check_auth_time(
          max_age,
          Map.get(claims, "auth_time"),
          now,
          future_skew: skew,
          allowance: allowance
        )

      _other ->
        {:error, :invalid_max_age}
    end
  end

  # Without `:max_age` there is no age to enforce. `require_auth_time: true`
  # still demands the claim (OIDC Core §3.1.3.7 item 13); otherwise a present
  # `auth_time` only has to be well-formed.
  defp check_unbounded_auth_time(claims, true, now, skew) do
    with {:ok, _auth_time} <- fetch_auth_time(claims, now, skew), do: :ok
  end

  defp check_unbounded_auth_time(claims, false, now, skew),
    do: check_optional_auth_time(claims, now, skew)

  defp check_optional_auth_time(%{"auth_time" => _auth_time} = claims, now, skew) do
    case fetch_auth_time(claims, now, skew) do
      {:ok, _auth_time} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  defp check_optional_auth_time(_claims, _now, _skew), do: :ok

  defp fetch_auth_time(%{"auth_time" => auth_time}, now, skew)
       when is_integer(auth_time) and auth_time >= 0 do
    if auth_time <= now + skew,
      do: {:ok, auth_time},
      else: {:error, :invalid_auth_time}
  end

  defp fetch_auth_time(%{"auth_time" => _bad}, _now, _skew), do: {:error, :invalid_auth_time}
  defp fetch_auth_time(_claims, _now, _skew), do: {:error, :auth_time_required}

  defp check_detached_hash(claims, header, verified_jwk, claim_name, opt_key, opts) do
    case Keyword.get(opts, opt_key) do
      nil ->
        :ok

      value when is_binary(value) ->
        compare_hash_claim(
          claims,
          header,
          verified_jwk,
          claim_name,
          value,
          required_hash?(claim_name, opts)
        )

      _other ->
        hash_error(claim_name)
    end
  end

  defp compare_hash_claim(claims, header, verified_jwk, claim_name, value, required?) do
    case Map.fetch(claims, claim_name) do
      {:ok, actual} when is_binary(actual) ->
        expected = SigningAlg.oidc_hash(value, Map.get(header, "alg"), verified_jwk)

        if SecureCompare.equal?(actual, expected), do: :ok, else: hash_error(claim_name)

      :error when required? ->
        missing_hash_error(claim_name)

      :error ->
        :ok

      {:ok, _malformed} ->
        hash_error(claim_name)
    end
  rescue
    _error -> hash_error(claim_name)
  end

  defp required_hash?("at_hash", opts), do: Keyword.get(opts, :require_at_hash, false) == true
  defp required_hash?("c_hash", opts), do: Keyword.get(opts, :require_c_hash, true) == true
  defp required_hash?("s_hash", _opts), do: true

  defp missing_hash_error("at_hash"), do: {:error, :missing_at_hash}
  defp missing_hash_error("c_hash"), do: {:error, :missing_c_hash}
  defp missing_hash_error("s_hash"), do: {:error, :missing_s_hash}

  defp hash_error("at_hash"), do: {:error, :invalid_at_hash}
  defp hash_error("c_hash"), do: {:error, :invalid_c_hash}
  defp hash_error("s_hash"), do: {:error, :invalid_s_hash}

  defp non_empty_binary?(value), do: is_binary(value) and value != ""
  defp non_negative_integer?(value), do: is_integer(value) and value >= 0
end
