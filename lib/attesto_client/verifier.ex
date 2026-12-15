defmodule AttestoClient.Verifier do
  @moduledoc false

  alias Attesto.{JWS, Key, NumericDate, SigningAlg}
  alias AttestoClient.Discovery

  @type compact_segments :: {binary(), binary(), binary()}

  @type jwks :: %{optional(String.t()) => term()} | [map()] | map()

  @spec require_string(keyword(), atom(), term()) :: {:ok, String.t()} | {:error, term()}
  def require_string(opts, key, error),
    do: AttestoClient.InputValidation.required_string(opts, key, error)

  @spec now(keyword()) :: non_neg_integer()
  def now(opts), do: NumericDate.now(opts, default: :system, invalid_override: :fallback)

  # Validate without reading a caller's clock: key resolution may block.
  @spec validate_now_option(keyword(), keyword()) :: :ok | {:error, :invalid_time}
  def validate_now_option(opts, policy \\ []) do
    case Keyword.fetch(opts, :now) do
      :error ->
        :ok

      {:ok, value} when is_integer(value) or is_function(value, 0) ->
        :ok

      {:ok, %DateTime{}} ->
        if Keyword.get(policy, :allow_datetime, false), do: :ok, else: {:error, :invalid_time}

      _invalid ->
        {:error, :invalid_time}
    end
  end

  @spec read_now(keyword()) :: {:ok, integer()} | {:error, :invalid_time}
  def read_now(opts) do
    case Keyword.get(opts, :now) do
      clock when is_function(clock, 0) ->
        case clock.() do
          value when is_integer(value) -> {:ok, value}
          _invalid -> {:error, :invalid_time}
        end

      _value ->
        {:ok, NumericDate.now(opts, default: :system)}
    end
  rescue
    _error -> {:error, :invalid_time}
  catch
    _kind, _reason -> {:error, :invalid_time}
  end

  @spec accepted_algs(keyword(), [SigningAlg.alg()]) ::
          {:ok, [SigningAlg.alg()]} | {:error, :unsupported_alg}
  def accepted_algs(opts, default \\ SigningAlg.allowed()) do
    case Keyword.get(opts, :accepted_algs) do
      nil ->
        {:ok, default}

      algs when is_list(algs) and algs != [] ->
        if Enum.all?(algs, &(&1 in SigningAlg.allowed())),
          do: {:ok, algs},
          else: {:error, :unsupported_alg}

      _other ->
        {:error, :unsupported_alg}
    end
  end

  @spec resolve_jwks(keyword(), String.t()) ::
          {:ok, [map()]}
          | {:error,
             :invalid_jwks
             | :invalid_metadata
             | :issuer_mismatch
             | Discovery.error()}
  def resolve_jwks(opts, issuer) do
    case Keyword.fetch(opts, :jwks) do
      {:ok, jwks} -> normalize_jwks(jwks)
      :error -> fetch_jwks(opts, issuer)
    end
  end

  @spec verify_signature(String.t(), [map()], [SigningAlg.alg()], keyword()) ::
          {:ok, map(), map(), JOSE.JWK.t()}
          | {:error,
             :invalid_token
             | :unsupported_alg
             | :unsupported_critical_header
             | :invalid_signature
             | :ambiguous_key
             | :missing_kid
             | :weak_key}
  def verify_signature(jwt, keys, accepted_algs, opts \\ [])

  def verify_signature(jwt, keys, accepted_algs, opts)
      when is_binary(jwt) and is_list(keys) and is_list(accepted_algs) and is_list(opts) do
    with {:ok, header} <-
           JWS.protected_header(jwt,
             error: :invalid_token,
             crit_error: :unsupported_critical_header
           ),
         :ok <- check_algorithm(header, accepted_algs),
         :ok <- Key.validate_kid(keys, Map.get(header, "kid"), opts),
         {:ok, candidate} <- verification_candidate(keys, header, accepted_algs, opts),
         {:ok, claims, {_kid, _alg, verified_jwk}} <-
           JWS.verify_strict(jwt, [candidate],
             accepted_algs: accepted_algs,
             fapi?: Keyword.get(opts, :enforce_fapi_alg_policy, false),
             terminal_error: :invalid_signature,
             malformed_error: :invalid_token,
             malformed_result: :halt,
             claims_map?: true,
             return_key?: true
           ) do
      {:ok, claims, header, verified_jwk}
    end
  rescue
    _error -> {:error, :invalid_token}
  catch
    _kind, _reason -> {:error, :invalid_token}
  end

  def verify_signature(_jwt, _keys, _accepted_algs, _opts), do: {:error, :invalid_token}

  @doc """
  True when `jwt` parses as a compact JWS whose JOSE header `alg` is `"none"`.
  """
  @spec unsigned?(String.t()) :: boolean()
  def unsigned?(jwt) when is_binary(jwt) do
    match?({:ok, %{"alg" => "none"}}, peek_header(jwt))
  end

  def unsigned?(_jwt), do: false

  @doc """
  Decode an **unsigned** (`alg: "none"`) JWT without signature verification,
  returning `{:ok, claims, header}`.

  The compact form must be canonical, the header `alg` must be exactly
  `"none"`, and the signature part must be empty (RFC 7519 §6.1) - a token
  that carries a signature alongside `alg: "none"` is rejected. Callers gate
  this behind an explicit opt-in; it exists for the OIDC Core §3.1.3.7 case
  where a code-flow client registered `id_token_signed_response_alg` `none`
  and TLS server authentication stands in for the signature.
  """
  @spec decode_unsigned(String.t()) :: {:ok, map(), map()} | {:error, :invalid_token}
  def decode_unsigned(jwt) when is_binary(jwt) do
    with {:ok, %{signature_segment: ""}} <-
           JWS.decode_compact(jwt, canonical: true, allow_empty_signature: true),
         {:ok, %{"alg" => "none"} = header} <-
           JWS.protected_header(jwt,
             canonical: true,
             allow_empty_signature: true,
             error: :invalid_token,
             crit_error: :invalid_token
           ),
         {:ok, claims} <- JWS.peek_json(jwt, :payload, canonical: true) do
      {:ok, claims, header}
    else
      _other -> {:error, :invalid_token}
    end
  end

  def decode_unsigned(_jwt), do: {:error, :invalid_token}

  # The core JWT VC and request-object verifiers reject a set with malformed
  # entries. Screen each entry before handing them the original usable JWKs.
  @doc false
  def usable_signature_jwks(%{"keys" => keys} = jwks) when is_list(keys),
    do: %{jwks | "keys" => usable_signature_jwks(keys)}

  def usable_signature_jwks(keys) when is_list(keys) do
    Enum.filter(keys, fn key ->
      JWS.verification_candidates([key], malformed_key: :skip) != []
    end)
  end

  def usable_signature_jwks(key), do: key

  @spec normalize_jwks(jwks()) :: {:ok, [map()]} | {:error, :invalid_jwks}
  def normalize_jwks(%{"keys" => keys}) when is_list(keys), do: normalize_jwks(keys)
  def normalize_jwks(%{"keys" => _invalid}), do: {:error, :invalid_jwks}

  def normalize_jwks([_ | _] = keys) do
    case Enum.filter(keys, &plain_nonempty_map?/1) do
      [] -> {:error, :invalid_jwks}
      maps -> {:ok, maps}
    end
  end

  def normalize_jwks([]), do: {:error, :invalid_jwks}

  def normalize_jwks(%{} = jwk) do
    if plain_nonempty_map?(jwk), do: {:ok, [jwk]}, else: {:error, :invalid_jwks}
  end

  def normalize_jwks(_other), do: {:error, :invalid_jwks}

  defp plain_nonempty_map?(value),
    do: is_map(value) and not is_struct(value) and map_size(value) > 0

  @doc false
  @spec validate_verification_keys([map()], [SigningAlg.alg()]) ::
          :ok | {:error, :invalid_jwks}
  def validate_verification_keys(keys, accepted_algs)
      when is_list(keys) and is_list(accepted_algs) do
    if Enum.any?(keys, &usable_verification_key?(&1, accepted_algs)),
      do: :ok,
      else: {:error, :invalid_jwks}
  end

  defp fetch_jwks(opts, issuer) do
    with {:ok, jwks_uri} <- jwks_uri(opts, issuer),
         {:ok, jwks} <- Discovery.fetch_jwks(jwks_uri, discovery_opts(opts)) do
      normalize_jwks(jwks)
    end
  end

  defp jwks_uri(opts, issuer) do
    cond do
      is_binary(Keyword.get(opts, :jwks_uri)) ->
        {:ok, Keyword.fetch!(opts, :jwks_uri)}

      is_map(Keyword.get(opts, :metadata)) ->
        Discovery.jwks_uri(Keyword.fetch!(opts, :metadata), issuer)

      true ->
        with {:ok, metadata} <- Discovery.fetch(issuer, discovery_opts(opts)) do
          Discovery.jwks_uri(metadata, issuer)
        end
    end
  end

  defp discovery_opts(opts) do
    opts
    |> Keyword.take([
      :attesto_context,
      :well_known,
      :req_options,
      :resolver,
      :outbound,
      :max_response_bytes,
      :timeout
    ])
    |> Enum.reject(fn {_key, value} -> is_nil(value) end)
  end

  @doc false
  @spec peek_header(String.t()) :: {:ok, map()} | {:error, :invalid_token}
  def peek_header(jwt) do
    case JWS.peek_json(jwt, :protected, canonical: true) do
      {:ok, header} -> {:ok, header}
      {:error, _reason} -> {:error, :invalid_token}
    end
  end

  defp usable_verification_key?(key, accepted_algs) do
    strict_key_metadata?(key) and
      Enum.any?(accepted_algs, fn alg ->
        match?(
          [_],
          JWS.verification_candidates(
            [key],
            candidate_opts(alg, accepted_algs)
          )
        )
      end)
  end

  defp check_algorithm(%{"alg" => alg}, accepted_algs) when is_binary(alg),
    do: if(alg in accepted_algs, do: :ok, else: {:error, :unsupported_alg})

  defp check_algorithm(_header, _accepted_algs), do: {:error, :invalid_signature}

  defp verification_candidate(keys, %{"alg" => alg} = header, accepted_algs, opts) do
    kid = Map.get(header, "kid")
    strict_keys = Enum.filter(keys, &strict_key_metadata?/1)

    case JWS.verification_candidates(strict_keys, candidate_opts(alg, accepted_algs, kid)) do
      [] ->
        if SigningAlg.valid_verification_algorithms?(accepted_algs) and
             Enum.any?(strict_keys, &weak_rsa_key?(&1, alg, kid)),
           do: {:error, :weak_key},
           else: {:error, :invalid_signature}

      [_one, _two | _rest] ->
        {:error, :ambiguous_key}

      [candidate] ->
        enforce_candidate_policy(candidate, accepted_algs, opts)
    end
  end

  defp weak_rsa_key?(%{"kty" => "RSA"} = key, alg, kid) do
    (is_nil(kid) or Map.get(key, "kid") === kid) and
      Key.verification_jwk(key, alg: alg) == {:error, :weak_key} and
      match?({:ok, _jwk}, Key.verification_jwk(key, alg: alg, minimum_rsa_bits: 1))
  end

  defp weak_rsa_key?(_key, _alg, _kid), do: false

  defp enforce_candidate_policy({_kid, alg, jwk} = candidate, accepted_algs, opts) do
    if Keyword.get(opts, :enforce_fapi_alg_policy, false) and
         not Enum.any?(SigningAlg.verification_algs(alg, jwk), fn alg ->
           alg in accepted_algs and SigningAlg.fapi_compatible?(alg, jwk)
         end),
       do: {:error, :invalid_signature},
       else: {:ok, candidate}
  end

  # Core treats an explicit JSON null like an absent optional JWK member. The
  # client historically rejects present-but-null `use`/`alg`/`key_ops` and
  # non-string key operations, so retain that stricter remote-JWKS boundary
  # before handing candidate construction and cryptographic checks to core.
  defp strict_key_metadata?(key) do
    optional_sig_use?(Map.fetch(key, "use")) and
      optional_alg?(Map.fetch(key, "alg")) and
      optional_verify_ops?(Map.fetch(key, "key_ops"))
  end

  defp optional_sig_use?(:error), do: true
  defp optional_sig_use?({:ok, "sig"}), do: true
  defp optional_sig_use?(_other), do: false

  defp optional_alg?(:error), do: true
  defp optional_alg?({:ok, alg}), do: is_binary(alg) and alg != ""

  defp optional_verify_ops?(:error), do: true

  defp optional_verify_ops?({:ok, ops}) when is_list(ops),
    do: Enum.all?(ops, &is_binary/1) and "verify" in ops

  defp optional_verify_ops?(_other), do: false

  defp candidate_opts(alg, accepted_algs, kid \\ nil) do
    [
      alg: alg,
      accepted_algs: accepted_algs,
      kid: kid,
      ambiguous_kid: :allow,
      malformed_key: :skip
    ]
  end
end
