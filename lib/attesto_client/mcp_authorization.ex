defmodule AttestoClient.MCPAuthorization do
  @moduledoc """
  MCP authorization policy over the generic OAuth client primitives.

  This module implements the authorization requirements of MCP 2026-07-28
  without introducing an MCP authorization profile. The existing profiles
  bind OAuth security bundles such as HAIP and FAPI; MCP
  instead coordinates protected-resource discovery, authorization-server
  discovery, registration selection, scope escalation, and access-token use.

  `discover/2` follows an RFC 9728 `resource_metadata` challenge pointer when
  present. Otherwise it tries the path-specific Protected Resource Metadata
  URL and then the origin-root URL. It follows the advertised issuer through
  all required RFC 8414 / OpenID Connect metadata candidates, validates exact
  resource and issuer identity, and requires an explicit S256 PKCE capability.

  Client registrations remain application data. `select_registration/2`
  chooses, in order, a registration already bound to the selected issuer, a
  pre-registration for that issuer, a validated Client ID Metadata Document,
  opt-in Dynamic Client Registration, then a host prompt callback. It never
  sends credentials to an issuer other than the one they are bound to. The
  returned `Registration` is what the host persists.

  `start/4`, `callback/5`, and `refresh/6` delegate the OAuth wire operations
  to `AttestoClient.AuthorizationCode` and `AttestoClient.Token`. They pin the
  discovered issuer and metadata, send the MCP resource on authorization and
  token requests, retain requested scopes when the token response omits them,
  and support both Bearer and RFC 9449 DPoP-bound access tokens. A resource
  advertising `dpop_bound_access_tokens_required: true` is failed locally
  unless the caller supplies a DPoP key. This package does not implement the MCP
  JSON-RPC transport; `authorization_header/2`, `authorization_headers/5`, and
  `step_up/3` provide the transport-facing policy points.
  """

  alias Attesto.ClientIdMetadata
  alias AttestoClient.AuthorizationCode
  alias AttestoClient.Discovery
  alias AttestoClient.DPoP
  alias AttestoClient.DynamicClientRegistration
  alias AttestoClient.MCPAuthorization.Registration
  alias AttestoClient.RefreshResult
  alias AttestoClient.Token
  alias AttestoClient.TokenSet
  alias AttestoClient.WWWAuthenticate

  @default_scope_retries 2

  @enforce_keys [
    :resource,
    :resource_metadata,
    :issuer,
    :authorization_server,
    :scopes
  ]
  @derive {Inspect, only: [:resource, :issuer, :scopes, :scope_attempts]}
  defstruct @enforce_keys ++ [scope_attempts: 0]

  @type t :: %__MODULE__{
          resource: String.t(),
          resource_metadata: map(),
          issuer: String.t(),
          authorization_server: map(),
          scopes: [String.t()],
          scope_attempts: non_neg_integer()
        }

  @type error ::
          :authorization_server_changed
          | :client_registration_required
          | :invalid_client_id_metadata
          | :invalid_client_metadata
          | :invalid_challenge
          | :invalid_dynamic_registration
          | :invalid_offline_access
          | :invalid_pre_registered_clients
          | :invalid_prompt
          | :invalid_registration
          | :invalid_registration_response
          | :invalid_scope_retry_limit
          | :invalid_scopes
          | :invalid_token_type
          | :missing_pkce_support
          | :not_insufficient_scope
          | :resource_request_mismatch
          | :scope_retry_limit
          | :token_binding_mismatch
          | :unsupported_token_endpoint_auth_method
          | :unsupported_token_type
          | Discovery.error()
          | term()

  @doc """
  Discover and validate the authorization context for an MCP `resource`.

  Discovery and transport options are those of
  `AttestoClient.Discovery.authorization_server/2`. `:www_authenticate` may
  carry both the Protected Resource Metadata pointer and an initial `scope`.
  `offline_access: true` requests refresh-token access only when the selected
  authorization server advertises that scope; otherwise it is omitted.
  """
  @spec discover(String.t(), keyword()) :: {:ok, t()} | {:error, error()}
  def discover(resource, opts \\ [])

  def discover(resource, opts) when is_binary(resource) and is_list(opts) do
    with :ok <- AttestoClient.Outbound.validate(opts),
         {:ok, opts} <- oauth_challenge_options(opts),
         {:ok, offline_access?} <- offline_access(opts),
         {:ok, resolution} <- discover_resolution(resource, opts),
         :ok <- validate_mcp_metadata(resolution, opts),
         {:ok, scopes} <- initial_scopes(resolution, opts, offline_access?) do
      {:ok,
       %__MODULE__{
         resource: Map.fetch!(resolution.resource, "resource"),
         resource_metadata: resolution.resource,
         issuer: resolution.issuer,
         authorization_server: resolution.authorization_server,
         scopes: scopes
       }}
    end
  end

  def discover(_resource, _opts), do: {:error, :invalid_resource}

  @doc """
  Select client registration for a discovered authorization server.

  Options:

    * `:registration` - a previously persisted `Registration`.
    * `:pre_registered` - a map keyed by exact issuer. Values carry
      `:client_id` and optional `:client_auth` (default `:none`).
    * `:client_id_metadata` - a map carrying `:client_id`, the decoded
      `:document`, and optional `:client_auth`. It is considered only when the
      server advertises `client_id_metadata_document_supported: true`.
    * `:dynamic_registration` - opt in with a keyword list or map containing
      `:client_name`, non-empty `:redirect_uris`, and `:application_type`
      (`:native`, `:web`, or the corresponding string). The registration
      endpoint is used only when advertised by the selected server.
    * `:prompt` - a two-arity callback receiving issuer and validated server
      metadata. It may return `{:ok, credentials}`, `credentials`, or `:error`.

  The priority is existing/current pre-registration, configured
  pre-registration, CIMD, dynamic registration, then prompt. Credentials are
  checked against the server's advertised token-endpoint authentication
  methods. Dynamic registration is intentionally opt-in because it creates
  state at the authorization server.
  """
  @spec select_registration(t(), keyword()) ::
          {:ok, Registration.t()} | {:error, error()}
  def select_registration(context, opts \\ [])

  def select_registration(%__MODULE__{} = context, opts) when is_list(opts) do
    previous = Keyword.get(opts, :registration)

    with :ok <- validate_optional_registration(previous),
         {:ok, pre_registered} <- pre_registered(opts),
         {:ok, result} <-
           choose_registration(context, previous, pre_registered, opts),
         :ok <- validate_auth_method(result, context.authorization_server) do
      {:ok, result}
    end
  end

  def select_registration(_context, _opts), do: {:error, :invalid_registration}

  @doc """
  Start MCP authorization with the selected registration.

  The context's resource, issuer, metadata and scopes, and the registration's
  client identity and authentication are authoritative. Remaining options are
  forwarded to `AttestoClient.AuthorizationCode.start/2`; notably the host
  supplies `:redirect_uri`, `:browser_binding`, transaction lifetime, storage,
  and transport configuration.

  ## Authorization server mix-up

  The MCP server chooses the authorization server, so a client that connects to
  more than one server needs a defence against mix-up (RFC 9700 §4.4): a
  hostile authorization server can send the browser on to an honest one and
  then receive the honest server's code. The MCP specification compares a
  returned `iss` with the recorded issuer and refuses a missing one only when
  the server's metadata advertises support. A hostile server does not advertise
  it, and an honest server that never sends `iss` leaves nothing to compare.

  Close that gap in one of two ways:

    * Use a different `:redirect_uri` for each issuer, and pass `callback/5`
      only the context whose redirect URI received the response. This works
      with every authorization server.
    * Pass `require_response_issuer: true`. Authorization servers that do not
      advertise `iss` are then refused with
      `{:error, :response_issuer_not_supported}`. The MCP specification
      recommends `iss` but does not yet require it, so this is not the default.
  """
  @spec start(t(), Registration.t(), AuthorizationCode.transaction_target(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def start(%__MODULE__{} = context, %Registration{} = registration, store, opts)
      when is_list(opts) do
    with :ok <- registration_matches(context, registration),
         :ok <- validate_auth_method(registration, context.authorization_server),
         :ok <- require_dpop_key(context, opts),
         {:ok, opts} <- dpop_options(context, opts, :flow) do
      AuthorizationCode.start(store, oauth_options(context, registration, opts))
    end
  end

  def start(_context, _registration, _store, _opts), do: {:error, :invalid_registration}

  @doc """
  Complete MCP authorization and require a supported access-token type.

  Callback validation is performed by `AuthorizationCode.callback/3` before the
  code is redeemed. A returned `iss` must equal the recorded issuer exactly. A
  missing `iss` is refused only when the server's metadata advertises support or
  `start/4` was given `require_response_issuer: true`; see `start/4`.
  """
  @spec callback(
          t(),
          Registration.t(),
          AuthorizationCode.transaction_target(),
          map() | String.t(),
          keyword()
        ) ::
          {:ok, %{tokens: TokenSet.t(), id_token_claims: nil}} | {:error, term()}
  def callback(%__MODULE__{} = context, %Registration{} = registration, store, response, opts)
      when is_list(opts) do
    with :ok <- registration_matches(context, registration),
         :ok <- validate_auth_method(registration, context.authorization_server),
         :ok <- require_dpop_key(context, opts),
         {:ok, opts} <- dpop_options(context, opts, :flow),
         {:ok, result} <-
           AuthorizationCode.callback_bound(
             store,
             response,
             %{
               issuer: context.issuer,
               client_id: registration.client_id,
               protocol: :oauth,
               resources: [context.resource]
             },
             Keyword.put(opts, :client_auth, registration.client_auth)
           ),
         :ok <- supported_token(context, result.tokens) do
      {:ok, result}
    end
  end

  def callback(_context, _registration, _store, _response, _opts),
    do: {:error, :invalid_registration}

  @doc """
  Refresh an MCP token through the generic single-flight coordinator.

  The plain OAuth mode skips OIDC subject and JWKS processing. The retained MCP
  resource is repeated, the registration stays issuer-bound, and the result
  must be Bearer or locally bound to the retained DPoP key.
  """
  @spec refresh(t(), Registration.t(), GenServer.server(), term(), TokenSet.t(), keyword()) ::
          {:ok, RefreshResult.t()} | {:error, term()}
  def refresh(
        %__MODULE__{} = context,
        %Registration{} = registration,
        coordinator,
        key,
        %TokenSet{} = tokens,
        opts
      )
      when is_list(opts) do
    with :ok <- registration_matches(context, registration),
         :ok <- validate_auth_method(registration, context.authorization_server),
         :ok <- token_matches(context, registration, tokens),
         :ok <- supported_token(context, tokens),
         :ok <- require_dpop_key(context, opts),
         {:ok, opts} <- dpop_options(context, opts, :flow),
         refresh_opts =
           Keyword.merge(opts,
             protocol: :oauth,
             token_endpoint: context.authorization_server["token_endpoint"],
             issuer: context.issuer,
             client_id: registration.client_id,
             client_auth: registration.client_auth,
             resource: context.resource
           ),
         {:ok, %RefreshResult{} = result} <-
           Token.refresh(coordinator, key, tokens, refresh_opts),
         :ok <- supported_token(context, result.tokens) do
      {:ok, result}
    end
  end

  def refresh(_context, _registration, _coordinator, _key, _tokens, _opts),
    do: {:error, :invalid_registration}

  @doc """
  Build a Bearer Authorization header for core MCP authorization.

  The token type is compared case-insensitively as OAuth requires, while the
  emitted scheme uses the registered `Bearer` spelling. DPoP tokens require a
  per-request proof and are deliberately rejected here; use
  `authorization_headers/5` for those. The token set must be
  retained for this context's exact issuer and sole MCP resource; this prevents
  accidentally sending one server's token to another server. This function does
  not check a request URL; call `authorization_headers/5` to verify the request
  URL against the context's protected resource.
  """
  @spec authorization_header(t(), TokenSet.t()) ::
          {:ok, {String.t(), String.t()}}
          | {:error, :unsupported_token_type | :token_binding_mismatch}
  def authorization_header(%__MODULE__{} = context, %TokenSet{} = tokens) do
    with :ok <- token_matches_context(context, tokens),
         :ok <- bearer_allowed(context),
         :ok <- bearer_token(tokens) do
      {:ok, {"authorization", "Bearer " <> tokens.access_token}}
    end
  end

  def authorization_header(_context, _tokens), do: {:error, :token_binding_mismatch}

  @doc """
  Build the access-token headers for one MCP resource request.

  Bearer tokens return only the registered `Bearer` Authorization scheme. A
  DPoP token requires `:dpop` with the same private key used at the token
  endpoint and returns both `Authorization: DPoP ...` and a fresh `DPoP` proof
  bound to `method`, `url`, and the access token. `:dpop_nonce`, `:alg`,
  `:kid`, `:now`, `:jti`, and `:post_quantum` are forwarded to
  `AttestoClient.DPoP.proof/4`.
  If a resource answers `use_dpop_nonce`, call this function again with the
  validated server nonce; a proof is never reused.

  The request URL must remain bound to the context's protected resource. A
  resource URL with a path permits only that exact path (with an optional
  request query); an origin resource permits any path on that exact origin.
  This check applies to Bearer and DPoP tokens, so neither can be sent to an
  unrelated endpoint accidentally. Loopback HTTP requires the documented
  `outbound: [allow_loopback_http: true]`; `allow_http: true` remains an
  equivalent compatibility option for this function only.

  When protected-resource metadata publishes
  `dpop_signing_alg_values_supported`, the locally selected proof algorithm
  must be in that list. Absence of the member does not imply a default.
  """
  @spec authorization_headers(t(), TokenSet.t(), String.t(), String.t(), keyword()) ::
          {:ok, [{String.t(), String.t()}]} | {:error, term()}
  def authorization_headers(context, tokens, method, url, opts \\ [])

  def authorization_headers(
        %__MODULE__{} = context,
        %TokenSet{} = tokens,
        method,
        url,
        opts
      )
      when is_binary(method) and is_binary(url) and is_list(opts) do
    with :ok <- token_matches_context(context, tokens),
         :ok <- supported_token(context, tokens),
         :ok <- resource_request(context.resource, url, opts),
         :ok <- reject_bearer_dpop_option(tokens, opts),
         {:ok, allow_loopback_http?} <- allow_loopback_http(opts),
         opts = Keyword.put(opts, :allow_http, allow_loopback_http?),
         {:ok, opts} <- dpop_options(context, opts, :resource),
         do: access_token_headers(context, tokens, method, url, opts)
  end

  def authorization_headers(_context, _tokens, _method, _url, _opts),
    do: {:error, :token_binding_mismatch}

  @doc """
  Apply one MCP insufficient-scope challenge to an authorization context.

  The challenged scopes are unioned with every scope previously requested.
  `:max_scope_retries` defaults to #{@default_scope_retries}; once reached, the
  result is `{:error, :scope_retry_limit}`. A challenge without
  `error="insufficient_scope"` and a valid non-empty `scope` is not acted on.
  """
  @spec step_up(t(), String.t() | [String.t() | map()], keyword()) ::
          {:ok, t()} | {:error, error()}
  def step_up(context, www_authenticate, opts \\ [])

  def step_up(%__MODULE__{} = context, www_authenticate, opts) when is_list(opts) do
    with {:ok, limit} <- scope_retry_limit(opts),
         :ok <- below_scope_retry_limit(context.scope_attempts, limit),
         {:ok, challenged} <- insufficient_scope_challenge(www_authenticate) do
      {:ok,
       %{
         context
         | scopes: ordered_union(context.scopes, challenged),
           scope_attempts: context.scope_attempts + 1
       }}
    end
  end

  def step_up(_context, _www_authenticate, _opts), do: {:error, :invalid_scopes}

  defp discover_resolution(resource, opts) do
    opts =
      if root_fallback?(opts),
        do: Keyword.put(opts, :resource_well_known, :path_then_root),
        else: opts

    Discovery.authorization_server(resource, opts)
  end

  defp root_fallback?(opts) do
    not Keyword.has_key?(opts, :metadata_url) and
      not Keyword.has_key?(opts, :resource_well_known) and
      not challenge_metadata_pointer?(Keyword.get(opts, :www_authenticate, []), opts)
  end

  defp challenge_metadata_pointer?(headers, opts) do
    match?(
      {:ok, _url},
      WWWAuthenticate.resource_metadata(headers,
        allow_loopback_http: AttestoClient.Outbound.allow_loopback_http?(opts)
      )
    )
  end

  defp oauth_challenge_options(opts) do
    case Keyword.fetch(opts, :www_authenticate) do
      :error ->
        {:ok, opts}

      {:ok, headers} ->
        with {:ok, challenges} <- oauth_challenges(headers) do
          challenges = Enum.filter(challenges, &(&1.scheme in ["bearer", "dpop"]))
          {:ok, Keyword.put(opts, :www_authenticate, challenges)}
        end
    end
  end

  defp validate_mcp_metadata(resolution, opts) do
    validation_opts =
      opts
      |> Keyword.take([:outbound])
      |> Keyword.put(:protocol, :oauth)

    with :ok <- require_s256(resolution.authorization_server),
         {:ok, _metadata} <-
           Discovery.validate_metadata(
             resolution.authorization_server,
             resolution.issuer,
             validation_opts
           ),
         do: :ok
  end

  defp require_s256(%{"code_challenge_methods_supported" => methods})
       when is_list(methods) do
    if "S256" in methods, do: :ok, else: {:error, :missing_pkce_support}
  end

  defp require_s256(_metadata), do: {:error, :missing_pkce_support}

  defp offline_access(opts) do
    case Keyword.get(opts, :offline_access, false) do
      value when is_boolean(value) -> {:ok, value}
      _invalid -> {:error, :invalid_offline_access}
    end
  end

  defp initial_scopes(resolution, opts, offline_access?) do
    with {:ok, selected} <- challenge_or_resource_scopes(resolution.resource, opts),
         {:ok, selected} <- validate_scopes(selected) do
      {:ok, maybe_offline_access(selected, resolution.authorization_server, offline_access?)}
    end
  end

  defp challenge_or_resource_scopes(resource_metadata, opts) do
    case oauth_challenge_scopes(Keyword.get(opts, :www_authenticate, [])) do
      {:ok, scopes} -> {:ok, scopes}
      :none -> {:ok, Map.get(resource_metadata, "scopes_supported", [])}
      {:error, :invalid_scope} -> {:error, :invalid_scopes}
    end
  end

  defp validate_scopes(scopes) when is_list(scopes) do
    if Enum.all?(scopes, &Attesto.Scope.valid_token?/1),
      do: {:ok, Enum.uniq(scopes)},
      else: {:error, :invalid_scopes}
  end

  defp validate_scopes(_invalid), do: {:error, :invalid_scopes}

  defp maybe_offline_access(scopes, _metadata, false), do: scopes

  defp maybe_offline_access(scopes, metadata, true) do
    case Map.get(metadata, "scopes_supported", []) do
      supported when is_list(supported) ->
        if "offline_access" in supported,
          do: ordered_union(scopes, ["offline_access"]),
          else: scopes

      _invalid ->
        scopes
    end
  end

  defp validate_optional_registration(nil), do: :ok
  defp validate_optional_registration(%Registration{}), do: :ok
  defp validate_optional_registration(_invalid), do: {:error, :invalid_registration}

  defp pre_registered(opts) do
    case Keyword.get(opts, :pre_registered, %{}) do
      nil -> {:ok, %{}}
      registrations when is_map(registrations) -> {:ok, registrations}
      _invalid -> {:error, :invalid_pre_registered_clients}
    end
  end

  defp choose_registration(
         context,
         %Registration{issuer: issuer, source: :client_id_metadata} = registration,
         pre_registered,
         opts
       )
       when issuer == context.issuer do
    if cimd_supported?(context.authorization_server),
      do: portable_cimd_registration(registration, context.issuer),
      else: choose_new_registration(context, registration, pre_registered, opts)
  end

  defp choose_registration(context, %Registration{issuer: issuer} = registration, _pre, _opts)
       when issuer == context.issuer do
    {:ok, registration}
  end

  defp choose_registration(context, previous, pre_registered, opts),
    do: choose_new_registration(context, previous, pre_registered, opts)

  defp choose_new_registration(context, previous, pre_registered, opts) do
    case Map.fetch(pre_registered, context.issuer) do
      {:ok, credentials} ->
        build_registration(credentials, context.issuer, :pre_registered)

      :error ->
        choose_cimd_or_dynamic_or_prompt(context, previous, opts)
    end
  end

  defp choose_cimd_or_dynamic_or_prompt(context, previous, opts) do
    cond do
      cimd_supported?(context.authorization_server) and
          match?(%Registration{source: :client_id_metadata}, previous) ->
        portable_cimd_registration(previous, context.issuer)

      cimd_supported?(context.authorization_server) and
          not is_nil(Keyword.get(opts, :client_id_metadata)) ->
        build_cimd_registration(Keyword.get(opts, :client_id_metadata), context.issuer)

      true ->
        choose_dynamic_or_prompt(context, previous, opts)
    end
  end

  defp choose_dynamic_or_prompt(context, previous, opts) do
    case Keyword.get(opts, :dynamic_registration) do
      nil ->
        choose_prompt(context, previous, opts)

      config ->
        case Map.get(context.authorization_server, "registration_endpoint") do
          endpoint when is_binary(endpoint) and endpoint != "" ->
            register_dynamic(context, endpoint, config, opts)

          _missing ->
            choose_prompt(context, previous, opts)
        end
    end
  end

  defp register_dynamic(context, endpoint, config, opts) do
    with :ok <- AttestoClient.Outbound.validate(opts),
         :ok <- AttestoClient.Outbound.check_issuer(context.issuer, opts),
         {:ok, config} <- dynamic_registration_config(config),
         {:ok, auth_method} <- dynamic_auth_method(config, context.authorization_server),
         metadata = dynamic_client_metadata(config, auth_method),
         {:ok, response} <-
           DynamicClientRegistration.register(
             endpoint,
             metadata,
             opts
             |> dynamic_transport_options()
             |> Keyword.put(:issuer, context.issuer)
           ),
         do: dynamic_registration(context.issuer, response, auth_method)
  end

  defp dynamic_registration_config(config) when is_list(config) do
    if Keyword.keyword?(config) and Enum.uniq_by(config, &elem(&1, 0)) == config,
      do: dynamic_registration_config(Map.new(config)),
      else: {:error, :invalid_dynamic_registration}
  end

  defp dynamic_registration_config(config) when is_map(config) do
    client_name = field(config, :client_name)
    redirect_uris = field(config, :redirect_uris)
    application_type = field(config, :application_type)
    requested_auth_method = field(config, :token_endpoint_auth_method)

    with true <- is_binary(client_name) and client_name != "" and String.valid?(client_name),
         {:ok, application_type} <- dynamic_application_type(application_type),
         {:ok, redirect_uris} <- dynamic_redirect_uris(redirect_uris, application_type),
         :ok <- optional_dynamic_auth_method(requested_auth_method) do
      {:ok,
       %{
         client_name: client_name,
         redirect_uris: redirect_uris,
         application_type: application_type,
         token_endpoint_auth_method: requested_auth_method
       }}
    else
      _invalid -> {:error, :invalid_dynamic_registration}
    end
  end

  defp dynamic_registration_config(_config), do: {:error, :invalid_dynamic_registration}

  defp dynamic_redirect_uris(uris, application_type) when is_list(uris) and uris != [] do
    if Enum.all?(uris, &valid_redirect_uri?(&1, application_type)),
      do: {:ok, Enum.uniq(uris)},
      else: {:error, :invalid_dynamic_registration}
  end

  defp dynamic_redirect_uris(_uris, _application_type),
    do: {:error, :invalid_dynamic_registration}

  defp valid_redirect_uri?(uri, "native"),
    do: Attesto.URI.https_identifier?(uri, allow_loopback_http: true)

  defp valid_redirect_uri?(uri, "web"), do: Attesto.URI.https_identifier?(uri)
  defp valid_redirect_uri?(_uri, _application_type), do: false

  defp dynamic_application_type(type) when type in [:native, "native"], do: {:ok, "native"}
  defp dynamic_application_type(type) when type in [:web, "web"], do: {:ok, "web"}
  defp dynamic_application_type(_type), do: {:error, :invalid_dynamic_registration}

  defp optional_dynamic_auth_method(nil), do: :ok

  defp optional_dynamic_auth_method(method)
       when method in ["none", "client_secret_basic", "client_secret_post"],
       do: :ok

  defp optional_dynamic_auth_method(_method), do: {:error, :invalid_dynamic_registration}

  defp dynamic_auth_method(%{token_endpoint_auth_method: requested}, metadata) do
    supported =
      Map.get(metadata, "token_endpoint_auth_methods_supported", ["client_secret_basic"])

    cond do
      not is_list(supported) ->
        {:error, :unsupported_token_endpoint_auth_method}

      is_binary(requested) and requested in supported ->
        {:ok, requested}

      is_binary(requested) ->
        {:error, :unsupported_token_endpoint_auth_method}

      true ->
        case Enum.find(["client_secret_basic", "client_secret_post", "none"], &(&1 in supported)) do
          nil -> {:error, :unsupported_token_endpoint_auth_method}
          method -> {:ok, method}
        end
    end
  end

  defp dynamic_client_metadata(config, auth_method) do
    %{
      "application_type" => config.application_type,
      "client_name" => config.client_name,
      "grant_types" => ["authorization_code", "refresh_token"],
      "redirect_uris" => config.redirect_uris,
      "response_types" => ["code"],
      "token_endpoint_auth_method" => auth_method
    }
  end

  defp dynamic_transport_options(opts) do
    Keyword.take(opts, [:timeout, :resolver, :outbound, :req_options])
  end

  defp dynamic_registration(issuer, %{"client_id" => client_id} = response, requested_method) do
    method = Map.get(response, "token_endpoint_auth_method", requested_method)

    with {:ok, client_auth} <- dynamic_client_auth(method, Map.get(response, "client_secret")) do
      {:ok,
       %Registration{
         issuer: issuer,
         client_id: client_id,
         client_auth: client_auth,
         source: :dynamic,
         metadata: %{"token_endpoint_auth_method" => method}
       }}
    end
  end

  defp dynamic_client_auth("none", _secret), do: {:ok, :none}

  defp dynamic_client_auth("client_secret_basic", secret)
       when is_binary(secret) and secret != "",
       do: {:ok, {:client_secret_basic, secret}}

  defp dynamic_client_auth("client_secret_post", secret)
       when is_binary(secret) and secret != "",
       do: {:ok, {:client_secret_post, secret}}

  defp dynamic_client_auth(_method, _secret), do: {:error, :invalid_registration_response}

  defp choose_prompt(context, previous, opts) do
    case Keyword.get(opts, :prompt) do
      nil ->
        if issuer_changed?(previous, context.issuer),
          do: {:error, :authorization_server_changed},
          else: {:error, :client_registration_required}

      prompt when is_function(prompt, 2) ->
        case prompt.(context.issuer, context.authorization_server) do
          {:ok, credentials} -> build_registration(credentials, context.issuer, :user)
          :error -> {:error, :client_registration_required}
          credentials -> build_registration(credentials, context.issuer, :user)
        end

      _invalid ->
        {:error, :invalid_prompt}
    end
  rescue
    _error -> {:error, :invalid_prompt}
  catch
    _kind, _reason -> {:error, :invalid_prompt}
  end

  defp issuer_changed?(%Registration{issuer: issuer}, selected), do: issuer != selected
  defp issuer_changed?(_registration, _selected), do: false

  defp build_registration(credentials, issuer, source) when is_map(credentials) do
    client_id = field(credentials, :client_id)
    client_auth = field(credentials, :client_auth, :none)

    if is_binary(client_id) and client_id != "" do
      {:ok,
       %Registration{
         issuer: issuer,
         client_id: client_id,
         client_auth: client_auth,
         source: source
       }}
    else
      {:error, :invalid_registration}
    end
  end

  defp build_registration(_credentials, _issuer, _source),
    do: {:error, :invalid_registration}

  defp build_cimd_registration(cimd, issuer) when is_map(cimd) do
    client_id = field(cimd, :client_id)
    document = field(cimd, :document)

    with true <- is_binary(client_id),
         true <- is_map(document),
         {:ok, _uri} <- ClientIdMetadata.validate_client_id(client_id),
         {:ok, metadata} <- ClientIdMetadata.validate_document(client_id, document),
         :ok <- require_cimd_client_name(metadata),
         {:ok, client_auth} <- cimd_client_auth(metadata, field(cimd, :client_auth, :none)) do
      {:ok,
       %Registration{
         issuer: issuer,
         client_id: client_id,
         client_auth: client_auth,
         source: :client_id_metadata,
         metadata: metadata
       }}
    else
      _invalid -> {:error, :invalid_client_id_metadata}
    end
  end

  defp build_cimd_registration(_cimd, _issuer), do: {:error, :invalid_client_id_metadata}

  defp portable_cimd_registration(%Registration{} = registration, issuer) do
    with true <- is_binary(registration.client_id),
         true <- is_map(registration.metadata),
         {:ok, _uri} <- ClientIdMetadata.validate_client_id(registration.client_id),
         {:ok, metadata} <-
           ClientIdMetadata.validate_document(registration.client_id, registration.metadata),
         :ok <- require_cimd_client_name(metadata),
         {:ok, client_auth} <- cimd_client_auth(metadata, registration.client_auth) do
      {:ok,
       %{
         registration
         | issuer: issuer,
           client_auth: client_auth,
           metadata: metadata
       }}
    else
      _invalid -> {:error, :invalid_client_id_metadata}
    end
  end

  defp require_cimd_client_name(%{"client_name" => name})
       when is_binary(name) and name != "",
       do: :ok

  defp require_cimd_client_name(_metadata), do: {:error, :invalid_client_id_metadata}

  defp cimd_client_auth(metadata, client_auth) do
    method = client_auth_method(client_auth)

    if method in ClientIdMetadata.auth_methods(metadata),
      do: {:ok, client_auth},
      else: {:error, :unsupported_token_endpoint_auth_method}
  end

  defp cimd_supported?(metadata),
    do: metadata["client_id_metadata_document_supported"] == true

  defp registration_matches(context, %Registration{issuer: issuer}) do
    if issuer == context.issuer,
      do: :ok,
      else: {:error, :authorization_server_changed}
  end

  defp validate_auth_method(%Registration{client_auth: client_auth}, metadata) do
    method = client_auth_method(client_auth)

    supported =
      Map.get(metadata, "token_endpoint_auth_methods_supported", ["client_secret_basic"])

    if is_binary(method) and is_list(supported) and method in supported,
      do: :ok,
      else: {:error, :unsupported_token_endpoint_auth_method}
  end

  defp client_auth_method(:none), do: "none"

  defp client_auth_method({:client_secret_basic, secret}) when is_binary(secret) and secret != "",
    do: "client_secret_basic"

  defp client_auth_method({:client_secret_post, secret}) when is_binary(secret) and secret != "",
    do: "client_secret_post"

  defp client_auth_method({:private_key_jwt, _key}), do: "private_key_jwt"

  defp client_auth_method({:private_key_jwt, _key, opts}) when is_list(opts),
    do: "private_key_jwt"

  defp client_auth_method(_invalid), do: nil

  defp field(map, key, default \\ nil) do
    Map.get(map, key, Map.get(map, Atom.to_string(key), default))
  end

  defp oauth_options(context, registration, opts) do
    Keyword.merge(opts,
      protocol: :oauth,
      issuer: context.issuer,
      metadata: context.authorization_server,
      client_id: registration.client_id,
      client_auth: registration.client_auth,
      scopes: context.scopes,
      resource: context.resource
    )
  end

  defp bearer_token(%TokenSet{access_token: token, token_type: type, dpop_jkt: nil})
       when is_binary(token) and token != "" and is_binary(type) do
    if String.valid?(type) and String.downcase(type) == "bearer",
      do: :ok,
      else: {:error, :unsupported_token_type}
  end

  defp bearer_token(_tokens), do: {:error, :unsupported_token_type}

  defp supported_token(context, %TokenSet{} = tokens) do
    cond do
      bearer_token(tokens) == :ok and not dpop_required?(context) ->
        :ok

      dpop_token?(tokens) ->
        :ok

      true ->
        {:error, :unsupported_token_type}
    end
  end

  defp require_dpop_key(context, opts) do
    if dpop_required?(context) and is_nil(Keyword.get(opts, :dpop)),
      do: {:error, :missing_dpop_key},
      else: :ok
  end

  defp dpop_required?(%__MODULE__{resource_metadata: metadata}),
    do: metadata["dpop_bound_access_tokens_required"] == true

  defp bearer_allowed(context) do
    if dpop_required?(context), do: {:error, :unsupported_token_type}, else: :ok
  end

  defp dpop_token?(%TokenSet{access_token: token, token_type: type, dpop_jkt: jkt})
       when is_binary(token) and token != "" and is_binary(type) and is_binary(jkt) and jkt != "",
       do: String.valid?(type) and String.downcase(type) == "dpop"

  defp dpop_token?(_tokens), do: false

  defp dpop_options(context, opts, use) do
    case Keyword.get(opts, :dpop) do
      nil ->
        {:ok, opts}

      key ->
        with {:ok, primary, additional} <- advertised_dpop_algs(context, use),
             {:ok, alg} <- select_dpop_alg(key, opts, primary, additional) do
          {:ok, Keyword.put(opts, :alg, alg)}
        end
    end
  end

  defp advertised_dpop_algs(context, :flow) do
    with {:ok, authorization_server_algs} <-
           advertised_dpop_member(context.authorization_server),
         {:ok, resource_algs} <- advertised_dpop_member(context.resource_metadata) do
      {:ok, [authorization_server_algs], [resource_algs]}
    end
  end

  defp advertised_dpop_algs(context, :resource) do
    with {:ok, resource_algs} <- advertised_dpop_member(context.resource_metadata) do
      {:ok, [resource_algs], []}
    end
  end

  defp advertised_dpop_member(metadata) do
    case Map.fetch(metadata, "dpop_signing_alg_values_supported") do
      :error ->
        {:ok, nil}

      {:ok, values} when is_list(values) and values != [] ->
        if Enum.all?(values, &(is_binary(&1) and &1 != "")),
          do: {:ok, values},
          else: {:error, :invalid_metadata}

      {:ok, _invalid} ->
        {:error, :invalid_metadata}
    end
  end

  defp select_dpop_alg(key, opts, primary, additional) do
    case Keyword.get(opts, :alg) do
      alg when not is_nil(alg) ->
        with {:ok, resolved} <- resolve_dpop_alg(key, opts),
             true <-
               accepted_by_every_peer?(resolved, primary ++ additional) or
                 {:error, :unsupported_alg} do
          {:ok, resolved}
        end

      nil ->
        with {:ok, resolved} <- select_compatible_dpop_alg(key, opts, primary),
             :ok <- ensure_compatible_dpop_alg(key, opts, additional) do
          {:ok, resolved}
        end
    end
  end

  defp select_compatible_dpop_alg(key, opts, advertised) do
    default = DPoP.resolve_alg(key, opts)

    resolved =
      key
      |> compatible_dpop_candidates(default, opts)
      |> Enum.uniq()
      |> Enum.filter(&accepted_by_every_peer?(&1, advertised))
      |> Enum.find_value(&resolved_dpop_candidate(key, &1, opts))

    dpop_selection_result(resolved, default)
  end

  defp compatible_dpop_candidates(key, default, opts) do
    inferred = if match?({:ok, _alg}, default), do: [elem(default, 1)], else: []

    compatible =
      if is_struct(key, JOSE.JWK) or is_map(key),
        do: Attesto.SigningAlg.compatible_algs(key, Keyword.take(opts, [:post_quantum])),
        else: []

    inferred ++ compatible
  end

  defp ensure_compatible_dpop_alg(key, opts, advertised) do
    default = DPoP.resolve_alg(key, opts)

    candidates =
      key
      |> compatible_dpop_candidates(default, opts)
      |> Enum.uniq()
      |> Enum.filter(&resolved_dpop_candidate(key, &1, opts))

    if Enum.all?(advertised, fn
         nil -> true
         peer_algs -> Enum.any?(candidates, &(&1 in peer_algs))
       end),
       do: :ok,
       else: {:error, :unsupported_alg}
  end

  defp resolved_dpop_candidate(key, alg, opts) do
    case DPoP.resolve_alg(key, Keyword.put(opts, :alg, alg)) do
      {:ok, resolved} -> resolved
      _error -> nil
    end
  end

  defp dpop_selection_result(resolved, _default) when is_binary(resolved), do: {:ok, resolved}
  defp dpop_selection_result(nil, {:error, :unsupported_key}), do: {:error, :invalid_dpop_key}

  defp dpop_selection_result(nil, {:error, {:signing_failed, _reason}}),
    do: {:error, :invalid_dpop_key}

  defp dpop_selection_result(nil, _default), do: {:error, :unsupported_alg}

  defp resolve_dpop_alg(key, opts) do
    case DPoP.resolve_alg(key, opts) do
      {:ok, alg} -> {:ok, alg}
      {:error, :unsupported_key} -> {:error, :invalid_dpop_key}
      {:error, {:signing_failed, _reason}} -> {:error, :invalid_dpop_key}
      {:error, :unsupported_alg} -> {:error, :unsupported_alg}
    end
  end

  defp accepted_by_every_peer?(alg, advertised) do
    Enum.all?(advertised, fn
      nil -> true
      peer_algs -> alg in peer_algs
    end)
  end

  defp reject_bearer_dpop_option(tokens, opts) do
    if bearer_token(tokens) == :ok and not is_nil(Keyword.get(opts, :dpop)),
      do: {:error, :invalid_token_type},
      else: :ok
  end

  defp access_token_headers(context, %TokenSet{} = tokens, method, url, opts) do
    case bearer_token(tokens) do
      :ok ->
        {:ok, [{"authorization", "Bearer " <> tokens.access_token}]}

      {:error, :unsupported_token_type} ->
        dpop_access_token_headers(context, tokens, method, url, opts)
    end
  end

  defp dpop_access_token_headers(_context, %TokenSet{} = tokens, method, url, opts) do
    with {:ok, key} <- required_dpop_key(opts),
         {:ok, jkt} <- dpop_key_thumbprint(key),
         true <- jkt == tokens.dpop_jkt or {:error, :dpop_key_mismatch},
         proof_opts =
           opts
           |> Keyword.take([
             :dpop_nonce,
             :alg,
             :kid,
             :now,
             :jti,
             :post_quantum,
             :allow_http
           ])
           |> Enum.map(fn
             {:dpop_nonce, nonce} -> {:nonce, nonce}
             pair -> pair
           end)
           |> Keyword.put(:access_token, tokens.access_token)
           |> Enum.reject(fn {_key, value} -> is_nil(value) end),
         {:ok, proof} <- DPoP.proof(key, method, url, proof_opts) do
      {:ok,
       [
         {"authorization", "DPoP " <> tokens.access_token},
         {"dpop", proof}
       ]}
    end
  end

  defp required_dpop_key(opts) do
    case Keyword.get(opts, :dpop) do
      nil -> {:error, :missing_dpop_key}
      key -> {:ok, key}
    end
  end

  defp dpop_key_thumbprint(key) do
    case Attesto.Thumbprint.of_jwk(key) do
      {:ok, jkt} -> {:ok, jkt}
      _invalid -> {:error, :invalid_dpop_key}
    end
  end

  defp token_matches(context, registration, tokens) do
    if Map.get(tokens, :client_id) == registration.client_id and
         Map.get(tokens, :issuer) == context.issuer do
      token_matches_context(context, tokens)
    else
      {:error, :token_binding_mismatch}
    end
  end

  defp token_matches_context(context, tokens) do
    if Map.get(tokens, :issuer) == context.issuer and
         Map.get(tokens, :resources) == [context.resource],
       do: :ok,
       else: {:error, :token_binding_mismatch}
  end

  defp resource_request(resource, url, opts) do
    with :ok <- AttestoClient.Outbound.validate(opts),
         {:ok, allow_loopback_http?} <- allow_loopback_http(opts),
         true <-
           Attesto.URI.https_identifier?(url,
             allow_loopback_http: allow_loopback_http?
           ) or {:error, :resource_request_mismatch},
         true <- resource_url?(resource, url) or {:error, :resource_request_mismatch} do
      :ok
    end
  end

  defp allow_loopback_http(opts) do
    case Keyword.get(opts, :allow_http, false) do
      value when is_boolean(value) ->
        {:ok, value or AttestoClient.Outbound.allow_loopback_http?(opts)}

      _invalid ->
        {:error, :resource_request_mismatch}
    end
  end

  defp resource_url?(resource, url) do
    with true <- Attesto.URI.same_origin?(resource, url),
         {:ok, resource_uri} <- URI.new(resource),
         {:ok, request_uri} <- URI.new(url) do
      resource_path = Attesto.URI.normalize_path(resource_uri.path)
      request_path = Attesto.URI.normalize_path(request_uri.path)

      (resource_path == "/" or resource_path == request_path) and
        (is_nil(resource_uri.query) or resource_uri.query == request_uri.query)
    else
      _invalid -> false
    end
  end

  defp scope_retry_limit(opts) do
    case Keyword.get(opts, :max_scope_retries, @default_scope_retries) do
      limit when is_integer(limit) and limit >= 0 -> {:ok, limit}
      _invalid -> {:error, :invalid_scope_retry_limit}
    end
  end

  defp below_scope_retry_limit(attempts, limit) when attempts < limit, do: :ok
  defp below_scope_retry_limit(_attempts, _limit), do: {:error, :scope_retry_limit}

  defp insufficient_scope_challenge(headers) do
    with {:ok, challenges} <- oauth_challenges(headers) do
      challenges
      |> Enum.find(&insufficient_scope?/1)
      |> insufficient_scope_result()
    end
  end

  defp insufficient_scope?(%{
         scheme: scheme,
         params: %{"error" => "insufficient_scope", "scope" => _scope}
       })
       when scheme in ["bearer", "dpop"],
       do: true

  defp insufficient_scope?(_challenge), do: false

  defp insufficient_scope_result(nil), do: {:error, :not_insufficient_scope}

  defp insufficient_scope_result(challenge) do
    case oauth_challenge_scopes([challenge]) do
      {:ok, scopes} -> {:ok, scopes}
      _invalid -> {:error, :invalid_scopes}
    end
  end

  defp oauth_challenge_scopes(headers) do
    with {:ok, challenges} <- oauth_challenges(headers) do
      challenges
      |> Enum.find(&oauth_scope_challenge?/1)
      |> oauth_challenge_scope()
    end
  end

  defp oauth_scope_challenge?(challenge),
    do: challenge.scheme in ["bearer", "dpop"] and Map.has_key?(challenge.params, "scope")

  defp oauth_challenge_scope(nil), do: :none

  defp oauth_challenge_scope(%{params: %{"scope" => scope}}) when is_binary(scope) do
    scopes = String.split(scope, " ", trim: true)

    if scopes != [] and Enum.all?(scopes, &Attesto.Scope.valid_token?/1),
      do: {:ok, Enum.uniq(scopes)},
      else: {:error, :invalid_scope}
  end

  defp oauth_challenge_scope(_invalid), do: {:error, :invalid_scope}

  defp oauth_challenges([]), do: {:ok, []}

  defp oauth_challenges(values) when is_list(values) do
    cond do
      Enum.all?(values, &is_map/1) and Enum.all?(values, &valid_parsed_challenge?/1) ->
        {:ok,
         Enum.map(values, &Map.update!(&1, :scheme, fn scheme -> String.downcase(scheme) end))}

      Enum.all?(values, &is_binary/1) ->
        {:ok, WWWAuthenticate.parse(values)}

      true ->
        {:error, :invalid_challenge}
    end
  end

  defp oauth_challenges(nil), do: {:ok, []}

  defp oauth_challenges(headers) when is_binary(headers),
    do: {:ok, WWWAuthenticate.parse(headers)}

  defp oauth_challenges(_invalid), do: {:error, :invalid_challenge}

  defp valid_parsed_challenge?(%{scheme: scheme, params: params, token68: token68})
       when is_binary(scheme) and is_map(params) do
    valid_challenge_text?(scheme) and
      valid_challenge_token68?(token68) and
      Enum.all?(params, fn {key, _value} -> valid_challenge_text?(key) end)
  end

  defp valid_parsed_challenge?(_invalid), do: false

  defp valid_challenge_token68?(nil), do: true
  defp valid_challenge_token68?(token68) when is_binary(token68), do: String.valid?(token68)
  defp valid_challenge_token68?(_invalid), do: false

  defp valid_challenge_text?(value) when is_binary(value) and value != "",
    do: String.valid?(value)

  defp valid_challenge_text?(_invalid), do: false

  defp ordered_union(left, right) do
    Enum.reduce(right, Enum.uniq(left), fn value, acc ->
      if value in acc, do: acc, else: acc ++ [value]
    end)
  end
end
