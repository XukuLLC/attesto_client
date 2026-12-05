defmodule AttestoClient.Discovery do
  @moduledoc """
  Fetch and read OAuth 2.0 / OpenID Connect authorization-server metadata
  (RFC 8414 / OpenID Connect Discovery 1.0) and OAuth 2.0 protected resource
  metadata (RFC 9728).

  A thin lookup: it fetches the discovery document (and, separately, the JWKS)
  and returns the parsed JSON. It runs no flow and holds no state - the host
  reads the endpoint URLs and capabilities it needs (and, for verifying JARM
  responses, passes the fetched JWKS to `AttestoClient.JARM.verify/3`).

  ## Protected resources

  A resource server names the authorization servers that issue its tokens in
  its RFC 9728 metadata. `fetch_resource/2` reads that document for a resource
  identifier, and `authorization_server/2` follows it to the issuer's own
  metadata, so a client that knows only the resource URL, or has just received
  its `WWW-Authenticate` challenge, reaches the authorization and token
  endpoints without being configured with the issuer. The same transport
  rules below apply to those requests.

  ## URL construction

  By default the OpenID Connect Discovery document is fetched by appending
  `/.well-known/openid-configuration` to the issuer (OpenID Connect Discovery
  1.0 §4). Pass `well_known: :oauth_authorization_server` for the RFC 8414
  document, which is constructed differently: the well-known segment is inserted
  **before** the issuer's path component (RFC 8414 §3.1), so it is correct for
  path-based (multi-tenant) issuers.

  Connect failures are retried up to three times within the overall deadline,
  with a three-second per-attempt cap (override through `:req_options`'s
  `:connect_options` `:timeout`). `{:error, :not_sent}` means the failed request
  never started and no earlier state-changing request in the call was written.
  Earlier GET/HEAD requests do not count. This includes deadline expiry during
  connect. Other transport
  failures retain `{:error, {:transport, reason}}`; they may follow a sent
  request. No transport retry occurs after sending starts.

  ## Issuer / transport validation

    * The issuer MUST be an `https` URL with no query or fragment (RFC 8414 §2).
    * The document's own `issuer` member MUST be **identical** to the issuer it
      was fetched for (RFC 8414 §3.3 / OpenID Connect Discovery 1.0 §4.3),
      defending against a metadata mix-up. The comparison is exact - no
      trailing-slash normalisation - so a path-based issuer that ends in `/`
      (e.g. a multi-tenant issuer) must be supplied exactly as the server
      publishes it. A trailing slash is removed only when constructing the
      well-known request URL, as both specs require.
    * A JWKS is fetched only over `https`, since it is the trust root for
      verifying the authorization server's signatures.

  ## HTTP

  Requests go through [`Req`](https://hex.pm/packages/req). Pass `:req_options`
  for safe transport configuration - notably `plug:` for `Req.Test` in tests.
  The library owns the destination, method, authority, redirects, request body,
  cache policy, and TLS peer identity; conflicting options are removed or fail
  closed. Discovery and JWKS requests never carry caller credentials. Their
  overall deadline includes DNS screening and request preparation, not only the
  socket receive phase.
  """

  @oidc_segment "/.well-known/openid-configuration"
  @oauth_segment "/.well-known/oauth-authorization-server"
  @protected_resource_segment "/.well-known/oauth-protected-resource"
  @resource_string_lists ~w(authorization_servers scopes_supported bearer_methods_supported
    resource_signing_alg_values_supported dpop_signing_alg_values_supported
    authorization_details_types_supported)
  @resource_booleans ~w(dpop_bound_access_tokens_required tls_client_certificate_bound_access_tokens)
  @default_max_response_bytes 512 * 1024

  alias Attesto.OutboundTarget
  alias AttestoClient.Deadline
  alias AttestoClient.HTTPPolicy
  alias AttestoClient.Outbound
  alias AttestoClient.PinnedRequest
  alias AttestoClient.WWWAuthenticate

  @type well_known :: :openid_configuration | :oauth_authorization_server
  @type opt ::
          {:well_known, well_known()}
          | {:req_options, keyword()}
          | {:max_response_bytes, pos_integer()}
          | {:timeout, pos_integer()}
          | {:resolver,
             (charlist(), :inet | :inet6 -> {:ok, [:inet.ip_address()]} | {:error, term()})}
          | {:metadata_url, String.t()}
          | {:resource_well_known, :path | :root | :path_then_root}
          | {:www_authenticate, String.t() | [String.t()]}
          | {:issuer, String.t()}
          | {:outbound, Outbound.t()}

  @typedoc "A protected resource's metadata, the issuer selected from it, and that issuer's metadata."
  @type resolution :: %{resource: map(), issuer: String.t(), authorization_server: map()}

  @type error ::
          :invalid_issuer
          | :invalid_well_known
          | :invalid_jwks_uri
          | :issuer_mismatch
          | :invalid_metadata
          | :invalid_resource
          | :invalid_metadata_url
          | :invalid_resource_well_known
          | :resource_mismatch
          | :no_authorization_server
          | :unadvertised_authorization_server
          | {:select_authorization_server, [String.t()]}
          | :response_too_large
          | :blocked_host
          | :unsafe_transport_options
          | :invalid_timeout
          | :invalid_resolver
          | :invalid_outbound
          | :not_sent
          | :transport_error
          | :timeout
          | {:http_status, pos_integer()}
          | {:transport, term()}

  @doc """
  Fetch the authorization server's metadata for `issuer`, returning
  `{:ok, metadata}` (a string-keyed map) or `{:error, reason}`.

  `issuer` must be an `https` URL with no query or fragment. Options:
  `:well_known` (`:openid_configuration` (default) or
  `:oauth_authorization_server`) and `:req_options` (safely merged into the Req
  transport configuration as described above). `:timeout` is the overall
  discovery deadline in milliseconds, including DNS resolution and request
  preparation (default: 10 seconds). `:outbound` names deliberate exceptions
  to the HTTPS and public-address rules (`AttestoClient.Outbound`); every
  function in this module that takes options takes it.
  """
  @spec fetch(String.t(), [opt()]) :: {:ok, map()} | {:error, error()}
  def fetch(issuer, opts \\ []) when is_list(opts) do
    with :ok <- validate_issuer_identifier(issuer, opts),
         {:ok, uri, canonical} <- validate_issuer(issuer, opts),
         {:ok, well_known} <- well_known(opts),
         do: fetch_metadata_url(metadata_url(uri, well_known), canonical, opts)
  end

  @doc """
  Fetch the RFC 9728 protected resource metadata for `resource`, returning
  `{:ok, metadata}` (a string-keyed map) or `{:error, reason}`.

  `resource` is the resource identifier: an `https` URL with no fragment
  (RFC 9728 §1.2). Explicit `outbound: [allow_loopback_http: true]` also permits
  a loopback HTTP resource during local development. Without a `:metadata_url`,
  the document is requested from
  the well-known location derived from it (§3.1): the
  `/.well-known/oauth-protected-resource` segment is inserted between the host
  and the path, after any terminating slash is removed, so
  `https://rs.example/mcp` reads
  `https://rs.example/.well-known/oauth-protected-resource/mcp`. A query
  component is kept.

  Options:

    * `:metadata_url` - the URL a `WWW-Authenticate` challenge advertised in
      its `resource_metadata` parameter (§5.1);
      `AttestoClient.WWWAuthenticate.resource_metadata/1` reads it from the
      header. It must be an `https` URL without userinfo or fragment. A
      loopback HTTP pointer is accepted only for a loopback resource under the
      explicit loopback outbound exception; CIDR exceptions remain forbidden
      for challenge-selected URLs.
    * `:resource_well_known` - `:path` (the default) for the path-specific
      RFC 9728 location, or `:root` for the resource origin's root location.
      `authorization_server/2` also accepts `:path_then_root`, which retries at
      the root only when the path-specific resource document returns 404.
      `fetch_resource/2` itself always selects one location.
    * `:req_options`, `:timeout`, `:max_response_bytes`, and `:resolver` - as
      for `fetch/2`.

  The document's `resource` member must be identical to `resource` (§3.3,
  §7.3) whichever URL it was fetched from; otherwise the document is not used
  and the result is `{:error, :resource_mismatch}`. Every member of
  `authorization_servers` must be a valid issuer identifier (RFC 8414 §2),
  `jwks_uri` must be `https`, and the other registered members are
  type-checked; a violation is `{:error, :invalid_metadata}`. Unregistered
  members are kept (§3.2).
  """
  @spec fetch_resource(String.t(), [opt()]) :: {:ok, map()} | {:error, error()}
  def fetch_resource(resource, opts \\ []) when is_list(opts) do
    with {:ok, body} <- fetch_resource_document(resource, opts) do
      check_resource(body, resource, opts)
    end
  end

  defp fetch_resource_document(resource, opts) do
    with :ok <- Outbound.validate(opts),
         :ok <- maybe_refuse_outbound_for_metadata_url(resource, opts),
         :ok <- Outbound.check_issuer(resource, opts),
         {:ok, uri} <- validate_resource(resource, opts),
         {:ok, url} <- resource_metadata_url(uri, opts),
         do: get_json(url, opts)
  end

  defp maybe_refuse_outbound_for_metadata_url(resource, opts) do
    if Keyword.has_key?(opts, :metadata_url) and not local_pointer_exception?(resource, opts),
      do: Outbound.refuse(opts),
      else: :ok
  end

  @doc """
  Find the authorization server for a protected resource and fetch its
  metadata.

  Reads the resource's RFC 9728 metadata with `fetch_resource/2`, selects an
  issuer from its `authorization_servers`, and fetches that issuer's metadata
  with `fetch/2`. Returns `{:ok, %{resource: resource_metadata, issuer: issuer,
  authorization_server: issuer_metadata}}`, where the issuer metadata carries
  the `authorization_endpoint` and `token_endpoint` to use, or
  `{:error, reason}`.

  Options, in addition to those of `fetch_resource/2` and `fetch/2`:

    * `:www_authenticate` - the `WWW-Authenticate` value(s) of the 401 or 403
      response that prompted discovery. A challenge advertising a valid
      `resource_metadata` URL supplies `:metadata_url`; otherwise the
      well-known location derived from `resource` is used. An explicit
      `:metadata_url` takes precedence.
    * `:issuer` - the issuer to use when the resource advertises more than
      one. It must be among them.
    * `:resource_well_known` - `:path_then_root` tries the path-specific
      resource document first and the origin-root document only after a 404.
      At that compatibility location the document may identify the requested
      resource or its exact origin; the returned document remains
      authoritative for the resource identifier.
    * `:well_known` - which issuer document to fetch. Without it, metadata
      candidates are tried in interoperability order: RFC 8414 path insertion,
      OpenID Connect path insertion, then OpenID Connect path appending. A
      candidate is skipped only when it returns 404.

  Errors are `:no_authorization_server` when the resource advertises none,
  `{:select_authorization_server, issuers}` when it advertises several and no
  `:issuer` was given, `:unadvertised_authorization_server` when the given
  `:issuer` is not among them, and those of `fetch_resource/2` and `fetch/2`.
  `:timeout` bounds each HTTP request separately.
  """
  @spec authorization_server(String.t(), [opt()]) :: {:ok, resolution()} | {:error, error()}
  def authorization_server(resource, opts \\ []) when is_list(opts) do
    with :ok <- maybe_refuse_outbound_for_issuer(resource, opts),
         {:ok, metadata} <- fetch_authorization_resource(resource, resource_opts(opts)),
         {:ok, issuer} <- select_issuer(metadata, opts),
         {:ok, issuer_metadata} <- fetch_issuer(issuer, opts) do
      {:ok, %{resource: metadata, issuer: issuer, authorization_server: issuer_metadata}}
    end
  end

  defp fetch_authorization_resource(resource, opts) do
    case {Keyword.has_key?(opts, :metadata_url), Keyword.get(opts, :resource_well_known, :path)} do
      {false, :path_then_root} ->
        case fetch_resource(resource, Keyword.put(opts, :resource_well_known, :path)) do
          {:error, {:http_status, 404}} ->
            fetch_root_resource(resource, opts)

          result ->
            result
        end

      _single_location ->
        fetch_resource(resource, opts)
    end
  end

  # MCP's root-location compatibility form may publish the origin itself as
  # the authorization resource. Accept only that exact origin, and only after
  # the path-specific document was absent. Reuse the single fetched document
  # so a stateful metadata endpoint is not observed twice.
  defp fetch_root_resource(resource, opts) do
    root_opts = Keyword.put(opts, :resource_well_known, :root)

    with true <- distinct_root_resource_url?(resource, opts),
         {:ok, body} <- fetch_resource_document(resource, root_opts) do
      check_root_resource(body, resource, root_opts)
    else
      false -> {:error, {:http_status, 404}}
      {:error, _reason} = error -> error
    end
  end

  defp distinct_root_resource_url?(resource, opts) do
    with {:ok, uri} <- validate_resource(resource, opts),
         {:ok, path_url} <- resource_well_known_url(uri, :path),
         {:ok, root_url} <- resource_well_known_url(uri, :root) do
      path_url != root_url
    else
      _invalid -> false
    end
  end

  defp check_root_resource(body, resource, opts) do
    case check_resource(body, resource, opts) do
      {:error, :resource_mismatch} -> check_root_resource_origin(body, resource, opts)
      result -> result
    end
  end

  defp check_root_resource_origin(body, resource, opts) do
    with {:ok, origin} <- resource_origin(resource, opts) do
      check_resource(body, origin, opts)
    end
  end

  defp resource_origin(resource, opts) do
    with {:ok, uri} <- validate_resource(resource, opts) do
      {:ok, URI.to_string(%{uri | path: nil, query: nil})}
    end
  end

  defp maybe_refuse_outbound_for_issuer(resource, opts) do
    case Keyword.get(opts, :issuer) do
      issuer when is_binary(issuer) and issuer != "" ->
        :ok

      _other ->
        if(local_resource_exception?(resource, opts), do: :ok, else: Outbound.refuse(opts))
    end
  end

  @doc """
  Fetch a JWKS document from `jwks_uri` (typically the metadata's `jwks_uri`),
  returning `{:ok, jwks}` - a map with a `"keys"` list - or `{:error, reason}`.
  The URI must be `https`.
  """
  @spec fetch_jwks(String.t(), [opt()]) :: {:ok, map()} | {:error, error()}
  def fetch_jwks(jwks_uri, opts \\ []) when is_list(opts) do
    with :ok <- Outbound.validate(opts),
         {:ok, url} <- validate_https(jwks_uri, :invalid_jwks_uri, opts),
         {:ok, body} <- get_json(url, opts) do
      validate_jwks(body)
    end
  end

  @doc false
  @spec jwks_uri(map(), String.t()) ::
          {:ok, String.t()} | {:error, :issuer_mismatch | :invalid_metadata}
  def jwks_uri(%{"issuer" => issuer, "jwks_uri" => jwks_uri}, issuer)
      when is_binary(jwks_uri) and jwks_uri != "",
      do: {:ok, jwks_uri}

  def jwks_uri(%{"issuer" => _other}, _issuer), do: {:error, :issuer_mismatch}
  def jwks_uri(_metadata, _issuer), do: {:error, :invalid_metadata}

  @doc """
  Preflight an authorization-server endpoint against the URL and address
  policy. The endpoint must use HTTPS, must not contain userinfo or a fragment,
  and must not resolve to a private, loopback, or link-local address, except
  as an `:outbound` option allows (`AttestoClient.Outbound`).

  This check does not bind a later, separate socket connection to the address
  it inspected, so it is not by itself a complete SSRF defense. Prefer this
  library's request APIs, which carry the screened address through to the
  transport while retaining the original hostname for TLS and HTTP authority.

  Applications normally use this indirectly through the authorization-code,
  refresh, and revocation APIs.
  """
  @spec validate_endpoint(term(), keyword()) ::
          :ok
          | {:error,
             :invalid_endpoint
             | :blocked_host
             | :invalid_resolver
             | :invalid_outbound
             | :unsafe_transport_options}
  def validate_endpoint(endpoint, opts \\ [])

  def validate_endpoint(endpoint, opts) when is_binary(endpoint) and is_list(opts) do
    with :ok <- Outbound.validate(opts) do
      if Outbound.https_identifier?(endpoint, opts),
        do: guard_host(endpoint, opts),
        else: {:error, :invalid_endpoint}
    end
  end

  def validate_endpoint(_endpoint, _opts), do: {:error, :invalid_endpoint}

  @doc false
  # `opts` must already have passed `AttestoClient.Outbound.validate/1`.
  @spec validate_browser_endpoint(term(), keyword()) :: :ok | {:error, :invalid_endpoint}
  def validate_browser_endpoint(endpoint, opts \\ [])

  def validate_browser_endpoint(endpoint, opts) when is_binary(endpoint) and is_list(opts) do
    if Outbound.https_identifier?(endpoint, opts), do: :ok, else: {:error, :invalid_endpoint}
  end

  def validate_browser_endpoint(_endpoint, _opts), do: {:error, :invalid_endpoint}

  @doc """
  Validate an authorization-server metadata `document` for `issuer`, as
  `AttestoClient.AuthorizationCode.start/2` does before it uses one.

  `fetch/2` checks that a document was retrieved safely and names the expected
  issuer. This checks that it describes a server this library can run an
  authorization-code flow against: the required endpoints are present and
  HTTPS, the advertised lists are well-formed and include `code` and (when
  listed) `S256`, and no request endpoint carries a protocol parameter in its
  own query. It is the same function `start/2` calls, so a document accepted
  here is not refused there for its content. `start/2` can still refuse it for
  a reason that depends on the client's options, such as an ID Token signing
  algorithm the document does not list.

  Options:

    * `:protocol` - `:oidc` (the default) for OpenID Provider metadata
      (OpenID Connect Discovery §3, §4.3), or `:oauth` for RFC 8414
      authorization-server metadata, which need not carry `jwks_uri` or the
      OpenID-only members. The values are the ones `start/2` takes.
    * `:outbound` - the exceptions `start/2` will be given
      (`AttestoClient.Outbound`); with `allow_loopback_http: true` a loopback
      issuer and its loopback `http` endpoints are accepted.

  Returns `{:ok, document}`, or `{:error, reason}` with the reason `start/2`
  would give: `:invalid_issuer`, `:issuer_mismatch`, `:invalid_metadata`,
  `:invalid_endpoint`, or an endpoint-query error. An unknown `:protocol` is
  `{:error, :invalid_protocol}`, and a malformed `:outbound` is
  `{:error, :invalid_outbound}`.
  """
  @spec validate_metadata(term(), term(), keyword()) :: {:ok, map()} | {:error, term()}
  def validate_metadata(document, issuer, opts \\ [])

  def validate_metadata(document, issuer, opts) when is_list(opts) do
    with {:ok, protocol} <- metadata_protocol(opts),
         :ok <- validate_issuer_identifier(issuer, opts),
         :ok <-
           AttestoClient.OpenIDMetadata.validate_document(document, issuer, protocol, opts) do
      {:ok, document}
    end
  end

  def validate_metadata(_document, _issuer, _opts), do: {:error, :invalid_options}

  defp metadata_protocol(opts) do
    case Keyword.get(opts, :protocol, :oidc) do
      protocol when protocol in [:oidc, :oauth] -> {:ok, protocol}
      _other -> {:error, :invalid_protocol}
    end
  end

  @doc false
  # The issuer check every entry point runs first. It also settles the
  # `:outbound` option for the call: a malformed value, or
  # `allow_loopback_http` with an issuer that is not a loopback host, is
  # `:invalid_outbound`.
  @spec validate_issuer_identifier(term(), keyword()) ::
          :ok | {:error, :invalid_issuer | :invalid_outbound}
  def validate_issuer_identifier(issuer, opts \\ []) when is_list(opts) do
    with :ok <- Outbound.validate(opts),
         {:ok, _uri, _canonical} <- validate_issuer(issuer, opts) do
      Outbound.check_issuer(issuer, opts)
    end
  end

  # RFC 8414 §2: the issuer is an https URL with no query or fragment. Returns
  # the parsed URI and the issuer exactly as supplied, which is what the §3.3
  # document match compares against.
  defp validate_issuer(issuer, opts)

  defp validate_issuer(issuer, opts) when is_binary(issuer) do
    with true <- Outbound.https_identifier?(issuer, opts),
         %URI{query: nil} = uri <- URI.parse(issuer) do
      {:ok, uri, issuer}
    else
      _other -> {:error, :invalid_issuer}
    end
  end

  defp validate_issuer(_other, _opts), do: {:error, :invalid_issuer}

  # RFC 9728 §1.2: an https URL with no fragment. A query component is allowed
  # (the RFC advises against one) and travels into the derived well-known URL.
  defp validate_resource(resource, opts) when is_binary(resource) do
    if Outbound.https_identifier?(resource, opts),
      do: {:ok, URI.parse(resource)},
      else: {:error, :invalid_resource}
  end

  defp validate_resource(_other, _opts), do: {:error, :invalid_resource}

  # RFC 9728 §3.1: the well-known segment goes between the host and the path,
  # with the terminating slash removed first - the same placement RFC 8414 uses.
  defp resource_metadata_url(uri, opts) do
    case Keyword.fetch(opts, :metadata_url) do
      :error ->
        resource_well_known_url(uri, Keyword.get(opts, :resource_well_known, :path))

      {:ok, url} ->
        validate_https(url, :invalid_metadata_url, opts)
    end
  end

  defp resource_well_known_url(uri, :path) do
    {:ok, URI.to_string(%{uri | path: @protected_resource_segment <> issuer_path(uri)})}
  end

  defp resource_well_known_url(uri, :root) do
    {:ok, URI.to_string(%{uri | path: @protected_resource_segment, query: nil})}
  end

  defp resource_well_known_url(_uri, _invalid),
    do: {:error, :invalid_resource_well_known}

  # RFC 9728 §3.3 / §7.3: the document's `resource` MUST be identical to the
  # identifier the metadata was requested for, or its contents must not be
  # used. Exact comparison, as for the issuer: a slash-normalising match would
  # accept a subtly different identifier.
  defp check_resource(%{"resource" => resource} = metadata, resource, opts) do
    if valid_resource_members?(metadata, opts),
      do: {:ok, metadata},
      else: {:error, :invalid_metadata}
  end

  defp check_resource(%{"resource" => other}, _resource, _opts) when is_binary(other),
    do: {:error, :resource_mismatch}

  defp check_resource(_metadata, _resource, _opts), do: {:error, :invalid_metadata}

  defp valid_resource_members?(metadata, opts) do
    Enum.all?(@resource_string_lists, &optional_string_list?(Map.get(metadata, &1))) and
      Enum.all?(@resource_booleans, &optional_boolean?(Map.get(metadata, &1))) and
      valid_explicit_dpop_members?(metadata) and
      optional_string?(Map.get(metadata, "resource_name")) and
      valid_issuers?(Map.get(metadata, "authorization_servers"), opts) and
      optional_https?(Map.get(metadata, "jwks_uri"), opts)
  end

  # DPoP policy members affect proof and token-binding decisions. Distinguish
  # omission from an explicit JSON null so malformed policy cannot be treated
  # as if the authorization or resource server advertised no constraint.
  defp valid_explicit_dpop_members?(metadata) do
    valid_explicit_member?(
      metadata,
      "dpop_signing_alg_values_supported",
      &non_empty_string_list?/1
    ) and
      valid_explicit_member?(
        metadata,
        "dpop_bound_access_tokens_required",
        &is_boolean/1
      )
  end

  defp valid_explicit_member?(metadata, field, validator) do
    case Map.fetch(metadata, field) do
      :error -> true
      {:ok, value} -> validator.(value)
    end
  end

  defp non_empty_string_list?(values) when is_list(values) and values != [],
    do: Enum.all?(values, &(is_binary(&1) and &1 != ""))

  defp non_empty_string_list?(_value), do: false

  defp optional_string_list?(nil), do: true
  defp optional_string_list?(list) when is_list(list), do: Enum.all?(list, &is_binary/1)
  defp optional_string_list?(_other), do: false

  defp optional_boolean?(value), do: is_nil(value) or is_boolean(value)
  defp optional_string?(value), do: is_nil(value) or is_binary(value)

  defp valid_issuers?(nil, _opts), do: true

  defp valid_issuers?(issuers, opts) when is_list(issuers),
    do: Enum.all?(issuers, &match?({:ok, _uri, _canonical}, validate_issuer(&1, opts)))

  defp valid_issuers?(_other, _opts), do: false

  defp optional_https?(nil, _opts), do: true
  defp optional_https?(url, opts), do: Outbound.https_identifier?(url, opts)

  # An explicit :metadata_url wins. Otherwise a challenge's resource_metadata
  # pointer is used when it is a valid URL, and the well-known location when
  # there is none: §3.1 is always available as the fallback.
  defp resource_opts(opts) do
    with :error <- Keyword.fetch(opts, :metadata_url),
         {:ok, header} <- Keyword.fetch(opts, :www_authenticate),
         {:ok, url} <- WWWAuthenticate.resource_metadata(header, pointer_options(opts)) do
      Keyword.put(opts, :metadata_url, url)
    else
      _other -> opts
    end
  end

  defp pointer_options(opts) do
    [allow_loopback_http: Outbound.allow_loopback_http?(opts)]
  end

  defp local_pointer_exception?(resource, opts) do
    local_resource_exception?(resource, opts) and
      Keyword.has_key?(opts, :metadata_url) and
      Outbound.loopback_url?(Keyword.get(opts, :metadata_url))
  end

  defp local_resource_exception?(resource, opts) do
    case Keyword.get(opts, :outbound) do
      [allow_loopback_http: true] -> Outbound.loopback_url?(resource)
      _other -> false
    end
  end

  defp select_issuer(metadata, opts) do
    issuers = metadata |> Map.get("authorization_servers", []) |> Enum.uniq()

    case {Keyword.get(opts, :issuer), issuers} do
      {_issuer, []} ->
        {:error, :no_authorization_server}

      {nil, [issuer]} ->
        {:ok, issuer}

      {nil, issuers} ->
        {:error, {:select_authorization_server, issuers}}

      {issuer, issuers} ->
        if issuer in issuers,
          do: {:ok, issuer},
          else: {:error, :unadvertised_authorization_server}
    end
  end

  # A caller that names one metadata format gets its standard URL exactly.
  # Otherwise use the shared candidate builder: OAuth path insertion, OIDC path
  # insertion, then OIDC path appending. Only an absent document advances to
  # the next candidate; a malformed or mismatched document fails closed.
  defp fetch_issuer(issuer, opts) do
    case Keyword.fetch(opts, :well_known) do
      {:ok, _well_known} ->
        fetch(issuer, opts)

      :error ->
        with :ok <- validate_issuer_identifier(issuer, opts),
             {:ok, candidates} <-
               Attesto.Discovery.metadata_candidates(issuer, candidate_options(opts)) do
          fetch_candidates(candidates, issuer, opts)
        end
    end
  end

  defp fetch_candidates([{_kind, url} | rest], issuer, opts) do
    case fetch_metadata_url(url, issuer, opts) do
      {:error, {:http_status, 404}} when rest != [] -> fetch_candidates(rest, issuer, opts)
      result -> result
    end
  end

  defp candidate_options(opts) do
    [allow_loopback_http: Outbound.allow_loopback_http?(opts)]
  end

  defp validate_https(url, error, opts) when is_binary(url) do
    if Outbound.https_identifier?(url, opts), do: {:ok, url}, else: {:error, error}
  end

  defp validate_https(_url, error, _opts), do: {:error, error}

  # Fail fast on an unknown :well_known rather than silently fetching the wrong
  # document (a typo would otherwise return {:ok, _} for the wrong metadata).
  defp well_known(opts) do
    case Keyword.get(opts, :well_known, :openid_configuration) do
      :openid_configuration -> {:ok, :openid_configuration}
      :oauth_authorization_server -> {:ok, :oauth_authorization_server}
      _other -> {:error, :invalid_well_known}
    end
  end

  # OpenID Connect Discovery §4: append the segment to the issuer path.
  defp metadata_url(uri, :openid_configuration) do
    %{uri | path: issuer_path(uri) <> @oidc_segment} |> URI.to_string()
  end

  # RFC 8414 §3.1: insert the segment before the issuer's path component.
  defp metadata_url(uri, :oauth_authorization_server) do
    %{uri | path: @oauth_segment <> issuer_path(uri)} |> URI.to_string()
  end

  defp fetch_metadata_url(url, issuer, opts) do
    with {:ok, body} <- get_json(url, opts), do: check_issuer(body, issuer)
  end

  defp issuer_path(%URI{path: path}) do
    (path || "") |> String.trim_trailing("/")
  end

  # RFC 8414 §3.3 / OIDC Discovery §4.3: the `issuer` in the document MUST be
  # identical to the issuer it was retrieved for. Exact string comparison - a
  # slash-normalising match would accept a subtly different identifier, and
  # would reject legitimate slash-terminated path issuers (the value in the
  # document is what ID Token `iss` claims are later matched against).
  defp check_issuer(metadata, supplied) when is_map(metadata) do
    if Map.get(metadata, "issuer") == supplied,
      do: {:ok, metadata},
      else: {:error, :issuer_mismatch}
  end

  defp validate_jwks(%{"keys" => keys} = jwks) when is_list(keys), do: {:ok, jwks}
  defp validate_jwks(_other), do: {:error, :invalid_metadata}

  defp get_json(url, opts) do
    with {:ok, timeout_ms} <- HTTPPolicy.timeout(opts) do
      Deadline.run(
        fn context ->
          perform_get_json(url, Keyword.put(opts, :attesto_context, context), timeout_ms)
        end,
        timeout_ms,
        opts
      )
    end
  end

  defp perform_get_json(url, opts, timeout_ms) do
    with {:ok, request_opts} <- PinnedRequest.extract_options(opts),
         req_options =
           request_opts
           |> Keyword.put_new(:receive_timeout, timeout_ms)
           |> Keyword.put(:attesto_context, Keyword.fetch!(opts, :attesto_context)),
         {:ok, target} <- screen_endpoint(url, Keyword.put(opts, :req_options, request_opts)),
         {:ok, req_options} <-
           PinnedRequest.prepare(target, req_options, ["authorization", "cookie"], [:auth]) do
      # SSRF hardening: redirects are NOT followed (`redirect: false` wins over
      # any caller `:req_options`). Otherwise the https/host validation, which
      # only covers the INITIAL URL, would be bypassed by a 3xx `Location` to an
      # internal address (e.g. the cloud metadata service). A 3xx therefore
      # surfaces as `{:http_status, 3xx}` rather than being chased.
      max_bytes = max_response_bytes(opts)
      req = request(target, req_options, max_bytes)

      case Req.request(req) do
        {:ok, %Req.Response{private: %{attesto_client_response_too_large: true}}} ->
          {:error, :response_too_large}

        {:ok, %Req.Response{status: 200, body: body}} when is_binary(body) ->
          decode_json(body)

        # Req test plugs may hand back an already-decoded body even with the
        # network-only raw/streaming options below. No socket was opened in that
        # case, so accepting the map preserves the in-process test seam.
        {:ok, %Req.Response{status: 200, body: body}} when is_map(body) ->
          {:ok, body}

        {:ok, %Req.Response{status: 200}} ->
          {:error, :invalid_metadata}

        {:ok, %Req.Response{status: status}} ->
          {:error, {:http_status, status}}

        {:error, reason} ->
          transport_error(reason)
      end
    end
  rescue
    error -> {:error, {:transport, Exception.message(error)}}
  end

  defp transport_error(%Req.TransportError{reason: :request_timeout}), do: {:error, :timeout}
  defp transport_error(%Req.TransportError{reason: :too_large}), do: {:error, :response_too_large}
  defp transport_error(%Req.TransportError{reason: {:not_sent, _cause}}), do: {:error, :not_sent}

  defp transport_error(%Req.TransportError{reason: :transport_error}),
    do: {:error, :transport_error}

  defp transport_error(reason), do: {:error, {:transport, reason}}

  defp request(target, req_options, max_bytes) do
    req_options
    |> Keyword.merge(
      url: target.url,
      method: :get,
      redirect: false,
      retry: false,
      compressed: false,
      raw: true,
      attesto_body_limit: max_bytes,
      into: PinnedRequest.bounded_response_into(max_bytes)
    )
    |> PinnedRequest.new()
  end

  defp decode_json(body) do
    case AttestoClient.StrictJSON.decode_object(body) do
      {:ok, decoded} -> {:ok, decoded}
      {:error, :invalid_json} -> {:error, :invalid_metadata}
    end
  end

  defp max_response_bytes(opts) do
    case Keyword.get(opts, :max_response_bytes, @default_max_response_bytes) do
      value when is_integer(value) and value > 0 -> value
      _invalid -> @default_max_response_bytes
    end
  end

  # SSRF guard: resolve every A/AAAA answer, reject the whole set if any target
  # is special-use, then carry all checked addresses. Mint's
  # `connect_options[:hostname]` keeps TLS SNI and certificate verification on
  # the original host while the socket dials that IP. This closes the DNS-
  # rebinding window between validation and connect.
  defp guard_host(url, opts) do
    case screen_endpoint(url, opts) do
      {:ok, _target} -> :ok
      {:error, _reason} = error -> error
    end
  end

  @doc false
  @spec screen_endpoint(String.t(), keyword()) ::
          {:ok, OutboundTarget.screened()}
          | {:error,
             :blocked_host | :invalid_resolver | :invalid_outbound | :unsafe_transport_options}
  def screen_endpoint(url, opts \\ [])

  # The one place this package screens an address. Every request it sends
  # (metadata, JWKS, token, PAR, revocation, UserInfo and the rest) goes
  # through here with the caller's `:resolver` and `:outbound`, and none of
  # them follows a redirect, so there is no later hop to screen.
  def screen_endpoint(url, opts) when is_binary(url) and is_list(opts) do
    with :ok <- Outbound.validate(opts) do
      if Outbound.https_identifier?(url, opts),
        do: screen_uri(url, URI.parse(url), opts),
        else: {:error, :blocked_host}
    end
  end

  def screen_endpoint(_url, _opts), do: {:error, :blocked_host}

  defp screen_uri(url, %URI{host: host} = uri, opts) do
    with {:ok, test_transport?} <- req_test_transport?(opts) do
      if test_transport?,
        do:
          {:ok,
           %{
             url: URI.to_string(uri),
             addresses: [],
             host: host,
             authority: OutboundTarget.authority(uri)
           }},
        else: screen_resolved(url, opts)
    end
  end

  defp screen_resolved(url, opts) do
    screen_opts = Keyword.take(opts, [:resolver]) ++ Outbound.screen_options(url, opts)

    case OutboundTarget.screen(url, screen_opts) do
      {:ok, target} -> {:ok, target}
      {:error, reason} when reason in [:invalid_resolver, :unresolvable] -> {:error, reason}
      {:error, _reason} -> {:error, :blocked_host}
    end
  end

  # An active Req plug handles the request in-process and cannot connect to the
  # URL's resolved address. Skipping DNS in that case keeps tests deterministic
  # without weakening any real network transport. Req treats nil and false as
  # inactive, so those values must retain the network guard.
  defp req_test_transport?(opts) do
    case Keyword.get(opts, :req_options, []) do
      req_options when is_list(req_options) ->
        with :ok <- PinnedRequest.validate_options(req_options) do
          {:ok, Keyword.get(req_options, :plug) not in [nil, false]}
        end

      _invalid ->
        {:error, :unsafe_transport_options}
    end
  end
end
