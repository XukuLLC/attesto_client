defmodule AttestoClient.MCPAuthorizationTest do
  use ExUnit.Case, async: true

  alias AttestoClient.MCPAuthorization
  alias AttestoClient.MCPAuthorization.Registration
  alias AttestoClient.RefreshCoordinator
  alias AttestoClient.RefreshResult
  alias AttestoClient.TokenSet

  @resource "https://mcp.example.com/service/mcp"
  @issuer "https://auth.example.com/tenant"
  @redirect "https://client.example.com/callback"

  defp resource_metadata(extra \\ %{}) do
    Map.merge(
      %{
        "resource" => @resource,
        "authorization_servers" => [@issuer],
        "scopes_supported" => ["tools:read"]
      },
      extra
    )
  end

  defp authorization_server(extra \\ %{}) do
    Map.merge(
      %{
        "issuer" => @issuer,
        "authorization_endpoint" => @issuer <> "/authorize",
        "token_endpoint" => @issuer <> "/token",
        "code_challenge_methods_supported" => ["S256"],
        "token_endpoint_auth_methods_supported" => [
          "none",
          "client_secret_basic",
          "client_secret_post",
          "private_key_jwt"
        ]
      },
      extra
    )
  end

  defp context(server_extra \\ %{}, context_extra \\ %{}) do
    struct!(
      MCPAuthorization,
      Map.merge(
        %{
          resource: @resource,
          resource_metadata: resource_metadata(),
          issuer: @issuer,
          authorization_server: authorization_server(server_extra),
          scopes: ["tools:read"]
        },
        context_extra
      )
    )
  end

  defp registration(extra \\ %{}) do
    struct!(
      Registration,
      Map.merge(
        %{
          issuer: @issuer,
          client_id: "mcp-client",
          client_auth: :none,
          source: :pre_registered
        },
        extra
      )
    )
  end

  defp json(conn, status, body) do
    conn
    |> Plug.Conn.put_resp_content_type("application/json")
    |> Plug.Conn.send_resp(status, JSON.encode!(body))
  end

  defp form(conn) do
    {:ok, body, conn} = Plug.Conn.read_body(conn)
    {Enum.to_list(URI.query_decoder(body)), conn}
  end

  describe "discover/2" do
    test "rejects malformed outbound options before challenge parsing" do
      plug = fn _conn -> flunk("no request expected") end

      assert {:error, :invalid_outbound} =
               MCPAuthorization.discover(@resource,
                 outbound: :loopback,
                 www_authenticate: ~s(Bearer resource_metadata="https://mcp.example/prm"),
                 req_options: [plug: plug]
               )
    end

    test "treats an explicit nil outbound option as absent" do
      plug = fn conn ->
        case conn.request_path do
          "/.well-known/oauth-protected-resource/service/mcp" ->
            json(conn, 200, resource_metadata())

          "/.well-known/oauth-authorization-server/tenant" ->
            json(conn, 200, authorization_server())
        end
      end

      assert {:ok, %MCPAuthorization{}} =
               MCPAuthorization.discover(@resource,
                 outbound: nil,
                 req_options: [plug: plug]
               )
    end

    test "uses a challenge pointer and scope before protected-resource scopes" do
      challenge =
        ~s(Bearer resource_metadata="https://mcp.example.com/custom/prm", scope="files:write")

      plug = fn conn ->
        case conn.request_path do
          "/custom/prm" ->
            json(conn, 200, resource_metadata())

          "/.well-known/oauth-authorization-server/tenant" ->
            json(conn, 200, authorization_server(%{"scopes_supported" => ["offline_access"]}))
        end
      end

      assert {:ok, discovered} =
               MCPAuthorization.discover(@resource,
                 www_authenticate: challenge,
                 offline_access: true,
                 req_options: [plug: plug]
               )

      assert discovered.issuer == @issuer
      assert discovered.scopes == ["files:write", "offline_access"]
    end

    test "uses a DPoP challenge pointer and scope" do
      challenge =
        ~s(DPoP resource_metadata="https://mcp.example.com/custom/prm", scope="files:write")

      plug = fn conn ->
        case conn.request_path do
          "/custom/prm" ->
            json(
              conn,
              200,
              resource_metadata(%{
                "dpop_bound_access_tokens_required" => true,
                "dpop_signing_alg_values_supported" => ["ES256"]
              })
            )

          "/.well-known/oauth-authorization-server/tenant" ->
            json(conn, 200, authorization_server())
        end
      end

      assert {:ok, discovered} =
               MCPAuthorization.discover(@resource,
                 www_authenticate: challenge,
                 req_options: [plug: plug]
               )

      assert discovered.scopes == ["files:write"]
      assert discovered.resource_metadata["dpop_bound_access_tokens_required"] == true
    end

    test "accepts an already-parsed DPoP challenge pointer and scope" do
      challenges =
        AttestoClient.WWWAuthenticate.parse(
          ~s(DPoP resource_metadata="https://mcp.example.com/custom/prm", scope="files:write")
        )

      plug = fn conn ->
        case conn.request_path do
          "/custom/prm" ->
            json(conn, 200, resource_metadata())

          "/.well-known/oauth-authorization-server/tenant" ->
            json(conn, 200, authorization_server())
        end
      end

      assert {:ok, discovered} =
               MCPAuthorization.discover(@resource,
                 www_authenticate: challenges,
                 req_options: [plug: plug]
               )

      assert discovered.scopes == ["files:write"]
    end

    test "rejects a parsed challenge whose scope is not a string" do
      challenge = %{scheme: "dpop", params: %{"scope" => 123}, token68: nil}

      plug = fn conn ->
        case conn.request_path do
          "/.well-known/oauth-protected-resource/service/mcp" ->
            json(conn, 200, resource_metadata())

          "/.well-known/oauth-authorization-server/tenant" ->
            json(conn, 200, authorization_server())
        end
      end

      assert {:error, :invalid_scopes} =
               MCPAuthorization.discover(@resource,
                 www_authenticate: [challenge],
                 req_options: [plug: plug]
               )
    end

    test "falls back from path-specific resource metadata to the root, then tries every issuer candidate" do
      parent = self()

      plug = fn conn ->
        send(parent, {:request, conn.request_path})

        case conn.request_path do
          "/.well-known/oauth-protected-resource/service/mcp" -> json(conn, 404, %{})
          "/.well-known/oauth-protected-resource" -> json(conn, 200, resource_metadata())
          "/.well-known/oauth-authorization-server/tenant" -> json(conn, 404, %{})
          "/.well-known/openid-configuration/tenant" -> json(conn, 200, authorization_server())
        end
      end

      assert {:ok, discovered} =
               MCPAuthorization.discover(@resource, req_options: [plug: plug])

      assert discovered.scopes == ["tools:read"]

      assert_receive {:request, "/.well-known/oauth-protected-resource/service/mcp"}
      assert_receive {:request, "/.well-known/oauth-protected-resource"}
      assert_receive {:request, "/.well-known/oauth-authorization-server/tenant"}
      assert_receive {:request, "/.well-known/openid-configuration/tenant"}
      refute_receive {:request, _path}
    end

    test "uses an origin identifier published by the root fallback" do
      origin = "https://mcp.example.com"
      root_metadata = resource_metadata(%{"resource" => origin})

      plug = fn conn ->
        case conn.request_path do
          "/.well-known/oauth-protected-resource/service/mcp" ->
            json(conn, 404, %{})

          "/.well-known/oauth-protected-resource" ->
            json(conn, 200, root_metadata)

          "/.well-known/oauth-authorization-server/tenant" ->
            json(conn, 200, authorization_server())
        end
      end

      assert {:ok, %{resource: ^origin, resource_metadata: %{"resource" => ^origin}}} =
               MCPAuthorization.discover(@resource, req_options: [plug: plug])
    end

    test "does not use the root fallback for a challenge pointer" do
      challenge =
        ~s(Bearer resource_metadata="https://mcp.example.com/missing/prm")

      plug = fn conn ->
        assert conn.request_path == "/missing/prm"
        json(conn, 404, %{})
      end

      assert {:error, {:http_status, 404}} =
               MCPAuthorization.discover(@resource,
                 www_authenticate: challenge,
                 req_options: [plug: plug]
               )
    end

    test "honors an explicit path-only protected-resource location" do
      parent = self()

      plug = fn conn ->
        send(parent, {:request, conn.request_path})
        json(conn, 404, %{})
      end

      assert {:error, {:http_status, 404}} =
               MCPAuthorization.discover(@resource,
                 resource_well_known: :path,
                 req_options: [plug: plug]
               )

      assert_receive {:request, "/.well-known/oauth-protected-resource/service/mcp"}
      refute_receive {:request, _path}
    end

    test "requires an explicit S256 advertisement" do
      for methods <- [nil, [], ["plain"]] do
        server =
          if is_nil(methods),
            do: Map.delete(authorization_server(), "code_challenge_methods_supported"),
            else: authorization_server(%{"code_challenge_methods_supported" => methods})

        plug = fn conn ->
          case conn.request_path do
            "/.well-known/oauth-protected-resource/service/mcp" ->
              json(conn, 200, resource_metadata())

            "/.well-known/oauth-authorization-server/tenant" ->
              json(conn, 200, server)
          end
        end

        assert {:error, :missing_pkce_support} =
                 MCPAuthorization.discover(@resource, req_options: [plug: plug])
      end
    end

    test "refuses resource identity mismatch" do
      plug = fn conn ->
        assert conn.request_path == "/.well-known/oauth-protected-resource/service/mcp"

        json(
          conn,
          200,
          resource_metadata(%{"resource" => "https://mcp.example.com/other"})
        )
      end

      assert {:error, :resource_mismatch} =
               MCPAuthorization.discover(@resource, req_options: [plug: plug])
    end

    test "omits scope when undefined and adds offline_access only when advertised" do
      for {server_scopes, expected} <- [
            {[], []},
            {["profile"], []},
            {["profile", "offline_access"], ["offline_access"]}
          ] do
        prm = Map.delete(resource_metadata(), "scopes_supported")
        server = authorization_server(%{"scopes_supported" => server_scopes})

        plug = fn conn ->
          case conn.request_path do
            "/.well-known/oauth-protected-resource/service/mcp" -> json(conn, 200, prm)
            "/.well-known/oauth-authorization-server/tenant" -> json(conn, 200, server)
          end
        end

        assert {:ok, %{scopes: ^expected}} =
                 MCPAuthorization.discover(@resource,
                   offline_access: true,
                   req_options: [plug: plug]
                 )
      end
    end

    test "supports an explicit loopback HTTP development resource and challenge pointer" do
      resource = "http://127.0.0.1:4100/mcp"
      issuer = "http://127.0.0.1:4200/tenant"

      prm = %{
        "resource" => resource,
        "authorization_servers" => [issuer],
        "scopes_supported" => ["mcp:read"]
      }

      server = %{
        "issuer" => issuer,
        "authorization_endpoint" => issuer <> "/authorize",
        "token_endpoint" => issuer <> "/token",
        "code_challenge_methods_supported" => ["S256"],
        "token_endpoint_auth_methods_supported" => ["none"]
      }

      plug = fn conn ->
        case conn.request_path do
          "/custom/prm" -> json(conn, 200, prm)
          "/.well-known/oauth-authorization-server/tenant" -> json(conn, 200, server)
        end
      end

      challenge =
        ~s(Bearer resource_metadata="http://127.0.0.1:4100/custom/prm", scope="mcp:read")

      assert {:ok, %{resource: ^resource, issuer: ^issuer, scopes: ["mcp:read"]}} =
               MCPAuthorization.discover(resource,
                 www_authenticate: challenge,
                 outbound: [allow_loopback_http: true],
                 req_options: [plug: plug]
               )
    end
  end

  describe "select_registration/2" do
    test "prefers issuer-bound pre-registration over CIMD and prompting" do
      parent = self()

      cimd = %{
        client_id: "https://client.example.com/oauth/client.json",
        document: cimd_document()
      }

      assert {:ok,
              %Registration{
                client_id: "registered",
                client_auth: {:client_secret_basic, "secret"},
                source: :pre_registered
              }} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 pre_registered: %{
                   @issuer => %{
                     client_id: "registered",
                     client_auth: {:client_secret_basic, "secret"}
                   }
                 },
                 client_id_metadata: cimd,
                 prompt: fn _issuer, _metadata ->
                   send(parent, :prompted)
                   %{client_id: "prompted"}
                 end
               )

      refute_receive :prompted
    end

    test "selects and validates a Client ID Metadata Document" do
      assert {:ok,
              %Registration{
                issuer: @issuer,
                client_id: "https://client.example.com/oauth/client.json",
                client_auth: :none,
                source: :client_id_metadata,
                metadata: %{"client_name" => "Example MCP Client"}
              }} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 client_id_metadata: %{
                   client_id: "https://client.example.com/oauth/client.json",
                   document: cimd_document()
                 }
               )
    end

    test "requires the MCP client_name member in a Client ID Metadata Document" do
      assert {:error, :invalid_client_id_metadata} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 client_id_metadata: %{
                   client_id: "https://client.example.com/oauth/client.json",
                   document: Map.delete(cimd_document(), "client_name")
                 }
               )
    end

    test "returns an error for incomplete CIMD input instead of raising" do
      cimd_context = context(%{"client_id_metadata_document_supported" => true})

      for incomplete <- [
            %{client_id: "https://client.example.com/oauth/client.json"},
            %{document: cimd_document()},
            %{client_id: nil, document: cimd_document()},
            %{client_id: "https://client.example.com/oauth/client.json", document: nil}
          ] do
        assert {:error, :invalid_client_id_metadata} =
                 MCPAuthorization.select_registration(cimd_context,
                   client_id_metadata: incomplete
                 )
      end

      assert {:error, :invalid_client_id_metadata} =
               MCPAuthorization.select_registration(cimd_context,
                 registration:
                   registration(%{
                     issuer: "https://old.example",
                     source: :client_id_metadata,
                     metadata: nil
                   })
               )
    end

    test "treats nil registration strategies as absent" do
      assert {:error, :client_registration_required} =
               MCPAuthorization.select_registration(
                 context(%{
                   "client_id_metadata_document_supported" => true,
                   "registration_endpoint" => @issuer <> "/register"
                 }),
                 pre_registered: nil,
                 client_id_metadata: nil,
                 dynamic_registration: nil
               )
    end

    test "never reuses issuer-bound credentials after authorization-server migration" do
      previous = registration(%{issuer: "https://old.example", client_id: "old"})

      assert {:error, :authorization_server_changed} =
               MCPAuthorization.select_registration(context(), registration: previous)

      assert {:ok, %Registration{client_id: "new", issuer: @issuer}} =
               MCPAuthorization.select_registration(context(),
                 registration: previous,
                 pre_registered: %{@issuer => %{client_id: "new", client_auth: :none}}
               )
    end

    test "a prior CIMD registration is portable only to a server advertising CIMD" do
      prior =
        registration(%{
          issuer: "https://old.example",
          client_id: "https://client.example.com/oauth/client.json",
          source: :client_id_metadata,
          metadata: cimd_document()
        })

      assert {:ok, %Registration{issuer: @issuer, source: :client_id_metadata}} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 registration: prior
               )

      assert {:error, :authorization_server_changed} =
               MCPAuthorization.select_registration(context(), registration: prior)
    end

    test "does not reuse same-issuer CIMD after support is withdrawn" do
      prior =
        registration(%{
          client_id: "https://client.example.com/oauth/client.json",
          source: :client_id_metadata,
          metadata: cimd_document()
        })

      assert {:error, :client_registration_required} =
               MCPAuthorization.select_registration(context(), registration: prior)
    end

    test "revalidates a same-issuer CIMD registration before reuse" do
      prior =
        registration(%{
          client_id: "https://client.example.com/oauth/client.json",
          source: :client_id_metadata,
          metadata: nil
        })

      assert {:error, :invalid_client_id_metadata} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 registration: prior
               )
    end

    test "a pre-registration for the new issuer wins over a portable prior CIMD" do
      prior =
        registration(%{
          issuer: "https://old.example",
          client_id: "https://client.example.com/oauth/client.json",
          source: :client_id_metadata,
          metadata: cimd_document()
        })

      assert {:ok, %Registration{client_id: "new-issuer-client", source: :pre_registered}} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 registration: prior,
                 pre_registered: %{@issuer => %{client_id: "new-issuer-client"}}
               )
    end

    test "revalidates a portable CIMD client identifier" do
      prior =
        registration(%{
          issuer: "https://old.example",
          client_id: "not-an-https-client-id",
          source: :client_id_metadata,
          metadata: Map.put(cimd_document(), "client_id", "not-an-https-client-id")
        })

      assert {:error, :invalid_client_id_metadata} =
               MCPAuthorization.select_registration(
                 context(%{"client_id_metadata_document_supported" => true}),
                 registration: prior
               )
    end

    test "supports public, basic, and post pre-registrations when advertised" do
      for auth <- [:none, {:client_secret_basic, "s"}, {:client_secret_post, "s"}] do
        assert {:ok, %Registration{client_auth: ^auth}} =
                 MCPAuthorization.select_registration(context(),
                   pre_registered: %{@issuer => %{client_id: "client", client_auth: auth}}
                 )
      end
    end

    test "rejects a client authentication method the server does not advertise" do
      restricted = context(%{"token_endpoint_auth_methods_supported" => ["none"]})

      assert {:error, :unsupported_token_endpoint_auth_method} =
               MCPAuthorization.select_registration(restricted,
                 pre_registered: %{
                   @issuer => %{
                     client_id: "client",
                     client_auth: {:client_secret_basic, "secret"}
                   }
                 }
               )
    end

    test "uses opt-in dynamic registration after CIMD and before prompting" do
      parent = self()

      plug = fn conn ->
        assert conn.request_path == "/tenant/register"
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        metadata = JSON.decode!(body)

        assert metadata == %{
                 "application_type" => "native",
                 "client_name" => "Conformance Client",
                 "grant_types" => ["authorization_code", "refresh_token"],
                 "redirect_uris" => ["http://127.0.0.1:45123/callback"],
                 "response_types" => ["code"],
                 "token_endpoint_auth_method" => "client_secret_basic"
               }

        json(conn, 201, %{
          "client_id" => "dynamic-client",
          "client_secret" => "dynamic-secret"
        })
      end

      assert {:ok,
              %Registration{
                issuer: @issuer,
                client_id: "dynamic-client",
                client_auth: {:client_secret_basic, "dynamic-secret"},
                source: :dynamic
              }} =
               MCPAuthorization.select_registration(
                 context(%{"registration_endpoint" => @issuer <> "/register"}),
                 dynamic_registration: [
                   client_name: "Conformance Client",
                   redirect_uris: ["http://127.0.0.1:45123/callback"],
                   application_type: :native
                 ],
                 prompt: fn _issuer, _metadata ->
                   send(parent, :prompted)
                   %{client_id: "prompted"}
                 end,
                 req_options: [plug: plug]
               )

      refute_receive :prompted
    end

    test "honors the registered token authentication method" do
      for {method, response_method, secret, expected} <- [
            {"none", nil, "ignored", :none},
            {"client_secret_post", "client_secret_post", "secret",
             {:client_secret_post, "secret"}}
          ] do
        plug = fn conn ->
          json(
            conn,
            201,
            %{"client_id" => "dynamic"}
            |> then(fn response ->
              if secret, do: Map.put(response, "client_secret", secret), else: response
            end)
            |> then(fn response ->
              if response_method,
                do: Map.put(response, "token_endpoint_auth_method", response_method),
                else: response
            end)
          )
        end

        assert {:ok, %Registration{client_auth: ^expected}} =
                 MCPAuthorization.select_registration(
                   context(%{
                     "registration_endpoint" => @issuer <> "/register",
                     "token_endpoint_auth_methods_supported" => [method]
                   }),
                   dynamic_registration: %{
                     client_name: "Client",
                     redirect_uris: [@redirect],
                     application_type: "web"
                   },
                   req_options: [plug: plug]
                 )
      end
    end

    test "re-registers dynamically after authorization-server migration" do
      previous = registration(%{issuer: "https://old.example", source: :dynamic})

      plug = fn conn ->
        json(conn, 201, %{
          "client_id" => "new-client",
          "client_secret" => "new-secret"
        })
      end

      assert {:ok, %Registration{issuer: @issuer, client_id: "new-client", source: :dynamic}} =
               MCPAuthorization.select_registration(
                 context(%{"registration_endpoint" => @issuer <> "/register"}),
                 registration: previous,
                 dynamic_registration: [
                   client_name: "Client",
                   redirect_uris: [@redirect],
                   application_type: :web
                 ],
                 req_options: [plug: plug]
               )
    end

    test "does not register unless explicitly configured" do
      plug = fn _conn -> flunk("registration request must not run") end

      assert {:error, :client_registration_required} =
               MCPAuthorization.select_registration(
                 context(%{"registration_endpoint" => @issuer <> "/register"}),
                 req_options: [plug: plug]
               )
    end

    test "rejects incomplete dynamic-registration configuration before transport" do
      plug = fn _conn -> flunk("registration request must not run") end

      assert {:error, :invalid_dynamic_registration} =
               MCPAuthorization.select_registration(
                 context(%{"registration_endpoint" => @issuer <> "/register"}),
                 dynamic_registration: [client_name: "Client", redirect_uris: [@redirect]],
                 req_options: [plug: plug]
               )
    end

    test "rejects custom-scheme redirects and HTTP redirects for web clients" do
      plug = fn _conn -> flunk("registration request must not run") end
      ctx = context(%{"registration_endpoint" => @issuer <> "/register"})

      for {application_type, redirect_uri} <- [
            {:native, "com.example.app:/callback"},
            {:web, "http://127.0.0.1:45123/callback"},
            {:web, "http://client.example.com/callback"}
          ] do
        assert {:error, :invalid_dynamic_registration} =
                 MCPAuthorization.select_registration(ctx,
                   dynamic_registration: [
                     client_name: "Client",
                     redirect_uris: [redirect_uri],
                     application_type: application_type
                   ],
                   req_options: [plug: plug]
                 )
      end
    end

    test "does not let a deployed issuer use a loopback registration exception" do
      plug = fn _conn -> flunk("registration request must not run") end

      assert {:error, :invalid_outbound} =
               MCPAuthorization.select_registration(
                 context(%{"registration_endpoint" => "http://127.0.0.1:45123/register"}),
                 dynamic_registration: [
                   client_name: "Client",
                   redirect_uris: [@redirect],
                   application_type: :web
                 ],
                 outbound: [allow_loopback_http: true],
                 req_options: [plug: plug]
               )
    end
  end

  describe "authorization and refresh" do
    test "validates a DPoP key before authorization state or HTTP" do
      plug = fn _conn -> flunk("request must not run") end

      ctx = context(%{"dpop_signing_alg_values_supported" => ["ES256"]})

      assert {:error, :invalid_dpop_key} =
               MCPAuthorization.start(ctx, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser",
                 dpop: :not_allowed,
                 req_options: [plug: plug]
               )
    end

    test "fails closed on malformed DPoP algorithm metadata" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      plug = fn _conn -> flunk("request must not run") end

      for invalid <- [nil, "ES256", 123, false, %{"alg" => "ES256"}, [], [123], [""]] do
        for ctx <- [
              context(%{"dpop_signing_alg_values_supported" => invalid}),
              context(%{}, %{
                resource_metadata:
                  resource_metadata(%{"dpop_signing_alg_values_supported" => invalid})
              })
            ] do
          assert {:error, :invalid_metadata} =
                   MCPAuthorization.start(ctx, registration(), :return,
                     redirect_uri: @redirect,
                     browser_binding: "browser",
                     dpop: key,
                     req_options: [plug: plug]
                   )
        end
      end
    end

    test "rejects a DPoP key when authorization-server and resource algorithms do not overlap" do
      plug = fn _conn -> flunk("request must not run") end
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      ctx =
        context(
          %{"dpop_signing_alg_values_supported" => ["ES256"]},
          %{
            resource_metadata:
              resource_metadata(%{"dpop_signing_alg_values_supported" => ["PS256"]})
          }
        )

      assert {:error, :unsupported_alg} =
               MCPAuthorization.start(ctx, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser",
                 dpop: key,
                 req_options: [plug: plug]
               )
    end

    test "allows one key to use different compatible algorithms at the authorization and resource servers" do
      key = JOSE.JWK.generate_key({:rsa, 2048})

      ctx =
        context(
          %{"dpop_signing_alg_values_supported" => ["RS256"]},
          %{
            resource_metadata:
              resource_metadata(%{"dpop_signing_alg_values_supported" => ["PS256"]})
          }
        )

      assert {:ok, started} =
               MCPAuthorization.start(ctx, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser",
                 dpop: key
               )

      assert is_binary(started.url)
    end

    test "requires a DPoP key when protected-resource metadata requires bound tokens" do
      required =
        context(%{}, %{
          resource_metadata: resource_metadata(%{"dpop_bound_access_tokens_required" => true})
        })

      assert {:error, :missing_dpop_key} =
               MCPAuthorization.start(required, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser"
               )
    end

    test "obtains a DPoP-bound token when the resource requires it" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      ctx =
        context(
          %{"dpop_signing_alg_values_supported" => ["ES256"]},
          %{
            resource_metadata:
              resource_metadata(%{
                "dpop_bound_access_tokens_required" => true,
                "dpop_signing_alg_values_supported" => ["ES256"]
              })
          }
        )

      assert {:ok, started} =
               MCPAuthorization.start(ctx, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser",
                 dpop: key
               )

      query = started.url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
      assert is_binary(query["dpop_jkt"])

      plug = fn conn ->
        assert [proof] = Plug.Conn.get_req_header(conn, "dpop")

        assert {:ok, %{jkt: proof_jkt}} =
                 Attesto.DPoP.verify_proof(proof,
                   http_method: "POST",
                   http_uri: @issuer <> "/token"
                 )

        assert proof_jkt == query["dpop_jkt"]
        json(conn, 200, %{"access_token" => "access", "token_type" => "DPoP"})
      end

      assert {:ok, %{tokens: %TokenSet{token_type: "DPoP", dpop_jkt: jkt}}} =
               MCPAuthorization.callback(
                 ctx,
                 registration(),
                 :return,
                 %{"state" => started.state, "code" => "code"},
                 transaction: started.transaction,
                 browser_binding: "browser",
                 dpop: key,
                 req_options: [plug: plug]
               )

      assert jkt == query["dpop_jkt"]
    end

    if not Attesto.MLDSA.supported?("ML-DSA-44") do
      @tag skip: "ML-DSA-44 requires OTP 28.5 or later linked to OpenSSL 3.5 or later"
    end

    @tag :post_quantum
    test "threads ML-DSA opt-in through PAR and authorization-code token exchange" do
      case Attesto.MLDSA.generate_key("ML-DSA-44") do
        {:ok, key} ->
          ctx =
            context(
              %{
                "dpop_signing_alg_values_supported" => ["ML-DSA-44"],
                "pushed_authorization_request_endpoint" => @issuer <> "/par"
              },
              %{
                resource_metadata:
                  resource_metadata(%{
                    "dpop_bound_access_tokens_required" => true,
                    "dpop_signing_alg_values_supported" => ["ML-DSA-44"]
                  })
              }
            )

          plug = fn conn ->
            assert [proof] = Plug.Conn.get_req_header(conn, "dpop")

            assert {:ok, _verified} =
                     Attesto.DPoP.verify_proof(proof,
                       http_method: "POST",
                       http_uri: "https://auth.example.com" <> conn.request_path,
                       post_quantum: true
                     )

            case conn.request_path do
              "/tenant/par" ->
                json(conn, 201, %{"request_uri" => "urn:example:par", "expires_in" => 90})

              "/tenant/token" ->
                json(conn, 200, %{"access_token" => "access", "token_type" => "DPoP"})
            end
          end

          assert {:ok, started} =
                   MCPAuthorization.start(ctx, registration(), :return,
                     redirect_uri: @redirect,
                     browser_binding: "browser",
                     dpop: key,
                     post_quantum: true,
                     par: true,
                     req_options: [plug: plug]
                   )

          query = started.url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

          assert query == %{
                   "client_id" => registration().client_id,
                   "request_uri" => "urn:example:par"
                 }

          assert {:ok, %{tokens: %TokenSet{token_type: "DPoP", dpop_jkt: jkt}}} =
                   MCPAuthorization.callback(
                     ctx,
                     registration(),
                     :return,
                     %{"state" => started.state, "code" => "code"},
                     transaction: started.transaction,
                     browser_binding: "browser",
                     dpop: key,
                     post_quantum: true,
                     req_options: [plug: plug]
                   )

          assert {:ok, ^jkt} = Attesto.Thumbprint.of_jwk(key)

        {:error, :unsupported} ->
          refute Attesto.MLDSA.supported?("ML-DSA-44")

        {:error, reason} ->
          flunk("capable ML-DSA runtime could not generate a fixture: #{inspect(reason)}")
      end
    end

    test "pins MCP resource and scopes through authorization and token exchange" do
      ctx = context()
      reg = registration()

      assert {:ok, started} =
               MCPAuthorization.start(ctx, reg, :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser"
               )

      query = started.url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
      assert query["resource"] == @resource
      assert query["scope"] == "tools:read"
      assert query["code_challenge_method"] == "S256"

      plug = fn conn ->
        {pairs, conn} = form(conn)
        assert {"resource", @resource} in pairs
        assert {"client_id", reg.client_id} in pairs
        json(conn, 200, %{"access_token" => "access", "token_type" => "bearer"})
      end

      assert {:ok,
              %{
                tokens: %TokenSet{
                  access_token: "access",
                  scope: "tools:read",
                  resources: [@resource]
                },
                id_token_claims: nil
              }} =
               MCPAuthorization.callback(
                 ctx,
                 reg,
                 :return,
                 %{"state" => started.state, "code" => "code"},
                 transaction: started.transaction,
                 browser_binding: "browser",
                 req_options: [plug: plug]
               )
    end

    test "rejects a non-Bearer token response" do
      ctx = context()
      reg = registration()

      assert {:ok, started} =
               MCPAuthorization.start(ctx, reg, :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser"
               )

      plug = fn conn ->
        json(conn, 200, %{"access_token" => "access", "token_type" => "MAC"})
      end

      assert {:error, :unsupported_token_type} =
               MCPAuthorization.callback(
                 ctx,
                 reg,
                 :return,
                 %{"state" => started.state, "code" => "code"},
                 transaction: started.transaction,
                 browser_binding: "browser",
                 req_options: [plug: plug]
               )
    end

    test "rejects an invalid DPoP callback key before code redemption" do
      ctx = context()
      reg = registration()

      assert {:ok, started} =
               MCPAuthorization.start(ctx, reg, :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser"
               )

      plug = fn _conn -> flunk("token request must not run") end

      ctx = context(%{"dpop_signing_alg_values_supported" => ["ES256"]})

      assert {:error, :invalid_dpop_key} =
               MCPAuthorization.callback(
                 ctx,
                 reg,
                 :return,
                 %{"state" => started.state, "code" => "code"},
                 transaction: started.transaction,
                 browser_binding: "browser",
                 dpop: :not_allowed,
                 req_options: [plug: plug]
               )
    end

    test "selects a peer-advertised algorithm for struct and raw-map RSA DPoP keys" do
      key = JOSE.JWK.generate_key({:rsa, 2048})
      {_metadata, raw_key} = JOSE.JWK.to_map(key)

      ctx =
        context(
          %{"dpop_signing_alg_values_supported" => ["PS256"]},
          %{
            resource_metadata:
              resource_metadata(%{"dpop_signing_alg_values_supported" => ["PS256"]})
          }
        )

      plug = fn conn ->
        assert [proof] = Plug.Conn.get_req_header(conn, "dpop")
        assert %{"alg" => "PS256"} = proof |> JOSE.JWS.peek_protected() |> JSON.decode!()
        json(conn, 200, %{"access_token" => "access", "token_type" => "DPoP"})
      end

      for candidate <- [key, raw_key] do
        assert {:ok, started} =
                 MCPAuthorization.start(ctx, registration(), :return,
                   redirect_uri: @redirect,
                   browser_binding: "browser",
                   dpop: candidate
                 )

        assert {:ok, %{tokens: %TokenSet{token_type: "DPoP"}}} =
                 MCPAuthorization.callback(
                   ctx,
                   registration(),
                   :return,
                   %{"state" => started.state, "code" => "code"},
                   transaction: started.transaction,
                   browser_binding: "browser",
                   dpop: candidate,
                   req_options: [plug: plug]
                 )
      end
    end

    test "selects a peer-advertised algorithm for a raw-map Ed25519 DPoP key" do
      {_metadata, key} = JOSE.JWK.generate_key({:okp, :Ed25519}) |> JOSE.JWK.to_map()

      ctx =
        context(
          %{"dpop_signing_alg_values_supported" => ["Ed25519"]},
          %{
            resource_metadata:
              resource_metadata(%{"dpop_signing_alg_values_supported" => ["Ed25519"]})
          }
        )

      assert {:ok, started} =
               MCPAuthorization.start(ctx, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser",
                 dpop: key
               )

      plug = fn conn ->
        assert [proof] = Plug.Conn.get_req_header(conn, "dpop")
        assert %{"alg" => "Ed25519"} = proof |> JOSE.JWS.peek_protected() |> JSON.decode!()
        json(conn, 200, %{"access_token" => "access", "token_type" => "DPoP"})
      end

      assert {:ok, %{tokens: %TokenSet{token_type: "DPoP"}}} =
               MCPAuthorization.callback(
                 ctx,
                 registration(),
                 :return,
                 %{"state" => started.state, "code" => "code"},
                 transaction: started.transaction,
                 browser_binding: "browser",
                 dpop: key,
                 req_options: [plug: plug]
               )
    end

    test "an explicit DPoP algorithm must be compatible and advertised everywhere" do
      key = JOSE.JWK.generate_key({:rsa, 2048})
      plug = fn _conn -> flunk("request must not run") end

      ctx =
        context(
          %{"dpop_signing_alg_values_supported" => ["PS256"]},
          %{
            resource_metadata:
              resource_metadata(%{"dpop_signing_alg_values_supported" => ["PS256"]})
          }
        )

      assert {:error, :unsupported_alg} =
               MCPAuthorization.start(ctx, registration(), :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser",
                 dpop: key,
                 alg: "RS256",
                 req_options: [plug: plug]
               )
    end

    test "rejects a callback under a different MCP context before token HTTP" do
      original_context = context()
      original_registration = registration()

      assert {:ok, started} =
               MCPAuthorization.start(original_context, original_registration, :return,
                 redirect_uri: @redirect,
                 browser_binding: "browser"
               )

      other_issuer = "https://other.example.com"

      other_context =
        context(
          %{
            "issuer" => other_issuer,
            "authorization_endpoint" => other_issuer <> "/authorize",
            "token_endpoint" => other_issuer <> "/token"
          },
          %{
            issuer: other_issuer,
            resource: "https://other-mcp.example.com/mcp"
          }
        )

      other_registration = registration(%{issuer: other_issuer, client_id: "other-client"})
      plug = fn _conn -> flunk("token request must not run") end

      assert {:error, :transaction_binding_mismatch} =
               MCPAuthorization.callback(
                 other_context,
                 other_registration,
                 :return,
                 %{"state" => started.state, "code" => "code"},
                 transaction: started.transaction,
                 browser_binding: "browser",
                 req_options: [plug: plug]
               )
    end

    test "refreshes without OIDC inputs and repeats the resource" do
      coordinator = start_supervised!(RefreshCoordinator)
      ctx = context()
      reg = registration()

      tokens = %TokenSet{
        access_token: "old",
        token_type: "Bearer",
        refresh_token: "refresh",
        scope: "tools:read",
        resources: [@resource],
        issuer: @issuer,
        client_id: reg.client_id
      }

      plug = fn conn ->
        {pairs, conn} = form(conn)
        assert {"resource", @resource} in pairs
        assert {"client_id", reg.client_id} in pairs
        json(conn, 200, %{"access_token" => "new", "token_type" => "Bearer"})
      end

      assert {:ok,
              %RefreshResult{
                tokens: %TokenSet{
                  access_token: "new",
                  scope: "tools:read",
                  resources: [@resource]
                },
                id_token_claims: nil
              }} =
               MCPAuthorization.refresh(ctx, reg, coordinator, :account, tokens,
                 req_options: [plug: plug]
               )
    end

    test "refreshes a DPoP token with the retained key and verifies the endpoint proof" do
      coordinator = start_supervised!(RefreshCoordinator)
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      other_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, jkt} = TokenSet.dpop_thumbprint(dpop: key)
      ctx = context(%{"dpop_signing_alg_values_supported" => ["ES256"]})
      reg = registration()

      tokens = %TokenSet{
        access_token: "old",
        token_type: "DPoP",
        dpop_jkt: jkt,
        refresh_token: "refresh",
        scope: "tools:read",
        resources: [@resource],
        issuer: @issuer,
        client_id: reg.client_id
      }

      plug = fn conn ->
        assert [proof] = Plug.Conn.get_req_header(conn, "dpop")

        assert {:ok, %{jkt: ^jkt}} =
                 Attesto.DPoP.verify_proof(proof,
                   http_method: "POST",
                   http_uri: @issuer <> "/token"
                 )

        json(conn, 200, %{"access_token" => "new", "token_type" => "DPoP"})
      end

      assert {:ok, %RefreshResult{tokens: %TokenSet{dpop_jkt: ^jkt}}} =
               MCPAuthorization.refresh(ctx, reg, coordinator, :dpop_refresh, tokens,
                 dpop: key,
                 req_options: [plug: plug]
               )

      no_http = fn _conn -> flunk("mismatched DPoP key must fail before HTTP") end

      assert {:error, :dpop_key_mismatch} =
               MCPAuthorization.refresh(ctx, reg, coordinator, :wrong_dpop_key, tokens,
                 dpop: other_key,
                 req_options: [plug: no_http]
               )
    end

    test "preflights refresh authentication and token binding policy" do
      coordinator = start_supervised!(RefreshCoordinator)
      plug = fn _conn -> flunk("refresh request must not run") end

      tokens = %TokenSet{
        access_token: "old",
        token_type: "Bearer",
        refresh_token: "refresh",
        resources: [@resource],
        issuer: @issuer,
        client_id: "mcp-client"
      }

      assert {:error, :unsupported_token_endpoint_auth_method} =
               MCPAuthorization.refresh(
                 context(%{"token_endpoint_auth_methods_supported" => ["none"]}),
                 registration(%{client_auth: {:client_secret_basic, "secret"}}),
                 coordinator,
                 :unsupported_auth,
                 tokens,
                 req_options: [plug: plug]
               )

      assert {:error, :unsupported_token_type} =
               MCPAuthorization.refresh(
                 context(),
                 registration(),
                 coordinator,
                 :dpop_token,
                 %{tokens | token_type: "DPoP"},
                 req_options: [plug: plug]
               )

      assert {:error, :invalid_dpop_key} =
               MCPAuthorization.refresh(
                 context(%{"dpop_signing_alg_values_supported" => ["ES256"]}),
                 registration(),
                 coordinator,
                 :dpop_option,
                 tokens,
                 dpop: :not_allowed,
                 req_options: [plug: plug]
               )
    end
  end

  describe "transport-facing policy" do
    test "builds a Bearer header and rejects another token type" do
      assert {:ok, {"authorization", "Bearer token"}} =
               MCPAuthorization.authorization_header(
                 context(),
                 %TokenSet{
                   access_token: "token",
                   token_type: "bearer",
                   issuer: @issuer,
                   resources: [@resource]
                 }
               )

      assert {:error, :unsupported_token_type} =
               MCPAuthorization.authorization_header(
                 context(),
                 %TokenSet{
                   access_token: "token",
                   token_type: "DPoP",
                   issuer: @issuer,
                   resources: [@resource]
                 }
               )

      assert {:error, :unsupported_token_type} =
               MCPAuthorization.authorization_header(
                 context(),
                 %TokenSet{
                   access_token: "token",
                   token_type: "Bearer",
                   dpop_jkt: "unexpected-binding",
                   issuer: @issuer,
                   resources: [@resource]
                 }
               )

      assert {:error, :token_binding_mismatch} =
               MCPAuthorization.authorization_header(
                 context(),
                 %TokenSet{
                   access_token: "token",
                   token_type: "Bearer",
                   issuer: @issuer,
                   resources: ["https://other.example/mcp"]
                 }
               )
    end

    test "builds a fresh DPoP proof bound to the MCP request and access token" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, jkt} = TokenSet.dpop_thumbprint(dpop: key)

      ctx =
        context(%{}, %{
          resource_metadata:
            resource_metadata(%{
              "dpop_bound_access_tokens_required" => true,
              "dpop_signing_alg_values_supported" => ["ES256"]
            })
        })

      tokens = %TokenSet{
        access_token: "token",
        token_type: "DPoP",
        dpop_jkt: jkt,
        issuer: @issuer,
        resources: [@resource]
      }

      assert {:ok, headers} =
               MCPAuthorization.authorization_headers(ctx, tokens, "POST", @resource,
                 dpop: key,
                 dpop_nonce: "server-nonce",
                 now: 1_700_000_000,
                 jti: "proof-id"
               )

      assert {"authorization", "DPoP token"} in headers
      {"dpop", proof} = List.keyfind!(headers, "dpop", 0)
      claims = proof |> JOSE.JWS.peek_payload() |> JSON.decode!()
      assert claims["htm"] == "POST"
      assert claims["htu"] == @resource
      assert claims["nonce"] == "server-nonce"
      assert claims["jti"] == "proof-id"
      assert is_binary(claims["ath"])
    end

    test "authorization_headers handles Bearer and refuses missing or changed DPoP keys" do
      bearer = %TokenSet{
        access_token: "bearer-token",
        token_type: "Bearer",
        issuer: @issuer,
        resources: [@resource]
      }

      assert {:ok, [{"authorization", "Bearer bearer-token"}]} =
               MCPAuthorization.authorization_headers(context(), bearer, "GET", @resource)

      required =
        context(%{}, %{
          resource_metadata: resource_metadata(%{"dpop_bound_access_tokens_required" => true})
        })

      assert {:error, :unsupported_token_type} =
               MCPAuthorization.authorization_header(required, bearer)

      key = JOSE.JWK.generate_key({:ec, "P-256"})
      other = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, jkt} = TokenSet.dpop_thumbprint(dpop: key)

      dpop = %TokenSet{
        bearer
        | token_type: "DPoP",
          dpop_jkt: jkt
      }

      assert {:error, :missing_dpop_key} =
               MCPAuthorization.authorization_headers(required, dpop, "GET", @resource)

      assert {:error, :dpop_key_mismatch} =
               MCPAuthorization.authorization_headers(required, dpop, "GET", @resource,
                 dpop: other
               )
    end

    test "rejects a DPoP proof algorithm not advertised by the resource" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, jkt} = TokenSet.dpop_thumbprint(dpop: key)

      ctx =
        context(%{}, %{
          resource_metadata:
            resource_metadata(%{"dpop_signing_alg_values_supported" => ["PS256"]})
        })

      tokens = %TokenSet{
        access_token: "token",
        token_type: "DPoP",
        dpop_jkt: jkt,
        issuer: @issuer,
        resources: [@resource]
      }

      assert {:error, :unsupported_alg} =
               MCPAuthorization.authorization_headers(ctx, tokens, "POST", @resource, dpop: key)
    end

    test "rejects a DPoP option for a Bearer token before algorithm selection" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      bearer = %TokenSet{
        access_token: "bearer-token",
        token_type: "Bearer",
        issuer: @issuer,
        resources: [@resource]
      }

      ctx =
        context(%{}, %{
          resource_metadata:
            resource_metadata(%{"dpop_signing_alg_values_supported" => ["PS256"]})
        })

      assert {:error, :invalid_token_type} =
               MCPAuthorization.authorization_headers(ctx, bearer, "GET", @resource, dpop: key)
    end

    test "binds Bearer and DPoP headers to the protected-resource URL" do
      bearer = %TokenSet{
        access_token: "bearer-token",
        token_type: "Bearer",
        issuer: @issuer,
        resources: [@resource]
      }

      assert {:ok, [{"authorization", "Bearer bearer-token"}]} =
               MCPAuthorization.authorization_headers(
                 context(),
                 bearer,
                 "GET",
                 @resource <> "?cursor=next"
               )

      for url <- [
            "https://other.example.com/service/mcp",
            "https://mcp.example.com/other",
            @resource <> "#fragment",
            "http://mcp.example.com/service/mcp"
          ] do
        assert {:error, :resource_request_mismatch} =
                 MCPAuthorization.authorization_headers(context(), bearer, "GET", url)
      end

      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, jkt} = TokenSet.dpop_thumbprint(dpop: key)

      dpop = %TokenSet{
        access_token: "dpop-token",
        token_type: "DPoP",
        dpop_jkt: jkt,
        issuer: @issuer,
        resources: [@resource]
      }

      request_url = @resource <> "?cursor=next"

      assert {:ok, headers} =
               MCPAuthorization.authorization_headers(context(), dpop, "POST", request_url,
                 dpop: key
               )

      assert {"authorization", "DPoP dpop-token"} in headers
      {"dpop", proof} = List.keyfind!(headers, "dpop", 0)

      assert {:ok, %{jkt: ^jkt}} =
               Attesto.DPoP.verify_proof(proof,
                 http_method: "POST",
                 http_uri: request_url,
                 access_token: "dpop-token"
               )

      for url <- ["https://other.example.com/service/mcp", "https://mcp.example.com/other"] do
        assert {:error, :resource_request_mismatch} =
                 MCPAuthorization.authorization_headers(context(), dpop, "POST", url, dpop: key)
      end

      origin = "https://mcp.example.com"
      origin_context = context(%{}, %{resource: origin})
      origin_tokens = %{bearer | resources: [origin]}

      assert {:ok, [{"authorization", "Bearer bearer-token"}]} =
               MCPAuthorization.authorization_headers(
                 origin_context,
                 origin_tokens,
                 "GET",
                 origin <> "/service/mcp"
               )
    end

    test "honors both loopback HTTP option spellings for resource DPoP proofs" do
      resource = "http://127.0.0.1:4100/mcp"
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, jkt} = TokenSet.dpop_thumbprint(dpop: key)

      ctx =
        context(%{}, %{
          resource: resource,
          resource_metadata:
            resource_metadata(%{
              "resource" => resource,
              "dpop_bound_access_tokens_required" => true,
              "dpop_signing_alg_values_supported" => ["ES256"]
            })
        })

      tokens = %TokenSet{
        access_token: "token",
        token_type: "DPoP",
        dpop_jkt: jkt,
        issuer: @issuer,
        resources: [resource]
      }

      assert {:error, :resource_request_mismatch} =
               MCPAuthorization.authorization_headers(ctx, tokens, "POST", resource, dpop: key)

      for opts <- [
            [dpop: key, outbound: [allow_loopback_http: true]],
            [dpop: key, allow_http: true]
          ] do
        assert {:ok, headers} =
                 MCPAuthorization.authorization_headers(ctx, tokens, "POST", resource, opts)

        {"dpop", proof} = List.keyfind!(headers, "dpop", 0)

        assert {:ok, %{jkt: ^jkt}} =
                 Attesto.DPoP.verify_proof(proof,
                   http_method: "POST",
                   http_uri: resource,
                   access_token: "token",
                   allow_http: true
                 )
      end
    end

    test "unions step-up scopes and stops at the retry limit" do
      challenge = ~s(Bearer error="insufficient_scope", scope="files:write tools:read")

      assert {:ok, first} = MCPAuthorization.step_up(context(), challenge)
      assert first.scopes == ["tools:read", "files:write"]
      assert first.scope_attempts == 1

      assert {:ok, second} = MCPAuthorization.step_up(first, challenge)
      assert second.scopes == first.scopes
      assert second.scope_attempts == 2

      assert {:error, :scope_retry_limit} = MCPAuthorization.step_up(second, challenge)

      assert {:error, :not_insufficient_scope} =
               MCPAuthorization.step_up(context(), ~s(Bearer error="invalid_token"))

      assert {:ok, dpop} =
               MCPAuthorization.step_up(
                 context(),
                 ~s(DPoP error="insufficient_scope", scope="dpop:write")
               )

      assert dpop.scopes == ["tools:read", "dpop:write"]

      parsed =
        AttestoClient.WWWAuthenticate.parse(
          ~s(DPoP error="insufficient_scope", scope="parsed:write")
        )

      assert {:ok, parsed_step_up} = MCPAuthorization.step_up(context(), parsed)
      assert parsed_step_up.scopes == ["tools:read", "parsed:write"]

      assert {:error, :invalid_challenge} =
               MCPAuthorization.step_up(context(), [
                 %{scheme: "dpop", params: %{}, token68: nil},
                 %{scheme: "bearer"}
               ])

      assert {:error, :invalid_challenge} =
               MCPAuthorization.step_up(context(), [challenge, %{scheme: "dpop"}])

      for malformed <- [
            %{scheme: "dpop", params: %{}, token68: nil},
            123,
            [%{scheme: "dpop", params: %{error: "insufficient_scope"}, token68: nil}]
          ] do
        assert {:error, :invalid_challenge} =
                 MCPAuthorization.step_up(context(), malformed)
      end
    end
  end

  defp cimd_document do
    %{
      "client_id" => "https://client.example.com/oauth/client.json",
      "client_name" => "Example MCP Client",
      "redirect_uris" => [@redirect],
      "grant_types" => ["authorization_code", "refresh_token"],
      "response_types" => ["code"],
      "token_endpoint_auth_method" => "none"
    }
  end
end
