defmodule AttestoClient.TokenRefreshIssuerTest do
  use ExUnit.Case, async: true

  alias AttestoClient.AuthorizationCode
  alias AttestoClient.PKCE
  alias AttestoClient.RefreshCoordinator
  alias AttestoClient.RefreshResult
  alias AttestoClient.Token
  alias AttestoClient.TokenSet

  @issuer_a "https://as-a.example"
  @issuer_b "https://as-b.example"

  setup do
    %{coordinator: start_supervised!(RefreshCoordinator)}
  end

  # Reports every request to the test process, then answers as a token endpoint.
  defp token_endpoint(test_pid) do
    fn conn ->
      {:ok, body, conn} = Plug.Conn.read_body(conn)
      send(test_pid, {:token_request, conn.host, conn.request_path, URI.decode_query(body)})

      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(
        200,
        JSON.encode!(%{
          "access_token" => "access-new",
          "token_type" => "Bearer",
          "refresh_token" => "refresh-rotated"
        })
      )
    end
  end

  defp tokens(issuer) do
    %TokenSet{
      access_token: "access-old",
      token_type: "Bearer",
      refresh_token: "refresh-issued-by-a",
      client_id: "client",
      issuer: issuer
    }
  end

  defp refresh_opts(issuer, extra \\ []) do
    Keyword.merge(
      [
        protocol: :oauth,
        token_endpoint: issuer <> "/token",
        issuer: issuer,
        client_id: "client",
        req_options: [plug: token_endpoint(self())]
      ],
      extra
    )
  end

  defp public_jwks do
    {_type, public} = JOSE.JWK.to_public_map(JOSE.JWK.generate_key({:ec, "P-256"}))
    %{"keys" => [public]}
  end

  describe "refresh/4 on a generic token set" do
    test "sends the refresh token to the issuer the token set retains", ctx do
      assert {:ok, %RefreshResult{tokens: %TokenSet{} = refreshed}} =
               Token.refresh(
                 ctx.coordinator,
                 :matching,
                 tokens(@issuer_a),
                 refresh_opts(@issuer_a)
               )

      assert refreshed.access_token == "access-new"
      assert refreshed.refresh_token == "refresh-rotated"
      assert refreshed.issuer == @issuer_a

      assert_received {:token_request, "as-a.example", "/token", form}
      assert form["grant_type"] == "refresh_token"
      assert form["refresh_token"] == "refresh-issued-by-a"
      refute_received {:token_request, _host, _path, _form}
    end

    test "refuses another issuer's configuration before any request", ctx do
      assert {:error, :client_auth_mismatch} =
               Token.refresh(
                 ctx.coordinator,
                 :mismatch,
                 tokens(@issuer_a),
                 refresh_opts(@issuer_b)
               )

      refute_received {:token_request, _host, _path, _form}
    end

    test "refuses another issuer's configuration under the default OIDC protocol", ctx do
      opts =
        refresh_opts(@issuer_b,
          protocol: :oidc,
          subject: "subject-1",
          jwks: public_jwks()
        )

      assert {:error, :client_auth_mismatch} =
               Token.refresh(ctx.coordinator, :oidc_mismatch, tokens(@issuer_a), opts)

      refute_received {:token_request, _host, _path, _form}
    end

    test "compares the retained issuer exactly", ctx do
      for other <- [@issuer_a <> "/", "https://AS-A.example", @issuer_a <> "/tenant"] do
        opts = refresh_opts(@issuer_a, issuer: other)

        assert {:error, :client_auth_mismatch} =
                 Token.refresh(ctx.coordinator, {:exact, other}, tokens(@issuer_a), opts)
      end

      refute_received {:token_request, _host, _path, _form}
    end

    test "a token set with no retained issuer refreshes once and records the issuer", ctx do
      for {missing, n} <-
            Enum.with_index([tokens(nil), tokens(""), Map.delete(tokens(nil), :issuer)]) do
        assert {:ok, %RefreshResult{tokens: %TokenSet{issuer: @issuer_a} = bound}} =
                 Token.refresh(ctx.coordinator, {:absent, n}, missing, refresh_opts(@issuer_a))

        assert_received {:token_request, "as-a.example", "/token", %{"refresh_token" => _token}}

        assert {:error, :client_auth_mismatch} =
                 Token.refresh(
                   ctx.coordinator,
                   {:absent_then_other, n},
                   bound,
                   refresh_opts(@issuer_b)
                 )

        refute_received {:token_request, _host, _path, _form}
      end
    end

    test "refuses upgrading a generic token set under another issuer before any request", ctx do
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      for flag <- [:haip, :fapi?] do
        opts =
          refresh_opts(@issuer_b, [
            {flag, true},
            client_auth: {:private_key_jwt, key},
            dpop: key
          ])

        assert {:error, :client_auth_mismatch} =
                 Token.refresh(ctx.coordinator, {:upgrade, flag}, tokens(@issuer_a), opts)
      end

      refute_received {:token_request, _host, _path, _form}
    end

    test "refreshes once the application records the issuer on the token set", ctx do
      stored = %{tokens(nil) | issuer: @issuer_a}

      assert {:ok, %RefreshResult{tokens: %TokenSet{issuer: @issuer_a}}} =
               Token.refresh(ctx.coordinator, :recorded, stored, refresh_opts(@issuer_a))

      assert_received {:token_request, "as-a.example", "/token", %{"refresh_token" => _token}}
    end
  end

  describe "token sets from grants where :issuer is optional" do
    test "a pre-authorized-code token set obtained without :issuer binds the issuer on first refresh",
         ctx do
      assert {:ok, %TokenSet{issuer: nil, refresh_token: "refresh-rotated"} = obtained} =
               Token.exchange_pre_authorized_code("pre-authorized-code",
                 token_endpoint: @issuer_a <> "/token",
                 client_id: "client",
                 req_options: [plug: token_endpoint(self())]
               )

      assert_received {:token_request, "as-a.example", "/token", _form}

      assert {:ok, %RefreshResult{tokens: %TokenSet{issuer: @issuer_a} = bound}} =
               Token.refresh(ctx.coordinator, :no_issuer, obtained, refresh_opts(@issuer_a))

      assert_received {:token_request, "as-a.example", "/token", _form}

      assert {:error, :client_auth_mismatch} =
               Token.refresh(
                 ctx.coordinator,
                 :no_issuer_then_other,
                 bound,
                 refresh_opts(@issuer_b)
               )

      refute_received {:token_request, _host, _path, _form}
    end

    test "a pre-authorized-code token set obtained with :issuer refreshes there only", ctx do
      assert {:ok, %TokenSet{issuer: @issuer_a} = obtained} =
               Token.exchange_pre_authorized_code("pre-authorized-code",
                 token_endpoint: @issuer_a <> "/token",
                 issuer: @issuer_a,
                 client_id: "client",
                 req_options: [plug: token_endpoint(self())]
               )

      assert_received {:token_request, "as-a.example", "/token", _form}

      assert {:error, :client_auth_mismatch} =
               Token.refresh(ctx.coordinator, :other_issuer, obtained, refresh_opts(@issuer_b))

      refute_received {:token_request, _host, _path, _form}

      assert {:ok, %RefreshResult{tokens: %TokenSet{issuer: @issuer_a}}} =
               Token.refresh(ctx.coordinator, :same_issuer, obtained, refresh_opts(@issuer_a))

      assert_received {:token_request, "as-a.example", "/token",
                       %{"refresh_token" => "refresh-rotated"}}
    end

    test "a client-credentials token set retains the :issuer it was obtained with", ctx do
      assert {:ok, %TokenSet{issuer: @issuer_a} = obtained} =
               Token.client_credentials(
                 token_endpoint: @issuer_a <> "/token",
                 issuer: @issuer_a,
                 client_id: "client",
                 client_auth: {:client_secret_basic, "secret"},
                 req_options: [plug: token_endpoint(self())]
               )

      assert_received {:token_request, "as-a.example", "/token", _form}

      opts = [client_auth: {:client_secret_basic, "secret"}]

      assert {:error, :client_auth_mismatch} =
               Token.refresh(
                 ctx.coordinator,
                 :credentials_other,
                 obtained,
                 refresh_opts(@issuer_b, opts)
               )

      refute_received {:token_request, _host, _path, _form}

      assert {:ok, %RefreshResult{}} =
               Token.refresh(
                 ctx.coordinator,
                 :credentials_same,
                 obtained,
                 refresh_opts(@issuer_a, opts)
               )

      assert_received {:token_request, "as-a.example", "/token", _form}
    end

    test "an AuthorizationCode.exchange/2 token set retains :issuer and refreshes there only",
         ctx do
      assert {:ok, %TokenSet{issuer: @issuer_a, client_id: "client"} = obtained} =
               AuthorizationCode.exchange("code-1",
                 token_endpoint: @issuer_a <> "/token",
                 issuer: @issuer_a,
                 client_id: "client",
                 redirect_uri: "https://client.example/callback",
                 code_verifier: PKCE.code_verifier(),
                 req_options: [plug: token_endpoint(self())]
               )

      assert_received {:token_request, "as-a.example", "/token", _form}

      assert {:error, :client_auth_mismatch} =
               Token.refresh(ctx.coordinator, :exchange_other, obtained, refresh_opts(@issuer_b))

      refute_received {:token_request, _host, _path, _form}

      assert {:ok, %RefreshResult{tokens: %TokenSet{issuer: @issuer_a}}} =
               Token.refresh(ctx.coordinator, :exchange_same, obtained, refresh_opts(@issuer_a))

      assert_received {:token_request, "as-a.example", "/token",
                       %{"refresh_token" => "refresh-rotated"}}
    end
  end
end
