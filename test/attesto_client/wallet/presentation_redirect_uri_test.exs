defmodule AttestoClient.Wallet.PresentationRedirectURITest do
  use ExUnit.Case, async: true

  alias Attesto.SdJwtVc
  alias AttestoClient.Error
  alias AttestoClient.Wallet.Presentation
  alias AttestoClient.Wallet.PresentationRequest

  @now 1_700_000_000

  defp request do
    %PresentationRequest{
      client_id: "https://verifier.example.com",
      nonce: "nonce-1",
      response_uri: "https://verifier.example.com/response",
      response_mode: "direct_post",
      dcql_query: %{
        "credentials" => [
          %{
            "id" => "identity",
            "format" => "dc+sd-jwt",
            "meta" => %{"vct_values" => ["identity"]}
          }
        ]
      },
      state: nil,
      client_metadata: %{"vp_formats_supported" => %{"dc+sd-jwt" => %{}}}
    }
  end

  defp vp_token, do: %{"identity" => ["presentation-string"]}

  defp verifier_plug(response_body) do
    fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(200, JSON.encode!(response_body))
    end
  end

  defp issue_held_sd_jwt do
    issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
    {_type, issuer_public} = JOSE.JWK.to_public_map(issuer_jwk)
    holder_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_type, holder_public} = JOSE.JWK.to_public_map(holder_jwk)

    credential =
      SdJwtVc.issue(
        [iss: "https://issuer.example.com", vct: "identity", pem: issuer_pem],
        claims: %{"given_name" => "Alice"},
        cnf: %{"jwk" => holder_public},
        iat: @now
      )

    {:ok, %{claims: claims}} =
      SdJwtVc.verify(credential, issuer_public, now: @now, resolve_status: false)

    held = %{
      format: "dc+sd-jwt",
      credential: credential,
      claims: claims,
      holder_binding: %{"jwk" => holder_public}
    }

    {held, holder_jwk}
  end

  describe "submit/3 redirect_uri validation" do
    test "accepts responses without redirect_uri" do
      assert {:ok, %{"ok" => true}} =
               Presentation.submit(request(), vp_token(),
                 req_options: [plug: verifier_plug(%{"ok" => true})]
               )
    end

    test "accepts valid https redirect_uri values" do
      for uri <- [
            "https://verifier.example/continue?response_code=abc123",
            "HTTPS://verifier.example:8443/done"
          ] do
        assert {:ok, %{"redirect_uri" => ^uri}} =
                 Presentation.submit(request(), vp_token(),
                   req_options: [plug: verifier_plug(%{"redirect_uri" => uri})]
                 )
      end
    end

    test "refuses non-https, relative, malformed, and non-string redirect_uri values by default" do
      disallowed = [
        "http://verifier.example/continue",
        "http://localhost:4000/continue",
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "vbscript:msgbox(1)",
        "myapp://callback?response_code=abc",
        "/relative/path",
        "continue?code=1",
        "//evil.example/continue",
        "not a uri",
        "https://",
        "https://user:pass@verifier.example/continue",
        "https://verifier.example/continue#fragment",
        "https://verifier.example/%ZZ",
        "https://verifier..example/continue",
        "",
        nil,
        123,
        [],
        %{}
      ]

      for value <- disallowed do
        assert {:error, :invalid_redirect_uri} =
                 Presentation.submit(request(), vp_token(),
                   req_options: [plug: verifier_plug(%{"redirect_uri" => value})]
                 ),
               "expected #{inspect(value)} to be refused"
      end
    end

    test "accepts explicitly allowed custom schemes for app-to-app flows" do
      opts = [allowed_redirect_schemes: ["https", "myapp", "com.example.wallet"]]

      for uri <- [
            "https://verifier.example/continue",
            "myapp://callback?response_code=abc",
            "MYAPP://callback?response_code=abc",
            "com.example.wallet:/callback?response_code=abc"
          ] do
        assert {:ok, %{"redirect_uri" => ^uri}} =
                 Presentation.submit(
                   request(),
                   vp_token(),
                   Keyword.put(opts, :req_options, plug: verifier_plug(%{"redirect_uri" => uri}))
                 )
      end

      for rejected <- [
            "otherapp://callback",
            "http://verifier.example/continue",
            "javascript:alert(1)",
            "data:text/plain,hello",
            "/relative/path",
            "https:/no-authority",
            "myapp:",
            "myapp://",
            "myapp://user@callback/done",
            "myapp://callback/done#frag",
            "myapp://callback:99999/done",
            "myapp://callback/%ZZ",
            "myapp://a..b/done"
          ] do
        assert {:error, :invalid_redirect_uri} =
                 Presentation.submit(
                   request(),
                   vp_token(),
                   Keyword.put(opts, :req_options,
                     plug: verifier_plug(%{"redirect_uri" => rejected})
                   )
                 ),
               "expected #{inspect(rejected)} to be refused"
      end
    end

    test "accepts valid http redirect_uri only when http is explicitly listed" do
      opts = [allowed_redirect_schemes: ["http"]]

      assert {:ok, %{"redirect_uri" => "http://verifier.example/continue"}} =
               Presentation.submit(
                 request(),
                 vp_token(),
                 Keyword.put(opts, :req_options,
                   plug: verifier_plug(%{"redirect_uri" => "http://verifier.example/continue"})
                 )
               )

      for bad_http <- [
            "http://",
            "http://user:pass@verifier.example/continue",
            "http://verifier.example/continue#frag"
          ] do
        assert {:error, :invalid_redirect_uri} =
                 Presentation.submit(
                   request(),
                   vp_token(),
                   Keyword.put(opts, :req_options,
                     plug: verifier_plug(%{"redirect_uri" => bad_http})
                   )
                 )
      end
    end

    test "refuses malformed or forbidden :allowed_redirect_schemes before any HTTP request" do
      parent = self()

      spy = fn conn ->
        send(parent, :unexpected_http)
        verifier_plug(%{"ok" => true}).(conn)
      end

      for invalid <- [
            "myapp",
            [:myapp],
            [""],
            ["1bad"],
            ["my:app"],
            ["my app"],
            ["javascript"],
            ["JavaScript"],
            ["data"],
            ["vbscript"],
            ["file"]
          ] do
        assert {:error, :invalid_redirect_schemes} =
                 Presentation.submit(request(), vp_token(),
                   allowed_redirect_schemes: invalid,
                   req_options: [plug: spy]
                 )
      end

      refute_received :unexpected_http
    end
  end

  describe "present/3 redirect_uri validation" do
    test "enforces redirect_uri scheme checks and option validation" do
      {held, holder_jwk} = issue_held_sd_jwt()
      parent = self()

      spy = fn conn ->
        send(parent, :unexpected_http)
        verifier_plug(%{"ok" => true}).(conn)
      end

      assert {:error, :invalid_redirect_schemes} =
               Presentation.present(request(), [held],
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now,
                 allowed_redirect_schemes: ["javascript"],
                 req_options: [plug: spy]
               )

      refute_received :unexpected_http

      assert {:error, :invalid_redirect_uri} =
               Presentation.present(request(), [held],
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now,
                 req_options: [plug: verifier_plug(%{"redirect_uri" => "javascript:alert(1)"})]
               )

      assert {:ok, %{"redirect_uri" => "myapp://done?response_code=1"}} =
               Presentation.present(request(), [held],
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now,
                 allowed_redirect_schemes: ["myapp"],
                 req_options: [
                   plug: verifier_plug(%{"redirect_uri" => "myapp://done?response_code=1"})
                 ]
               )
    end
  end

  test "projects redirect_uri error codes" do
    assert Error.project(:invalid_redirect_uri) == %{
             code: :invalid_redirect_uri,
             http_status: nil
           }

    assert Error.project(:invalid_redirect_schemes) == %{
             code: :invalid_redirect_schemes,
             http_status: nil
           }
  end
end
