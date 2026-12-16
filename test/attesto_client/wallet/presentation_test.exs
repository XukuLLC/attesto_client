defmodule AttestoClient.Wallet.PresentationTest do
  use ExUnit.Case, async: true

  alias Attesto.{Mdoc, SdJwtVc, VpToken}
  alias AttestoClient.Test.MixedJWKS
  alias AttestoClient.Wallet.Presentation
  alias AttestoClient.Wallet.Presentation.Mdoc, as: MdocPresentation
  alias AttestoClient.Wallet.PresentationRequest

  @doc_type "org.iso.18013.5.1.mDL"
  @mdl_namespace "org.iso.18013.5.1"
  @now 1_700_000_000

  defp ec_keypair do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_type, public} = JOSE.JWK.to_public_map(jwk)
    {jwk, public}
  end

  defp request(overrides \\ %{}) do
    struct!(
      PresentationRequest,
      Map.merge(
        %{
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
          client_metadata: %{"vp_formats_supported" => %{"dc+sd-jwt" => %{}, "mso_mdoc" => %{}}}
        },
        overrides
      )
    )
  end

  # Mirrors the held-credential shape `AttestoClient.Wallet.request_credential/3`
  # returns: `:claims` comes from verifying the issued credential, exactly as
  # the wallet does on receipt.
  defp issue_held_sd_jwt(issuer_pem, holder_public, opts \\ []) do
    issue_opts =
      [
        claims: %{"given_name" => "Alice", "family_name" => "Example"},
        cnf: %{"jwk" => holder_public},
        iat: @now
      ]
      |> Keyword.merge(opts)

    credential =
      SdJwtVc.issue(
        [iss: "https://issuer.example.com", vct: "identity", pem: issuer_pem],
        issue_opts
      )

    {:ok, %{claims: claims}} =
      SdJwtVc.verify(credential, issuer_jwks_for(issuer_pem), now: @now, resolve_status: false)

    %{
      format: "dc+sd-jwt",
      credential: credential,
      claims: claims,
      holder_binding: %{"jwk" => holder_public}
    }
  end

  defp issuer_jwks_for(issuer_pem) do
    {_type, public} = issuer_pem |> JOSE.JWK.from_pem() |> JOSE.JWK.to_public_map()
    public
  end

  describe "SD-JWT VC round trip" do
    test "a built presentation verifies with Attesto.VpToken.verify/2 and recovers the disclosed claims" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{
                "id" => "identity",
                "format" => "dc+sd-jwt",
                "claims" => [%{"path" => ["given_name"]}, %{"path" => ["family_name"]}]
              }
            ]
          }
        })

      assert {:ok, vp_token} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now
               )

      assert %{"identity" => [presentation]} = vp_token
      assert is_binary(presentation)

      assert {:ok, %{"identity" => [result]}} =
               VpToken.verify(vp_token,
                 nonce: req.nonce,
                 audience: req.client_id,
                 issuer_jwks: issuer_jwks_for(issuer_pem),
                 now: @now
               )

      assert result.vct == "identity"
      assert result.iss == "https://issuer.example.com"
      assert result.claims["given_name"] == "Alice"
      assert result.claims["family_name"] == "Example"
    end

    test "SD-JWT key binding applies the private key signing rule" do
      issuer_pem = JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_pem() |> elem(1)
      {holder, public} = ec_keypair()
      {_, fields} = JOSE.JWK.to_map(holder)
      held = issue_held_sd_jwt(issuer_pem, public)
      req = request()

      assert {:ok, vp_token} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => Map.put(fields, "key_ops", ["sign"])},
                 now: @now
               )

      assert {:ok, _} =
               VpToken.verify(vp_token,
                 nonce: req.nonce,
                 audience: req.client_id,
                 issuer_jwks: issuer_jwks_for(issuer_pem),
                 now: @now
               )

      assert {:error, {"identity", {:signing_failed, "signing operation failed"}}} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => Map.put(fields, "key_ops", ["verify"])},
                 now: @now
               )
    end

    test "uses the issuer-selected SHA-384 and SHA-512 algorithms for sd_hash" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{
                "id" => "identity",
                "format" => "dc+sd-jwt",
                "claims" => [%{"path" => ["given_name"]}]
              }
            ]
          }
        })

      for {sd_alg, hash_alg} <- [{"sha-384", :sha384}, {"sha-512", :sha512}] do
        held = issue_held_sd_jwt(issuer_pem, holder_public, sd_alg: sd_alg)

        assert {:ok, %{"identity" => [presentation]}} =
                 Presentation.build_vp_token(%{"identity" => held}, req,
                   holder_keys: %{"identity" => holder_jwk},
                   now: @now
                 )

        segments = String.split(presentation, "~")
        kb_jwt = List.last(segments)
        sd_input = segments |> Enum.drop(-1) |> Enum.join("~") |> Kernel.<>("~")

        assert {:ok, %{"sd_hash" => sd_hash}} = Attesto.JWS.peek_json(kb_jwt, :payload)
        expected = hash_alg |> :crypto.hash(sd_input) |> Attesto.JWS.encode64()
        assert sd_hash == expected

        assert {:ok, %{"identity" => [result]}} =
                 VpToken.verify(%{"identity" => [presentation]},
                   nonce: req.nonce,
                   audience: req.client_id,
                   issuer_jwks: issuer_jwks_for(issuer_pem),
                   now: @now
                 )

        assert result.claims["given_name"] == "Alice"
      end
    end

    test "restricts the presentation to simple top-level requested claims" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{
                "id" => "identity",
                "format" => "dc+sd-jwt",
                "claims" => [%{"path" => ["given_name"]}]
              }
            ]
          }
        })

      assert {:ok, %{"identity" => [presentation]}} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now
               )

      assert {:ok, %{"identity" => [result]}} =
               VpToken.verify(%{"identity" => [presentation]},
                 nonce: req.nonce,
                 audience: req.client_id,
                 issuer_jwks: issuer_jwks_for(issuer_pem),
                 now: @now
               )

      assert result.claims["given_name"] == "Alice"
      refute Map.has_key?(result.claims, "family_name")
    end

    test "requires a holder key for every selected query id" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {_holder_jwk, holder_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)
      req = request()

      assert {:error, {"identity", :missing_holder_key}} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{},
                 now: @now
               )

      assert {:error, {"identity", :missing_holder_keys}} =
               Presentation.build_vp_token(%{"identity" => held}, req, now: @now)
    end

    test "rejects direct_post.jwt without authenticated encryption metadata" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)
      req = request(%{response_mode: "direct_post.jwt"})

      assert {:error, :invalid_encryption_metadata} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => holder_jwk}
               )
    end
  end

  describe "security regressions" do
    defp disclosure(salt, name, value),
      do: [salt, name, value] |> JSON.encode!() |> Base.url_encode64(padding: false)

    defp digest(disclosure),
      do: :sha256 |> :crypto.hash(disclosure) |> Base.url_encode64(padding: false)

    defp b64(map), do: map |> JSON.encode!() |> Base.url_encode64(padding: false)

    test "claim minimisation keeps only TOP-LEVEL disclosures, not a colliding nested one" do
      {holder_jwk, holder_public} = ec_keypair()

      # Two Disclosures with the SAME leaf name "name": one is a top-level claim
      # (its digest is in the issuer payload's `_sd`), the other is nested (its
      # digest is not). A request for the top-level `["name"]` must not leak the
      # nested one.
      top = disclosure("salt-top", "name", "TopValue")
      nested = disclosure("salt-nested", "name", "NestedSecret")

      payload =
        b64(%{
          "iss" => "https://issuer.example.com",
          "vct" => "identity",
          "cnf" => %{"jwk" => holder_public},
          "_sd" => [digest(top)],
          "iat" => @now
        })

      issuer_jwt = b64(%{"alg" => "ES256", "typ" => "dc+sd-jwt"}) <> "." <> payload <> ".sig"
      credential = "#{issuer_jwt}~#{top}~#{nested}~"

      held = %{
        format: "dc+sd-jwt",
        credential: credential,
        claims: %{"vct" => "identity", "name" => "TopValue"},
        holder_binding: %{"jwk" => holder_public}
      }

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{"id" => "identity", "format" => "dc+sd-jwt", "claims" => [%{"path" => ["name"]}]}
            ]
          }
        })

      assert {:ok, %{"identity" => [presentation]}} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now
               )

      assert String.contains?(presentation, top)
      refute String.contains?(presentation, nested)
    end

    defp held_from_payload(issuer_key, holder_public, subject, disclosures) do
      payload =
        Map.merge(subject, %{
          "iss" => "https://issuer.example.com",
          "vct" => "identity",
          "cnf" => %{"jwk" => holder_public},
          "iat" => @now
        })

      header = %{"alg" => "ES256", "typ" => "dc+sd-jwt"}
      issuer_jwt = Attesto.JWS.sign_compact_jwk(issuer_key, header, payload)
      credential = Enum.join([issuer_jwt | disclosures] ++ [""], "~")
      {_type, issuer_public} = JOSE.JWK.to_public_map(issuer_key)
      {:ok, %{claims: claims}} = SdJwtVc.verify(credential, issuer_public, now: @now)

      %{
        format: "dc+sd-jwt",
        credential: credential,
        claims: claims,
        holder_binding: %{"jwk" => holder_public}
      }
    end

    defp present_path(held, issuer_key, holder_jwk, path) do
      query = %{"id" => "identity", "format" => "dc+sd-jwt", "claims" => [%{"path" => path}]}
      req = request(%{dcql_query: %{"credentials" => [query]}})

      {:ok, vp_token} =
        Presentation.build_vp_token(%{"identity" => held}, req,
          holder_keys: %{"identity" => holder_jwk},
          now: @now
        )

      {_type, issuer_public} = JOSE.JWK.to_public_map(issuer_key)

      VpToken.verify(vp_token,
        nonce: req.nonce,
        audience: req.client_id,
        issuer_jwks: issuer_public,
        now: @now
      )
    end

    test "array indexes skip decoy digests, so the selected element is the one disclosed" do
      issuer_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {holder_jwk, holder_public} = ec_keypair()
      de = Attesto.SdJwt.array_disclosure("salt-de", "DE")
      us = Attesto.SdJwt.array_disclosure("salt-us", "US")

      nationalities = [
        %{"..." => digest("decoy")},
        %{"..." => digest(de)},
        %{"..." => digest(us)}
      ]

      held =
        held_from_payload(issuer_key, holder_public, %{"nationalities" => nationalities}, [de, us])

      assert held.claims["nationalities"] == ["DE", "US"]

      assert {:ok, %{"identity" => [result]}} =
               present_path(held, issuer_key, holder_jwk, ["nationalities", 1])

      assert result.claims["nationalities"] == ["US"]

      assert {:ok, %{"identity" => [result]}} =
               present_path(held, issuer_key, holder_jwk, ["nationalities", 0])

      assert result.claims["nationalities"] == ["DE"]
    end

    test "a wildcard path keeps the array element disclosures its selected claims sit in" do
      issuer_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {holder_jwk, holder_public} = ec_keypair()
      path = ["degrees", nil, "type"]
      bsc = Attesto.SdJwt.object_disclosure("salt-t0", "type", "BSc")
      msc = Attesto.SdJwt.object_disclosure("salt-t1", "type", "MSc")
      year = Attesto.SdJwt.object_disclosure("salt-y0", "year", 2020)
      first = Attesto.SdJwt.array_disclosure("salt-e0", %{"_sd" => [digest(bsc), digest(year)]})
      second = Attesto.SdJwt.array_disclosure("salt-e1", %{"_sd" => [digest(msc)]})
      degrees = [%{"..." => digest(first)}, %{"..." => digest(second)}]

      held =
        held_from_payload(issuer_key, holder_public, %{"degrees" => degrees}, [
          first,
          second,
          bsc,
          msc,
          year
        ])

      assert {:ok, %{"identity" => [result]}} = present_path(held, issuer_key, holder_jwk, path)
      assert result.claims["degrees"] == [%{"type" => "BSc"}, %{"type" => "MSc"}]

      whole_first = Attesto.SdJwt.array_disclosure("salt-w0", %{"type" => "BSc"})
      whole_second = Attesto.SdJwt.array_disclosure("salt-w1", %{"type" => "MSc"})
      degrees = [%{"..." => digest(whole_first)}, %{"..." => digest(whole_second)}]

      held =
        held_from_payload(issuer_key, holder_public, %{"degrees" => degrees}, [
          whole_first,
          whole_second
        ])

      assert {:ok, %{"identity" => [result]}} = present_path(held, issuer_key, holder_jwk, path)
      assert result.claims["degrees"] == [%{"type" => "BSc"}, %{"type" => "MSc"}]
    end

    test "submit/3 refuses plaintext downgrade without encryption metadata" do
      req = request(%{response_mode: "direct_post.jwt"})

      assert {:error, :invalid_encryption_metadata} =
               Presentation.submit(req, %{"identity" => "eyJ..."}, [])
    end

    test "build refuses to sign with a holder key the credential is not bound to" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {_holder_jwk, holder_public} = ec_keypair()
      {wrong_key, _wrong_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)
      req = request()

      assert {:error, {"identity", :holder_key_mismatch}} =
               Presentation.build_vp_token(%{"identity" => held}, req,
                 holder_keys: %{"identity" => wrong_key},
                 now: @now
               )
    end

    test "build rejects a symmetric holder key without raising" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {_holder_jwk, holder_public} = ec_keypair()
      held = issue_held_sd_jwt(issuer_pem, holder_public)

      assert {:error, {"identity", :invalid_key}} =
               Presentation.build_vp_token(%{"identity" => held}, request(),
                 holder_keys: %{"identity" => JOSE.JWK.generate_key({:oct, 32})},
                 now: @now
               )
    end

    test "rejects an invalid key-binding time before signing" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()
      held = issue_held_sd_jwt(issuer_pem, holder_public)

      for invalid_now <- [-1, 1.5, "1700000000"] do
        assert {:error, {"identity", :invalid_time}} =
                 Presentation.build_vp_token(%{"identity" => held}, request(),
                   holder_keys: %{"identity" => holder_jwk},
                   now: invalid_now
                 )
      end
    end

    test "rejects an invalid key-binding kid before signing" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()
      held = issue_held_sd_jwt(issuer_pem, holder_public)

      for invalid_kid <- ["", 42] do
        assert {:error, {"identity", :invalid_kid}} =
                 Presentation.build_vp_token(%{"identity" => held}, request(),
                   holder_keys: %{"identity" => holder_jwk},
                   kid: invalid_kid,
                   now: @now
                 )
      end
    end
  end

  describe "select/2" do
    test "matches by format, vct_values, and requested claim presence" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {_holder_jwk, holder_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)
      req = request()

      assert {:ok, %{"identity" => ^held}} = Presentation.select(req.dcql_query, [held])
    end

    test "returns :no_match when no held credential satisfies a query" do
      req = request()
      assert {:error, {:no_match, "identity"}} = Presentation.select(req.dcql_query, [])
    end

    test "returns :no_match when the vct doesn't match" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {_holder_jwk, holder_public} = ec_keypair()

      credential =
        SdJwtVc.issue([iss: "https://issuer.example.com", vct: "other-type", pem: issuer_pem],
          claims: %{"given_name" => "Alice"},
          cnf: %{"jwk" => holder_public},
          iat: @now
        )

      {:ok, %{claims: claims}} =
        SdJwtVc.verify(credential, issuer_jwks_for(issuer_pem), now: @now, resolve_status: false)

      held = %{
        format: "dc+sd-jwt",
        credential: credential,
        claims: claims,
        holder_binding: %{"jwk" => holder_public}
      }

      req = request()
      assert {:error, {:no_match, "identity"}} = Presentation.select(req.dcql_query, [held])
    end
  end

  describe "submit/3 and present/3" do
    defp form_plug(parent) do
      fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        send(parent, {:submitted, URI.decode_query(body)})

        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(200, JSON.encode!(%{"ok" => true}))
      end
    end

    test "submit/3 POSTs the JSON-encoded vp_token and state" do
      req = request(%{state: "state-xyz"})
      vp_token = %{"identity" => ["presentation-string"]}

      assert {:ok, %{"ok" => true}} =
               Presentation.submit(req, vp_token, req_options: [plug: form_plug(self())])

      assert_receive {:submitted, form}
      assert JSON.decode!(form["vp_token"]) == vp_token
      assert form["state"] == "state-xyz"
    end

    test "present/3 selects, builds, and submits in one call" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = ec_keypair()

      held = issue_held_sd_jwt(issuer_pem, holder_public)

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{
                "id" => "identity",
                "format" => "dc+sd-jwt",
                "claims" => [%{"path" => ["given_name"]}]
              }
            ]
          }
        })

      assert {:ok, %{"ok" => true}} =
               Presentation.present(req, [held],
                 holder_keys: %{"identity" => holder_jwk},
                 now: @now,
                 req_options: [plug: form_plug(self())]
               )

      assert_receive {:submitted, form}
      assert %{"identity" => [presentation]} = JSON.decode!(form["vp_token"])

      assert {:ok, %{"identity" => [result]}} =
               VpToken.verify(%{"identity" => [presentation]},
                 nonce: req.nonce,
                 audience: req.client_id,
                 issuer_jwks: issuer_jwks_for(issuer_pem),
                 now: @now
               )

      assert result.claims["given_name"] == "Alice"
    end
  end

  describe "mso_mdoc presentations" do
    defp mdoc_holder_keypair, do: ec_keypair()

    defp issue_held_mdoc(issuer_pem, holder_public) do
      {:ok, issued} =
        Mdoc.issue(
          device_key: holder_public,
          doc_type: @doc_type,
          issuer_pem: issuer_pem,
          namespaces: %{@mdl_namespace => %{"given_name" => "Jane", "family_name" => "Doe"}},
          validity: %{signed: @now - 10, valid_from: @now - 5, valid_until: @now + 3600}
        )

      {:ok, %{namespaces: namespaces, doc_type: doc_type}} =
        Mdoc.verify(issued, issuer_jwks_for(issuer_pem), now: @now)

      %{
        format: "mso_mdoc",
        credential: issued,
        claims: namespaces,
        holder_binding: holder_public,
        doc_type: doc_type
      }
    end

    test "a built DeviceResponse verifies with Attesto.VpToken.verify/2" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {holder_jwk, holder_public} = mdoc_holder_keypair()

      held = issue_held_mdoc(issuer_pem, holder_public)

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{
                "id" => "mdl",
                "format" => "mso_mdoc",
                "meta" => %{"doctype_value" => @doc_type},
                "claims" => [
                  %{"path" => [@mdl_namespace, "given_name"]},
                  %{"path" => [@mdl_namespace, "family_name"]}
                ]
              }
            ]
          }
        })

      assert {:ok, %{"mdl" => [device_response]}} =
               Presentation.build_vp_token(%{"mdl" => held}, req,
                 holder_keys: %{"mdl" => holder_jwk},
                 now: @now
               )

      assert {:ok, %{"mdl" => [result]}} =
               VpToken.verify(%{"mdl" => [device_response]},
                 nonce: req.nonce,
                 audience: req.client_id,
                 issuer_jwks: issuer_jwks_for(issuer_pem),
                 response_uri: req.response_uri,
                 formats: %{"mdl" => "mso_mdoc"},
                 now: @now
               )

      assert result.doc_type == @doc_type

      assert result.namespaces == %{
               @mdl_namespace => %{"given_name" => "Jane", "family_name" => "Doe"}
             }
    end

    test "mdoc holder keys retain signing usage checks before PEM conversion" do
      issuer = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer |> JOSE.JWK.to_pem() |> elem(1)
      {holder, public} = mdoc_holder_keypair()
      {_, fields} = JOSE.JWK.to_map(holder)
      held = issue_held_mdoc(issuer_pem, public)
      req = request()
      signing = Map.put(fields, "key_ops", ["sign"])

      for key <- [signing, JOSE.JWK.from_map(signing)] do
        assert {:ok, response} = MdocPresentation.build_device_response(held, req, key)

        assert {:ok, _} =
                 VpToken.verify(%{"mdl" => [response]},
                   nonce: req.nonce,
                   audience: req.client_id,
                   issuer_jwks: issuer_jwks_for(issuer_pem),
                   response_uri: req.response_uri,
                   formats: %{"mdl" => "mso_mdoc"},
                   now: @now
                 )
      end

      for ops <- [["verify"], [], nil, ["sign", 7]] do
        assert {:error, :invalid_key} =
                 MdocPresentation.build_device_response(
                   held,
                   req,
                   Map.put(fields, "key_ops", ops)
                 )
      end
    end

    test "select/2 matches by doctype_value" do
      issuer_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer_jwk |> JOSE.JWK.to_pem() |> elem(1)
      {_holder_jwk, holder_public} = mdoc_holder_keypair()

      held = issue_held_mdoc(issuer_pem, holder_public)

      dcql_query = %{
        "credentials" => [
          %{"id" => "mdl", "format" => "mso_mdoc", "meta" => %{"doctype_value" => @doc_type}}
        ]
      }

      assert {:ok, %{"mdl" => ^held}} = Presentation.select(dcql_query, [held])

      wrong_type_query = %{
        "credentials" => [
          %{"id" => "mdl", "format" => "mso_mdoc", "meta" => %{"doctype_value" => "other.type"}}
        ]
      }

      assert {:error, {:no_match, "mdl"}} = Presentation.select(wrong_type_query, [held])
    end

    test "rejects an oversized encoded IssuerSigned before Base64URL decoding" do
      {holder_jwk, holder_public} = mdoc_holder_keypair()

      oversized_issuer_signed =
        %{
          "issuerAuth" => [],
          "nameSpaces" => %{},
          "padding" => :binary.copy(<<0>>, 1_048_576)
        }
        |> CBOR.encode()
        |> Base.url_encode64(padding: false)

      max_encoded_bytes = div(1_048_576 * 4 + 2, 3)
      assert byte_size(oversized_issuer_signed) > max_encoded_bytes

      held = %{
        format: "mso_mdoc",
        credential: oversized_issuer_signed,
        claims: %{},
        holder_binding: holder_public,
        doc_type: @doc_type
      }

      req =
        request(%{
          dcql_query: %{
            "credentials" => [
              %{"id" => "mdl", "format" => "mso_mdoc", "meta" => %{"doctype_value" => @doc_type}}
            ]
          }
        })

      assert {:error, {"mdl", :incompatible_verifier_format}} =
               Presentation.build_vp_token(%{"mdl" => held}, req,
                 holder_keys: %{"mdl" => holder_jwk},
                 now: @now
               )
    end
  end

  test "status is fetched again before presentation and revoked or unavailable credentials are refused" do
    issuer = JOSE.JWK.generate_key({:ec, "P-256"})
    issuer_pem = issuer |> JOSE.JWK.to_pem() |> elem(1)
    {holder, holder_public} = ec_keypair()
    uri = "https://status.example/list"

    good = issuer_jwks_for(issuer_pem)
    keys = MixedJWKS.unusable_keys(good) ++ [good]

    held =
      issue_held_sd_jwt(issuer_pem, holder_public, status: Attesto.StatusList.reference(uri, 0))
      |> Map.put(:issuer_key, %{"keys" => keys})
      |> Map.update!(:claims, &Map.delete(&1, "status"))

    req = request()

    for state <- [0, 1, :unreachable, :invalid, :missing_iat] do
      claims = %{
        "sub" => uri,
        "iat" => @now,
        "status_list" => Attesto.StatusList.build([if(state == 1, do: 1, else: 0)])
      }

      claims = if state == :missing_iat, do: Map.delete(claims, "iat"), else: claims

      {_jws, jwt} =
        issuer
        |> JOSE.JWT.sign(%{"alg" => "ES256", "typ" => "statuslist+jwt"}, claims)
        |> JOSE.JWS.compact()

      resolver = fn ^uri, "application/statuslist+jwt" ->
        case state do
          :unreachable -> {:error, :unreachable}
          :invalid -> {:ok, "invalid.signature.token"}
          _ -> {:ok, jwt}
        end
      end

      build = fn held ->
        Presentation.build_vp_token(%{"identity" => held}, req,
          holder_keys: %{"identity" => holder},
          now: @now,
          resolve_status: resolver
        )
      end

      result = build.(held)

      case state do
        0 ->
          assert {:ok, _} = result

          for entry <- [nil | MixedJWKS.malformed_maps(good)] do
            assert {:ok, _} = build.(%{held | issuer_key: %{"keys" => [entry | keys]}})
          end

        1 ->
          assert {:error, {"identity", :credential_revoked}} = result

        :unreachable ->
          assert {:error, {"identity", :unreachable}} = result

        :missing_iat ->
          assert {:error, {"identity", :invalid_status_list}} = result

        :invalid ->
          assert {:error, {"identity", _}} = result
      end
    end
  end

  for operation <- [:build_vp_token, :present] do
    @operation operation
    test "#{operation}: a second status GET failure retains credential context" do
      issuer = JOSE.JWK.generate_key({:ec, "P-256"})
      issuer_pem = issuer |> JOSE.JWK.to_pem() |> elem(1)
      {holder, holder_public} = ec_keypair()
      uri = "https://status.example/list"

      held =
        issue_held_sd_jwt(issuer_pem, holder_public, status: Attesto.StatusList.reference(uri, 0))
        |> Map.put(:issuer_key, issuer_jwks_for(issuer_pem))

      query = %{
        "credentials" =>
          Enum.map(["first", "second"], fn id ->
            %{"id" => id, "format" => "dc+sd-jwt", "meta" => %{"vct_values" => ["identity"]}}
          end)
      }

      req = request(%{dcql_query: query})
      selection = %{"first" => held, "second" => held}
      claims = %{"sub" => uri, "iat" => @now, "status_list" => Attesto.StatusList.build([0])}

      {_, jwt} =
        issuer
        |> JOSE.JWT.sign(%{"alg" => "ES256", "typ" => "statuslist+jwt"}, claims)
        |> JOSE.JWS.compact()

      calls = :atomics.new(1, [])

      resolver = fn ^uri, "application/statuslist+jwt" ->
        if :atomics.add_get(calls, 1, 1) == 1,
          do: {:ok, jwt},
          else: {:error, {:not_sent, {:transport, :econnrefused}}}
      end

      opts = [
        selection: selection,
        holder_keys: %{"first" => holder, "second" => holder},
        now: @now,
        resolve_status: resolver
      ]

      result =
        if @operation == :present,
          do: Presentation.present(req, [held], opts),
          else: Presentation.build_vp_token(selection, req, opts)

      assert {:error, {"second", {:not_sent, {:transport, :econnrefused}}}} = result
      assert :atomics.get(calls, 1) == 2
    end
  end

  test "mdoc status is read from the signed MSO even when stored derived fields are absent" do
    {issuer, issuer_public} = ec_keypair()
    {holder, holder_public} = ec_keypair()
    pem = issuer |> JOSE.JWK.to_pem() |> elem(1)
    uri = "https://status.example/mdoc"

    req =
      request(%{dcql_query: %{"credentials" => [%{"id" => "identity", "format" => "mso_mdoc"}]}})

    for kind <- [:status_list, :identifier_list] do
      status =
        case kind do
          :status_list -> %{"status_list" => %{"idx" => 0, "uri" => uri}}
          :identifier_list -> %{"identifier_list" => %{"id" => <<1, 2>>, "uri" => uri}}
        end

      {:ok, credential} =
        Mdoc.issue(
          issuer_pem: pem,
          doc_type: @doc_type,
          device_key: holder_public,
          namespaces: %{@mdl_namespace => %{"given_name" => "Alice"}},
          validity: %{signed: @now - 1, valid_from: @now - 1, valid_until: @now + 3600},
          status: status
        )

      {:ok, verified} = Mdoc.verify(credential, issuer_public, now: @now, resolve_status: false)

      held = %{
        format: "mso_mdoc",
        credential: credential,
        claims: verified.namespaces,
        holder_binding: verified.device_key,
        doc_type: verified.doc_type,
        issuer_key: issuer_public
      }

      for revoked <- [false, true] do
        {accept, token} =
          case kind do
            :status_list ->
              {"application/statuslist+cwt",
               Attesto.StatusList.issue_cwt(pem, uri, [if(revoked, do: 1, else: 0)], now: @now)}

            :identifier_list ->
              {"application/identifierlist+cwt",
               Attesto.StatusList.issue_identifier_list_cwt(
                 pem,
                 uri,
                 if(revoked, do: [<<1, 2>>], else: []),
                 now: @now
               )}
          end

        resolver = fn ^uri, ^accept -> {:ok, token} end

        result =
          Presentation.build_vp_token(%{"identity" => held}, req,
            holder_keys: %{"identity" => holder},
            now: @now,
            resolve_status: resolver
          )

        if revoked do
          assert {:error, {"identity", :credential_revoked}} = result
        else
          assert {:ok, _} = result
        end
      end

      assert {:error, {"identity", :missing_status_trust}} =
               Presentation.build_vp_token(%{"identity" => Map.delete(held, :issuer_key)}, req,
                 holder_keys: %{"identity" => holder},
                 now: @now,
                 resolve_status: fn _, _ -> flunk("untrusted status must not be fetched") end
               )
    end
  end
end
