defmodule AttestoClient.WalletTest do
  use ExUnit.Case, async: true

  alias AttestoClient.Test.MixedJWKS
  alias AttestoClient.Wallet
  alias AttestoClient.Wallet.CredentialOffer

  @issuer "https://issuer.example.com"
  @client_id "wallet-client"
  @configuration_id "UniversityDegree"
  @pre_authorized_code "pre-auth-code-123"
  @access_token "access-token-abc"
  @c_nonce "server-nonce-1"
  # A non-empty trust anchor for fail-fast tests that assert a non-trust error;
  # `request_credential/3` now rejects missing/empty `:trusted` up front.
  @trusted_placeholder JOSE.JWK.generate_key({:ec, "P-256"})
                       |> JOSE.JWK.to_public_map()
                       |> elem(1)

  defp holder_key, do: JOSE.JWK.generate_key({:ec, "P-256"})

  defp issuer_keypair do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    pem = jwk |> JOSE.JWK.to_pem() |> elem(1)
    {_type, public} = JOSE.JWK.to_public_map(jwk)
    {pem, public}
  end

  defp offer(grants \\ nil) do
    grants =
      grants ||
        %{
          "urn:ietf:params:oauth:grant-type:pre-authorized_code" => %{
            "pre-authorized_code" => @pre_authorized_code
          }
        }

    {:ok, offer} =
      CredentialOffer.parse(%{
        "credential_issuer" => @issuer,
        "credential_configuration_ids" => [@configuration_id],
        "grants" => grants
      })

    offer
  end

  defp json(conn, status, body) do
    conn
    |> Plug.Conn.put_resp_content_type("application/json")
    |> Plug.Conn.send_resp(status, JSON.encode!(body))
  end

  defp read_json_body!(conn) do
    {:ok, body, conn} = Plug.Conn.read_body(conn)
    {JSON.decode!(body), conn}
  end

  # A full plug covering the token, nonce, and credential endpoints, issuing an
  # SD-JWT VC bound to whatever holder key the wallet's proof carries.
  defp sd_jwt_vc_plug(issuer_pem, test_pid, extra_claims \\ %{}) do
    fn conn ->
      case {conn.method, conn.request_path} do
        {"POST", "/token"} ->
          {:ok, body, conn} = Plug.Conn.read_body(conn)
          form = URI.decode_query(body)
          send(test_pid, {:token_request, form})
          json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

        {"POST", "/nonce"} ->
          send(test_pid, :nonce_request)
          json(conn, 200, %{"c_nonce" => @c_nonce})

        {"POST", "/credential"} ->
          {request, conn} = read_json_body!(conn)

          send(
            test_pid,
            {:credential_request, Plug.Conn.get_req_header(conn, "authorization"), request}
          )

          proof_jwt = hd(request["proofs"]["jwt"])

          {:ok, %{jwk: holder_jwk}} =
            Attesto.CredentialProof.verify_jwt(proof_jwt,
              issuer: @issuer,
              nonce: @c_nonce,
              client_id: @client_id
            )

          credential =
            Attesto.SdJwtVc.issue(
              [iss: @issuer, vct: @configuration_id, pem: issuer_pem],
              claims: %{"given_name" => "Jane"},
              cnf: %{"jwk" => holder_jwk}
            )

          credential = add_signed_claims(credential, issuer_pem, extra_claims)
          json(conn, 200, Attesto.CredentialResponse.build(credential))
      end
    end
  end

  defp add_signed_claims(credential, _issuer_pem, claims) when map_size(claims) == 0,
    do: credential

  # Re-sign the issuer JWT so the fixture can carry claims issuance rejects.
  defp add_signed_claims(credential, issuer_pem, extra_claims) do
    [jwt, disclosures] = String.split(credential, "~", parts: 2)
    {:ok, claims} = Attesto.JWS.peek_json(jwt, :payload)
    {:ok, header} = Attesto.JWS.peek_json(jwt, :protected)

    Attesto.JWS.sign_compact(issuer_pem, header, Map.merge(claims, extra_claims)) <>
      "~" <> disclosures
  end

  describe "request_credential/3 - pre-authorized_code flow, SD-JWT VC" do
    test "exchanges the code, proves the holder key, and returns the verified credential" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      key = holder_key()

      assert {:ok, result} =
               Wallet.request_credential(offer(), key,
                 token_endpoint: "#{@issuer}/token",
                 nonce_endpoint: "#{@issuer}/nonce",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: sd_jwt_vc_plug(issuer_pem, self())]
               )

      assert %{c_nonce: @c_nonce, credentials: [held]} = result
      assert held.format == "dc+sd-jwt"
      assert held.claims["given_name"] == "Jane"
      assert held.claims["vct"] == @configuration_id

      {_type, expected_holder_jwk} = JOSE.JWK.to_public_map(key)
      assert held.holder_binding == %{"jwk" => expected_holder_jwk}

      assert_receive {:token_request, form}
      assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:pre-authorized_code"
      assert form["pre-authorized_code"] == @pre_authorized_code
      assert form["client_id"] == @client_id

      assert_receive :nonce_request

      assert_receive {:credential_request, ["Bearer #{@access_token}"], request}
      assert request["credential_configuration_id"] == @configuration_id
      assert [proof_jwt] = request["proofs"]["jwt"]
      assert is_binary(proof_jwt)
    end

    test "refuses an issuer-signed malformed aka_vcts claim" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      plug = sd_jwt_vc_plug(issuer_pem, self(), %{"aka_vcts" => [@configuration_id]})

      assert {:error, :invalid_aka_vcts} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 nonce_endpoint: "#{@issuer}/nonce",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )
    end

    test "checks mixed SD-JWT VC issuer keys" do
      {issuer_pem, good} = issuer_keypair()
      holder = holder_key()
      keys = MixedJWKS.unusable_keys(good) ++ [good]

      request = fn keys ->
        Wallet.request_credential(offer(), holder,
          access_token: @access_token,
          nonce_endpoint: "#{@issuer}/nonce",
          credential_endpoint: "#{@issuer}/credential",
          client_id: @client_id,
          format: "dc+sd-jwt",
          trusted: %{"keys" => keys},
          req_options: [plug: sd_jwt_vc_plug(issuer_pem, self())]
        )
      end

      assert {:ok, %{credentials: [_]}} = request.(keys)

      for entry <- [nil | MixedJWKS.malformed_maps(good)] do
        assert {:ok, %{credentials: [_]}} = request.([entry | keys])
      end
    end

    test "reuses a supplied access_token instead of exchanging the code" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      key = holder_key()
      test_pid = self()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)
            send(test_pid, {:credential_request, Plug.Conn.get_req_header(conn, "authorization")})
            proof_jwt = hd(request["proofs"]["jwt"])

            {:ok, %{jwk: holder_jwk}} =
              Attesto.CredentialProof.verify_jwt(proof_jwt, issuer: @issuer)

            credential =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{},
                cnf: %{"jwk" => holder_jwk}
              )

            json(conn, 200, Attesto.CredentialResponse.build(credential))
        end
      end

      assert {:ok, %{credentials: [held]}} =
               Wallet.request_credential(offer(), key,
                 access_token: "already-have-one",
                 credential_endpoint: "#{@issuer}/credential",
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )

      assert held.format == "dc+sd-jwt"
      assert_receive {:credential_request, ["Bearer already-have-one"]}
    end

    test "requires a tx_code when the offer's grant carries one, and forwards it" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      key = holder_key()
      test_pid = self()

      offer_with_tx_code =
        offer(%{
          "urn:ietf:params:oauth:grant-type:pre-authorized_code" => %{
            "pre-authorized_code" => @pre_authorized_code,
            "tx_code" => %{"input_mode" => "numeric", "length" => 4}
          }
        })

      opts = [
        token_endpoint: "#{@issuer}/token",
        nonce_endpoint: "#{@issuer}/nonce",
        credential_endpoint: "#{@issuer}/credential",
        client_id: @client_id,
        format: "dc+sd-jwt",
        trusted: issuer_jwk,
        req_options: [plug: sd_jwt_vc_plug(issuer_pem, test_pid)]
      ]

      assert {:error, :missing_tx_code} = Wallet.request_credential(offer_with_tx_code, key, opts)

      assert {:ok, %{credentials: [_held]}} =
               Wallet.request_credential(
                 offer_with_tx_code,
                 key,
                 Keyword.put(opts, :tx_code, "1234")
               )

      assert_receive {:token_request, form}
      assert form["tx_code"] == "1234"
    end

    test "returns a pending marker for a deferred (transaction_id) response" do
      key = holder_key()
      {_issuer_pem, issuer_jwk} = issuer_keypair()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            json(conn, 202, %{
              "transaction_id" => "txn-1",
              "interval" => 1,
              "notification_id" => "notif-1"
            })
        end
      end

      assert {:ok, %{credentials: [pending], c_nonce: nil, notification_id: "notif-1"}} =
               Wallet.request_credential(offer(), key,
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )

      assert pending == %{status: :pending, transaction_id: "txn-1", notification_id: "notif-1"}
    end

    test "rejects a malformed notification_id in a credential response" do
      {_issuer_pem, issuer_jwk} = issuer_keypair()

      for invalid <- ["", 42] do
        plug = fn conn ->
          case {conn.method, conn.request_path} do
            {"POST", "/token"} ->
              json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

            {"POST", "/credential"} ->
              json(conn, 202, %{
                "transaction_id" => "txn-1",
                "interval" => 1,
                "notification_id" => invalid
              })
          end
        end

        assert {:error, :invalid_credential_response} =
                 Wallet.request_credential(offer(), holder_key(),
                   token_endpoint: "#{@issuer}/token",
                   credential_endpoint: "#{@issuer}/credential",
                   client_id: @client_id,
                   format: "dc+sd-jwt",
                   trusted: issuer_jwk,
                   req_options: [plug: plug]
                 )
      end
    end
  end

  describe "request_credential/3 - DPoP sender-constraining" do
    # The token endpoint binds the access token to the DPoP key's jkt; the
    # credential endpoint checks a fresh proof carrying the token's ath. One
    # `:dpop` key threads through both legs.
    defp dpop_capturing_plug(issuer_pem, test_pid, token_type \\ "DPoP") do
      fn conn ->
        dpop = Plug.Conn.get_req_header(conn, "dpop")

        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            send(test_pid, {:token_dpop, dpop})
            json(conn, 200, %{"access_token" => @access_token, "token_type" => token_type})

          {"POST", "/nonce"} ->
            {:ok, body, conn} = Plug.Conn.read_body(conn)

            send(test_pid, {
              :nonce_transport,
              dpop,
              Plug.Conn.get_req_header(conn, "authorization"),
              URI.decode_query(body)
            })

            json(conn, 200, %{"c_nonce" => @c_nonce})

          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)
            send(test_pid, {:credential_dpop, dpop})

            {:ok, %{jwk: holder_jwk}} =
              Attesto.CredentialProof.verify_jwt(hd(request["proofs"]["jwt"]),
                issuer: @issuer,
                nonce: @c_nonce,
                client_id: @client_id
              )

            credential =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{"given_name" => "Jane"},
                cnf: %{"jwk" => holder_jwk}
              )

            json(conn, 200, Attesto.CredentialResponse.build(credential))
        end
      end
    end

    test "attaches a proof to both the token and credential requests, ath-bound" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      dpop_key = JOSE.JWK.generate_key({:ec, "P-256"})

      assert {:ok, %{credentials: [_held]}} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 nonce_endpoint: "#{@issuer}/nonce",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 dpop: dpop_key,
                 client_auth: {:client_secret_post, "wallet-secret"},
                 req_options: [plug: dpop_capturing_plug(issuer_pem, self())]
               )

      expected_jkt = Attesto.DPoP.compute_jkt(dpop_key)

      # Token leg: a proof for the token endpoint, no ath (no token yet).
      assert_receive {:token_dpop, [token_proof]}

      assert {:ok, %{jkt: ^expected_jkt, ath: nil, htm: "POST"}} =
               Attesto.DPoP.verify_proof(token_proof,
                 http_method: "POST",
                 http_uri: "#{@issuer}/token"
               )

      # Credential leg: same key, bound to the access token's ath.
      assert_receive {:credential_dpop, [credential_proof]}

      assert {:ok, %{jkt: ^expected_jkt, ath: ath, htm: "POST"}} =
               Attesto.DPoP.verify_proof(credential_proof,
                 http_method: "POST",
                 http_uri: "#{@issuer}/credential",
                 access_token: @access_token
               )

      assert ath == Attesto.DPoP.compute_ath(@access_token)

      assert_receive {:nonce_transport, [], [], %{}}
    end

    test "nonce requests strip every client-auth mode and DPoP while other legs stay authenticated" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      dpop_key = JOSE.JWK.generate_key({:ec, "P-256"})
      assertion_key = JOSE.JWK.generate_key({:ec, "P-256"})
      provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})

      assert {:ok, client_attestation} =
               AttestoClient.WalletAttestation.attestation(provider_key,
                 client_id: @client_id,
                 instance_key: instance_key
               )

      auth_cases = [
        basic: {:client_secret_basic, "wallet-secret"},
        private_key_jwt: {:private_key_jwt, assertion_key, audience: @issuer},
        client_attestation:
          {:client_attestation, client_attestation, instance_key, audience: @issuer}
      ]

      for {auth_name, client_auth} <- auth_cases do
        owner = self()

        plug = fn conn ->
          headers = %{
            authorization: Plug.Conn.get_req_header(conn, "authorization"),
            dpop: Plug.Conn.get_req_header(conn, "dpop"),
            attestation: Plug.Conn.get_req_header(conn, "oauth-client-attestation"),
            attestation_pop: Plug.Conn.get_req_header(conn, "oauth-client-attestation-pop")
          }

          case {conn.method, conn.request_path} do
            {"POST", "/token"} ->
              {:ok, body, conn} = Plug.Conn.read_body(conn)

              send(
                owner,
                {:authenticated_wallet_leg, auth_name, :token, headers, URI.decode_query(body)}
              )

              json(conn, 200, %{"access_token" => @access_token, "token_type" => "DPoP"})

            {"POST", "/nonce"} ->
              {:ok, body, conn} = Plug.Conn.read_body(conn)

              send(
                owner,
                {:authenticated_wallet_leg, auth_name, :nonce, headers, URI.decode_query(body)}
              )

              json(conn, 200, %{"c_nonce" => @c_nonce})

            {"POST", "/credential"} ->
              {request, conn} = read_json_body!(conn)
              send(owner, {:authenticated_wallet_leg, auth_name, :credential, headers, request})

              {:ok, %{jwk: holder_jwk}} =
                Attesto.CredentialProof.verify_jwt(hd(request["proofs"]["jwt"]),
                  issuer: @issuer,
                  nonce: @c_nonce,
                  client_id: @client_id
                )

              credential =
                Attesto.SdJwtVc.issue(
                  [iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                  claims: %{"given_name" => "Jane"},
                  cnf: %{"jwk" => holder_jwk}
                )

              json(conn, 200, Attesto.CredentialResponse.build(credential))
          end
        end

        assert {:ok, %{credentials: [_held]}} =
                 Wallet.request_credential(offer(), holder_key(),
                   token_endpoint: "#{@issuer}/token",
                   nonce_endpoint: "#{@issuer}/nonce",
                   credential_endpoint: "#{@issuer}/credential",
                   client_id: @client_id,
                   client_auth: client_auth,
                   format: "dc+sd-jwt",
                   trusted: issuer_jwk,
                   dpop: dpop_key,
                   req_options: [plug: plug]
                 )

        assert_receive {:authenticated_wallet_leg, ^auth_name, :token, token_headers, token_form}

        assert [_token_dpop] = token_headers.dpop

        case auth_name do
          :basic ->
            assert ["Basic " <> _credentials] = token_headers.authorization
            assert token_headers.attestation == []
            assert token_headers.attestation_pop == []

          :private_key_jwt ->
            assert token_headers.authorization == []
            assert is_binary(token_form["client_assertion"])
            assert token_headers.attestation == []
            assert token_headers.attestation_pop == []

          :client_attestation ->
            assert token_headers.authorization == []
            assert token_headers.attestation == [client_attestation]
            assert [_pop] = token_headers.attestation_pop
        end

        assert_receive {:authenticated_wallet_leg, ^auth_name, :nonce, nonce_headers, %{}}
        assert nonce_headers.authorization == []
        assert nonce_headers.dpop == []
        assert nonce_headers.attestation == []
        assert nonce_headers.attestation_pop == []

        assert_receive {:authenticated_wallet_leg, ^auth_name, :credential, credential_headers,
                        _request}

        assert credential_headers.authorization == ["DPoP #{@access_token}"]
        assert [_credential_dpop] = credential_headers.dpop
        assert credential_headers.attestation == []
        assert credential_headers.attestation_pop == []
      end
    end

    for {token_type, error} <- [{"Bearer", :invalid_token_type}, {nil, :invalid_token_response}] do
      test "rejects #{inspect(token_type)} token type before contacting credential resources" do
        owner = self()

        plug = fn conn ->
          send(owner, {:contacted_endpoint, conn.request_path})

          response =
            if is_nil(unquote(token_type)),
              do: %{"access_token" => @access_token},
              else: %{"access_token" => @access_token, "token_type" => unquote(token_type)}

          json(conn, 200, response)
        end

        assert {:error, unquote(error)} =
                 Wallet.request_credential(offer(), holder_key(),
                   token_endpoint: "#{@issuer}/token",
                   nonce_endpoint: "#{@issuer}/nonce",
                   credential_endpoint: "#{@issuer}/credential",
                   client_id: @client_id,
                   format: "dc+sd-jwt",
                   trusted: @trusted_placeholder,
                   dpop: holder_key(),
                   req_options: [plug: plug]
                 )

        assert_receive {:contacted_endpoint, "/token"}
        refute_receive {:contacted_endpoint, _resource}
      end
    end

    test "accepts a case-insensitive DPoP token type and verifies the issued credential" do
      {issuer_pem, issuer_jwk} = issuer_keypair()

      assert {:ok, %{credentials: [held]}} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 nonce_endpoint: "#{@issuer}/nonce",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 dpop: holder_key(),
                 req_options: [plug: dpop_capturing_plug(issuer_pem, self(), "dPoP")]
               )

      assert held.claims["given_name"] == "Jane"
    end
  end

  describe "request_credential/3 - OID4VCI notification (§10)" do
    test "POSTs a notification acknowledging the credential and returns its id" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      test_pid = self()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)

            {:ok, %{jwk: holder_jwk}} =
              Attesto.CredentialProof.verify_jwt(hd(request["proofs"]["jwt"]), issuer: @issuer)

            credential =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{},
                cnf: %{"jwk" => holder_jwk}
              )

            body =
              credential
              |> Attesto.CredentialResponse.build()
              |> Map.put("notification_id", "n-42")

            json(conn, 200, body)

          {"POST", "/notification"} ->
            {notification, conn} = read_json_body!(conn)

            send(
              test_pid,
              {:notification, Plug.Conn.get_req_header(conn, "authorization"), notification}
            )

            Plug.Conn.send_resp(conn, 204, "")
        end
      end

      assert {:ok, %{credentials: [_held], notification_id: "n-42", notification_error: nil}} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 notification_endpoint: "#{@issuer}/notification",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )

      assert_receive {:notification, ["Bearer #{@access_token}"], notification}
      assert notification == %{"notification_id" => "n-42", "event" => "credential_accepted"}
    end

    test "does not notify when no notification_endpoint is configured" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      test_pid = self()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)

            {:ok, %{jwk: holder_jwk}} =
              Attesto.CredentialProof.verify_jwt(hd(request["proofs"]["jwt"]), issuer: @issuer)

            credential =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{},
                cnf: %{"jwk" => holder_jwk}
              )

            body =
              credential
              |> Attesto.CredentialResponse.build()
              |> Map.put("notification_id", "n-1")

            json(conn, 200, body)

          {"POST", "/notification"} ->
            send(test_pid, :unexpected_notification)
            Plug.Conn.send_resp(conn, 204, "")
        end
      end

      assert {:ok, %{notification_id: "n-1"}} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )

      refute_receive :unexpected_notification
    end

    test "returns the issued credentials when the notification fails" do
      {issuer_pem, issuer_jwk} = issuer_keypair()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)

            {:ok, %{jwk: holder_jwk}} =
              Attesto.CredentialProof.verify_jwt(hd(request["proofs"]["jwt"]), issuer: @issuer)

            credential =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{"given_name" => "Jane"},
                cnf: %{"jwk" => holder_jwk}
              )

            body =
              credential
              |> Attesto.CredentialResponse.build()
              |> Map.put("notification_id", "n-7")

            json(conn, 200, body)

          {"POST", "/notification"} ->
            Plug.Conn.send_resp(conn, 500, "")
        end
      end

      assert {:ok,
              %{
                credentials: [held],
                notification_id: "n-7",
                notification_error: {:http_status, 500}
              }} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 notification_endpoint: "#{@issuer}/notification",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )

      assert held.claims["given_name"] == "Jane"
    end
  end

  describe "request_credential/3 - batch issuance (§8.2)" do
    test "rejects a symmetric holder key before any request" do
      assert {:error, :invalid_key} =
               Wallet.request_credential(offer(), JOSE.JWK.generate_key({:oct, 32}),
                 access_token: "already-have-one",
                 credential_endpoint: "#{@issuer}/credential",
                 format: "dc+sd-jwt",
                 trusted: @trusted_placeholder,
                 req_options: [plug: fn _conn -> flunk("unexpected HTTP") end]
               )
    end

    test "rejects duplicate holder keys before any request" do
      key = holder_key()
      {_type, private_map} = JOSE.JWK.to_map(key)

      duplicate_batches = [
        [key, key],
        [JOSE.JWK.from_map(private_map), JOSE.JWK.from_map(private_map)]
      ]

      for duplicate_keys <- duplicate_batches do
        assert {:error, :duplicate_holder_key} =
                 Wallet.request_credential(offer(), duplicate_keys,
                   access_token: "already-have-one",
                   credential_endpoint: "#{@issuer}/credential",
                   format: "dc+sd-jwt",
                   trusted: @trusted_placeholder,
                   req_options: [plug: fn _conn -> flunk("unexpected HTTP") end]
                 )
      end
    end

    test "sends one proof per holder key and verifies each returned credential" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      test_pid = self()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)
            proofs = request["proofs"]["jwt"]
            send(test_pid, {:proof_count, length(proofs)})

            credentials =
              for proof <- proofs do
                {:ok, %{jwk: holder_jwk}} =
                  Attesto.CredentialProof.verify_jwt(proof, issuer: @issuer)

                cred =
                  Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                    claims: %{},
                    cnf: %{"jwk" => holder_jwk}
                  )

                %{"credential" => cred}
              end

            json(conn, 200, %{"credentials" => credentials})
        end
      end

      key_a = holder_key()
      key_b = holder_key()

      assert {:ok, %{credentials: held}} =
               Wallet.request_credential(offer(), [key_a, key_b],
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )

      assert_receive {:proof_count, 2}
      assert length(held) == 2

      # Each credential is bound to a distinct holder key.
      bindings = Enum.map(held, & &1.holder_binding)
      assert Enum.uniq(bindings) == bindings

      {_type, pub_a} = JOSE.JWK.to_public_map(key_a)
      {_type, pub_b} = JOSE.JWK.to_public_map(key_b)
      assert %{"jwk" => pub_a} in bindings
      assert %{"jwk" => pub_b} in bindings
    end
  end

  describe "request_credential/3 - holder-binding and trust integrity" do
    test "rejects a credential bound to a key the wallet does not control" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      # A hostile issuer binds the credential to an unrelated key, not the
      # wallet's holder key that proved possession.
      attacker_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {_t, attacker_pub} = JOSE.JWK.to_public_map(attacker_key)

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            credential =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{},
                cnf: %{"jwk" => attacker_pub}
              )

            json(conn, 200, Attesto.CredentialResponse.build(credential))
        end
      end

      assert {:error, :holder_binding_mismatch} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )
    end

    test "accepts fewer credentials than proofs when every returned holder binding is requested" do
      {issuer_pem, issuer_jwk} = issuer_keypair()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/token"} ->
            json(conn, 200, %{"access_token" => @access_token, "token_type" => "Bearer"})

          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)
            # Two proofs sent, but the issuer returns only one credential.
            [proof | _] = request["proofs"]["jwt"]
            {:ok, %{jwk: holder_jwk}} = Attesto.CredentialProof.verify_jwt(proof, issuer: @issuer)

            cred =
              Attesto.SdJwtVc.issue([iss: @issuer, vct: @configuration_id, pem: issuer_pem],
                claims: %{},
                cnf: %{"jwk" => holder_jwk}
              )

            json(conn, 200, %{"credentials" => [%{"credential" => cred}]})
        end
      end

      assert {:ok, %{credentials: [_held]}} =
               Wallet.request_credential(offer(), [holder_key(), holder_key()],
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 req_options: [plug: plug]
               )
    end

    test "fails closed with no trust anchor, before any network call" do
      test_pid = self()

      plug = fn conn ->
        send(test_pid, :unexpected_request)
        json(conn, 200, %{})
      end

      assert {:error, :missing_trusted} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 credential_endpoint: "#{@issuer}/credential",
                 format: "dc+sd-jwt",
                 req_options: [plug: plug]
               )

      refute_receive :unexpected_request
    end

    test "mints a nonce-bound key attestation via a builder callback after fetch" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      provider = JOSE.JWK.generate_key({:ec, "P-256"})
      test_pid = self()

      builder = fn holder_publics, c_nonce ->
        send(test_pid, {:attestation_built, length(holder_publics), c_nonce})

        AttestoClient.KeyAttestation.build(provider,
          attested_keys: holder_publics,
          nonce: c_nonce
        )
      end

      assert {:ok, %{credentials: [_held]}} =
               Wallet.request_credential(offer(), holder_key(),
                 token_endpoint: "#{@issuer}/token",
                 nonce_endpoint: "#{@issuer}/nonce",
                 credential_endpoint: "#{@issuer}/credential",
                 client_id: @client_id,
                 format: "dc+sd-jwt",
                 trusted: issuer_jwk,
                 key_attestation: builder,
                 req_options: [plug: sd_jwt_vc_plug(issuer_pem, self())]
               )

      # The builder ran with the wallet's holder key and the fetched c_nonce.
      assert_receive {:attestation_built, 1, @c_nonce}
    end
  end

  describe "request_credential/3 rejects invalid input (fail fast)" do
    test "an offer with no pre-authorized_code grant and no access_token" do
      offer = offer(%{"authorization_code" => %{"issuer_state" => "state-1"}})

      assert {:error, :missing_pre_authorized_code_grant} =
               Wallet.request_credential(offer, holder_key(),
                 credential_endpoint: "#{@issuer}/credential",
                 format: "dc+sd-jwt",
                 trusted: @trusted_placeholder
               )
    end

    test "an unsupported or missing format" do
      opts = [
        access_token: "t",
        credential_endpoint: "#{@issuer}/credential",
        trusted: @trusted_placeholder
      ]

      assert {:error, :missing_format} = Wallet.request_credential(offer(), holder_key(), opts)

      assert {:error, :missing_format} =
               Wallet.request_credential(offer(), holder_key(), Keyword.put(opts, :format, "vc"))
    end

    test "an ambiguous credential_configuration_id when the offer carries several" do
      {:ok, multi} =
        CredentialOffer.parse(%{
          "credential_issuer" => @issuer,
          "credential_configuration_ids" => ["A", "B"],
          "grants" => %{
            "urn:ietf:params:oauth:grant-type:pre-authorized_code" => %{
              "pre-authorized_code" => @pre_authorized_code
            }
          }
        })

      assert {:error, :ambiguous_credential_configuration_id} =
               Wallet.request_credential(multi, holder_key(),
                 access_token: "t",
                 credential_endpoint: "#{@issuer}/credential",
                 format: "dc+sd-jwt",
                 trusted: @trusted_placeholder
               )
    end

    test "not a CredentialOffer struct" do
      assert {:error, :invalid_offer} =
               Wallet.request_credential(%{}, holder_key(), format: "dc+sd-jwt")
    end

    test "rejects legacy vc+sd-jwt format under draft-26" do
      assert {:error, :missing_format} =
               Wallet.request_credential(offer(), holder_key(),
                 access_token: "t",
                 credential_endpoint: "#{@issuer}/credential",
                 format: "vc+sd-jwt",
                 trusted: @trusted_placeholder
               )
    end
  end

  describe "request_credential/3 - jwt_vc_json format" do
    test "checks mixed JWT VC issuer keys" do
      {issuer_pem, issuer_jwk} = issuer_keypair()
      # Attesto.JwtVc.issue/2 defaults its JWS `kid` header to the issuer key's
      # own thumbprint (Attesto.Key.kid/1); verification's candidate matching
      # then requires the trusted key to carry the same "kid" (see
      # Attesto.JWS.verification_candidates/2 - kid filtering, unlike
      # Attesto.SdJwtVc, is unconditional whenever the JWS header carries one).
      trusted =
        Map.merge(issuer_jwk, %{
          "kid" => Attesto.Key.kid(issuer_pem),
          "alg" => "ES256",
          "use" => "sig"
        })

      key = holder_key()

      plug = fn conn ->
        case {conn.method, conn.request_path} do
          {"POST", "/credential"} ->
            {request, conn} = read_json_body!(conn)
            proof_jwt = hd(request["proofs"]["jwt"])

            {:ok, %{jwk: holder_jwk}} =
              Attesto.CredentialProof.verify_jwt(proof_jwt, issuer: @issuer)

            credential =
              Attesto.JwtVc.issue([pem: issuer_pem, iss: @issuer, sub: "subject-1"],
                cnf: %{"jwk" => holder_jwk}
              )

            json(conn, 200, Attesto.CredentialResponse.build(credential))
        end
      end

      keys = MixedJWKS.unusable_keys(trusted) ++ [trusted]

      request = fn keys ->
        Wallet.request_credential(offer(), key,
          access_token: "already-have-one",
          credential_endpoint: "#{@issuer}/credential",
          format: "jwt_vc_json",
          trusted: %{"keys" => keys},
          req_options: [plug: plug]
        )
      end

      assert {:ok, %{credentials: [held]}} = request.(keys)
      assert held.format == "jwt_vc_json"
      assert held.claims == %{}

      for entry <- [nil | MixedJWKS.malformed_maps(trusted)] do
        assert {:error, :invalid_signature} = request.([entry | keys])
      end
    end

    test "rejects a JWT VC issued under a different issuer identifier" do
      {issuer_pem, issuer_jwk} = issuer_keypair()

      trusted =
        Map.merge(issuer_jwk, %{
          "kid" => Attesto.Key.kid(issuer_pem),
          "alg" => "ES256",
          "use" => "sig"
        })

      key = holder_key()

      plug = fn conn ->
        {request, conn} = read_json_body!(conn)
        proof_jwt = hd(request["proofs"]["jwt"])

        {:ok, %{jwk: holder_jwk}} =
          Attesto.CredentialProof.verify_jwt(proof_jwt, issuer: @issuer)

        credential =
          Attesto.JwtVc.issue(
            [pem: issuer_pem, iss: "https://other-issuer.example", sub: "subject-1"],
            cnf: %{"jwk" => holder_jwk}
          )

        json(conn, 200, Attesto.CredentialResponse.build(credential))
      end

      assert {:error, :credential_issuer_mismatch} =
               Wallet.request_credential(offer(), key,
                 access_token: "already-have-one",
                 credential_endpoint: "#{@issuer}/credential",
                 format: "jwt_vc_json",
                 trusted: trusted,
                 req_options: [plug: plug]
               )
    end
  end
end
