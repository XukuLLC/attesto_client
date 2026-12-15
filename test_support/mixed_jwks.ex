defmodule AttestoClient.Test.MixedJWKS do
  @moduledoc false

  @ec_private JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_map() |> elem(1)
  @ec_public Map.delete(@ec_private, "d")
  @akp_public Base.url_encode64(:binary.copy(<<0>>, 1312), padding: false)
  @zero_coordinate Base.url_encode64(<<0::256>>, padding: false)

  def unusable_keys(good) do
    kid = Map.take(good, ["kid"])
    ec = Map.merge(@ec_public, kid)
    akp = Map.merge(kid, %{"kty" => "AKP", "pub" => @akp_public})

    [
      Map.put(kid, "kty", "FutureKeyType"),
      Map.put(akp, "alg", "FutureAlgorithm"),
      akp,
      Map.put(ec, "use", "enc"),
      Map.put(ec, "key_ops", ["deriveKey"]),
      Map.merge(kid, %{
        "kty" => "OKP",
        "crv" => "X25519",
        "x" => Base.url_encode64(<<9, 0::248>>, padding: false)
      })
    ]
  end

  def malformed_maps(good) do
    kid = Map.take(good, ["kid"])
    ec = Map.merge(@ec_public, kid)

    [
      Map.put(ec, "x", 1),
      Map.delete(ec, "y"),
      %{ec | "x" => @zero_coordinate, "y" => @zero_coordinate},
      Map.merge(@ec_private, kid)
    ]
  end

  def options(:configured, _issuer, keys), do: [jwks: %{"keys" => keys}]

  def options(:fetched, issuer, keys) do
    plug = fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(200, JSON.encode!(%{"keys" => keys}))
    end

    [jwks_uri: issuer <> "/jwks", req_options: [plug: plug]]
  end
end
