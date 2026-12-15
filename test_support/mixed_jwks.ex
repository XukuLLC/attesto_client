defmodule AttestoClient.Test.MixedJWKS do
  @moduledoc false

  def unusable_keys(good) do
    kid = Map.take(good, ["kid"])

    [
      Map.put(kid, "kty", "FutureKeyType"),
      Map.merge(kid, %{"kty" => "AKP", "alg" => "FutureAlgorithm", "pub" => "AA"}),
      Map.merge(kid, %{"kty" => "EC", "crv" => "P-256", "x" => "!"}),
      nil
    ]
  end
end
