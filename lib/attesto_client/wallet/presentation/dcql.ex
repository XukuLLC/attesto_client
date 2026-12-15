defmodule AttestoClient.Wallet.Presentation.DCQL do
  @moduledoc false

  @formats ~w(dc+sd-jwt mso_mdoc)

  def validate(%{"credentials" => queries} = query) when is_list(queries) and queries != [] do
    ids = Enum.map(queries, &query_id/1)

    if length(queries) <= 64 and Enum.all?(queries, &valid_query?/1) and
         length(ids) == length(Enum.uniq(ids)) and valid_sets?(query, ids) do
      :ok
    else
      {:error, :invalid_dcql_query}
    end
  end

  def validate(_query), do: {:error, :invalid_dcql_query}

  def select(query, held) when is_list(held) do
    with :ok <- validate(query) do
      matches =
        Map.new(query["credentials"], fn q -> {q["id"], Enum.find(held, &matches?(&1, q))} end)

      choose_sets(query, matches)
    end
  end

  def select(_query, _held), do: {:error, :invalid_dcql_query}

  def validate_selection(query, selection) when is_map(selection) do
    with :ok <- validate(query),
         true <- map_size(selection) > 0,
         true <- Enum.all?(selection, &selected_match?(&1, query)),
         {:ok, _} <- choose_sets(query, selection) do
      :ok
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_selection}
    end
  end

  def validate_selection(_query, _selection), do: {:error, :invalid_selection}

  defp selected_match?({id, held}, query) do
    case Enum.find(query["credentials"], &(&1["id"] == id)) do
      nil -> false
      credential_query -> matches?(held, credential_query)
    end
  end

  def validate_response_ids(query, ids) do
    with :ok <- validate(query),
         {:ok, _selected} <- choose_sets(query, Map.new(ids, &{&1, true})),
         do: :ok
  end

  def paths(query, held) do
    case Map.get(query, "claims") do
      nil ->
        []

      claims ->
        case selected_claims(claims, Map.get(query, "claim_sets"), held) do
          :no_match -> []
          selected -> Enum.flat_map(selected, &claim_paths(held.claims, &1))
        end
    end
  end

  defp claim_paths(claims, %{"path" => path, "values" => allowed}) when is_list(allowed),
    do: matching_paths(claims, path, allowed)

  defp claim_paths(_claims, %{"path" => path}), do: [path]

  @doc false
  def matches?(%{format: format, claims: claims} = held, %{"format" => format} = query)
      when format in @formats and is_map(claims) do
    meta_matches?(held, query) and authority_matches?(held, query) and
      claims_match?(held, query)
  end

  def matches?(_held, _query), do: false

  @doc false
  def values_at(value, path)
      when is_map(value) and not is_struct(value) and is_list(path) and path != [] do
    case Attesto.VpToken.resolve_json_path(value, path) do
      {:ok, values} -> values
      :error -> []
    end
  end

  def values_at(_value, _path), do: []

  defp matching_paths(value, [], allowed) do
    if Attesto.VpToken.dcql_value_matches?(value, allowed), do: [[]], else: []
  end

  defp matching_paths(map, [key | rest], allowed) when is_map(map) and is_binary(key) do
    case Map.fetch(map, key) do
      {:ok, next} -> Enum.map(matching_paths(next, rest, allowed), &[key | &1])
      :error -> []
    end
  end

  defp matching_paths(list, [nil | rest], allowed) when is_list(list) do
    list
    |> Enum.with_index()
    |> Enum.flat_map(fn {item, index} ->
      Enum.map(matching_paths(item, rest, allowed), &[index | &1])
    end)
  end

  defp matching_paths(list, [index | rest], allowed)
       when is_list(list) and is_integer(index) and index >= 0 do
    case Enum.fetch(list, index) do
      {:ok, item} -> Enum.map(matching_paths(item, rest, allowed), &[index | &1])
      :error -> []
    end
  end

  defp matching_paths(_value, _path, _allowed), do: []

  defp query_id(%{"id" => id}), do: id
  defp query_id(_query), do: nil

  defp valid_query?(%{"id" => id, "format" => format} = query) do
    valid_id?(id) and is_binary(format) and format != "" and
      valid_optional_map?(query, "meta") and valid_meta?(Map.get(query, "meta", %{})) and
      valid_boolean?(query, "multiple") and
      valid_boolean?(query, "require_cryptographic_holder_binding") and
      valid_claims?(query) and valid_authorities?(Map.fetch(query, "trusted_authorities"))
  end

  defp valid_query?(_query), do: false

  defp valid_id?(id) when is_binary(id),
    do: byte_size(id) <= 128 and Attesto.PresentationRequest.valid_dcql_id?(id)

  defp valid_id?(_id), do: false
  defp valid_optional_map?(map, key), do: not Map.has_key?(map, key) or is_map(map[key])
  defp valid_boolean?(map, key), do: not Map.has_key?(map, key) or is_boolean(map[key])

  defp valid_claims?(%{"claims" => claims} = query) when is_list(claims) and claims != [] do
    ids = Enum.map(claims, &query_id/1) |> Enum.reject(&is_nil/1)

    length(claims) <= 128 and Enum.all?(claims, &valid_claim?(&1, query["format"])) and
      length(ids) == length(Enum.uniq(ids)) and valid_claim_sets?(query, ids, length(claims))
  end

  defp valid_claims?(query),
    do: not Map.has_key?(query, "claims") and not Map.has_key?(query, "claim_sets")

  defp valid_claim?(%{"path" => path} = claim, format) when is_list(path) and path != [] do
    length(path) <= 32 and Attesto.PresentationRequest.claim_path?(path, format) and
      (not Map.has_key?(claim, "id") or valid_id?(claim["id"])) and valid_values?(claim)
  end

  defp valid_claim?(_claim, _format), do: false

  defp valid_values?(%{"values" => values}) when is_list(values) and values != [],
    do: Enum.all?(values, &(is_binary(&1) or is_integer(&1) or is_boolean(&1)))

  defp valid_values?(claim), do: not Map.has_key?(claim, "values")

  defp valid_claim_sets?(%{"claim_sets" => sets}, ids, count),
    do: length(ids) == count and valid_options?(sets, ids)

  defp valid_claim_sets?(_query, _ids, _count), do: true

  defp valid_sets?(%{"credential_sets" => sets}, ids) when is_list(sets) and sets != [],
    do: length(sets) <= 64 and Enum.all?(sets, &valid_set?(&1, ids))

  defp valid_sets?(query, _ids), do: not Map.has_key?(query, "credential_sets")

  defp valid_set?(%{"options" => options} = set, ids),
    do: valid_boolean?(set, "required") and valid_options?(options, ids)

  defp valid_set?(_set, _ids), do: false

  defp valid_options?(options, ids) when is_list(options) and options != [] do
    length(options) <= 64 and
      Enum.all?(options, fn option ->
        is_list(option) and option != [] and length(option) == length(Enum.uniq(option)) and
          Enum.all?(option, &(&1 in ids))
      end)
  end

  defp valid_options?(_options, _ids), do: false

  # An omitted `trusted_authorities` places no restriction; a present JSON null
  # is malformed rather than a way to lift one.
  defp valid_authorities?(:error), do: true

  defp valid_authorities?({:ok, authorities}) when is_list(authorities) and authorities != [] do
    Enum.all?(authorities, fn
      %{"type" => type, "values" => values} ->
        is_binary(type) and is_list(values) and values != [] and Enum.all?(values, &is_binary/1)

      _ ->
        false
    end)
  end

  defp valid_authorities?(_authorities), do: false

  # `doctype_value` and `vct_values` narrow which credentials match. Omitted,
  # they place no restriction; present, they must be well-typed, so a JSON null
  # cannot widen the match.
  defp valid_meta?(meta) when is_map(meta),
    do:
      valid_doctype?(Map.fetch(meta, "doctype_value")) and
        valid_vct_values?(Map.fetch(meta, "vct_values"))

  defp valid_meta?(_meta), do: false

  defp valid_doctype?(:error), do: true
  defp valid_doctype?({:ok, doctype}), do: is_binary(doctype) and doctype != ""

  defp valid_vct_values?(:error), do: true

  defp valid_vct_values?({:ok, values}) when is_list(values) and values != [],
    do: Enum.all?(values, &(is_binary(&1) and &1 != ""))

  defp valid_vct_values?(_values), do: false

  defp choose_sets(%{"credential_sets" => sets}, matches) do
    Enum.reduce_while(sets, {:ok, %{}}, fn set, {:ok, selected} ->
      choose_set(set, matches, selected)
    end)
  end

  defp choose_sets(query, matches) do
    case Enum.find(query["credentials"], &is_nil(matches[&1["id"]])) do
      nil -> {:ok, matches}
      missing -> {:error, {:no_match, missing["id"]}}
    end
  end

  defp choose_set(set, matches, selected) do
    case Enum.find(set["options"], &option_available?(&1, matches)) do
      nil ->
        if Map.get(set, "required", true),
          do: {:halt, {:error, :access_denied}},
          else: {:cont, {:ok, selected}}

      ids ->
        {:cont, {:ok, Map.merge(selected, Map.take(matches, ids))}}
    end
  end

  defp option_available?(ids, matches), do: Enum.all?(ids, &(not is_nil(matches[&1])))

  defp meta_matches?(%{format: "mso_mdoc"} = held, query),
    do: get_in(query, ["meta", "doctype_value"]) in [nil, Map.get(held, :doc_type)]

  defp meta_matches?(held, query) do
    case get_in(query, ["meta", "vct_values"]) do
      nil -> true
      values when is_list(values) and values != [] -> vct_matches?(held.claims, values)
      _ -> false
    end
  end

  defp vct_matches?(claims, values) do
    vct = claims["vct"]
    aliases = claims["aka_vcts"]

    vct in values or
      (is_list(aliases) and aliases != [] and vct not in aliases and
         Enum.all?(aliases, &is_binary/1) and Enum.any?(aliases, &(&1 in values)))
  end

  defp authority_matches?(held, query) do
    case Map.get(query, "trusted_authorities") do
      nil -> true
      authorities -> Enum.any?(authorities, &authority_match?(&1, held))
    end
  end

  defp authority_match?(%{"type" => "aki", "values" => values}, held),
    do: Enum.any?(values, &(&1 in Map.get(held, :authority_key_identifiers, [])))

  defp authority_match?(_authority, _held), do: false

  defp claims_match?(held, query) do
    case Map.get(query, "claims") do
      nil -> true
      claims -> selected_claims(claims, Map.get(query, "claim_sets"), held) != :no_match
    end
  end

  defp selected_claims(claims, nil, held),
    do: if(Enum.all?(claims, &claim_matches?(held, &1)), do: claims, else: :no_match)

  defp selected_claims(claims, sets, held) do
    by_id = Map.new(claims, &{&1["id"], &1})

    case Enum.find(sets, &Enum.all?(&1, fn id -> claim_matches?(held, by_id[id]) end)) do
      nil -> :no_match
      ids -> Enum.map(ids, &by_id[&1])
    end
  end

  defp claim_matches?(held, claim) do
    case Map.fetch(claim, "values") do
      {:ok, allowed} -> matching_paths(held.claims, claim["path"], allowed) != []
      :error -> values_at(held.claims, claim["path"]) != []
    end
  end
end
