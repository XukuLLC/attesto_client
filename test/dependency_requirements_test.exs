defmodule AttestoClient.DependencyRequirementsTest do
  use ExUnit.Case, async: true

  test "Attesto requires the shared verification and policy APIs in the 2.x line" do
    case dependency!(:attesto) do
      {:attesto, requirement} when is_binary(requirement) ->
        refute Version.match?("2.5.0", requirement)
        refute Version.match?("2.6.0", requirement)
        refute Version.match?("2.7.0", requirement)
        refute Version.match?("2.8.0", requirement)
        refute Version.match?("2.9.0", requirement)
        refute Version.match?("2.10.0", requirement)
        refute Version.match?("2.11.0", requirement)
        refute Version.match?("2.12.0", requirement)
        refute Version.match?("2.13.0", requirement)
        refute Version.match?("2.14.0", requirement)
        refute Version.match?("2.15.0", requirement)
        refute Version.match?("2.16.0", requirement)
        refute Version.match?("2.17.0", requirement)
        refute Version.match?("2.18.0", requirement)
        refute Version.match?("2.18.99", requirement)
        refute Version.match?("2.19.0", requirement)
        refute Version.match?("2.20.0", requirement)
        refute Version.match?("2.21.0", requirement)
        refute Version.match?("2.22.0", requirement)
        refute Version.match?("2.23.0", requirement)
        refute Version.match?("2.24.0", requirement)
        refute Version.match?("2.25.0", requirement)
        refute Version.match?("2.29.0", requirement)
        refute Version.match?("2.30.0", requirement)
        refute Version.match?("2.31.1", requirement)
        refute Version.match?("2.32.0", requirement)
        refute Version.match?("2.36.99", requirement)
        refute Version.match?("2.37.0", requirement)
        refute Version.match?("2.38.0", requirement)
        refute Version.match?("2.39.1", requirement)
        assert Version.match?("2.42.0", requirement)
        refute Version.match?("2.41.0", requirement)
        assert Version.match?("2.99.0", requirement)
        refute Version.match?("1.13.0", requirement)
        refute Version.match?("1.99.0", requirement)
        refute Version.match?("2.0.0", requirement)
        refute Version.match?("2.2.2", requirement)
        refute Version.match?("2.3.0", requirement)
        refute Version.match?("2.4.0", requirement)
        refute Version.match?("1.12.2", requirement)
        refute Version.match?("3.0.0", requirement)

      {:attesto, opts} when is_list(opts) ->
        assert opts[:path], "expected the explicit ATTESTO_PATH development dependency"
    end
  end

  defp dependency!(app) do
    AttestoClient.MixProject.project()
    |> Keyword.fetch!(:deps)
    |> Enum.find(&(elem(&1, 0) == app))
  end
end
