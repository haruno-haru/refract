defmodule Refract.GlobalsTest do
  use ExUnit.Case, async: true

  alias Refract.Globals

  @sample_vars [
    %{
      name: "max_pps",
      section: ".rodata",
      map_name: "prog.rodata",
      offset: 0,
      size: 4,
      type: :u32,
      readonly: true
    },
    %{
      name: "enabled",
      section: ".rodata",
      map_name: "prog.rodata",
      offset: 4,
      size: 1,
      type: :bool,
      readonly: true
    },
    %{
      name: "target_comm",
      section: ".rodata",
      map_name: "prog.rodata",
      offset: 8,
      size: 16,
      type: {:string, 16},
      readonly: true
    },
    %{
      name: "ports",
      section: ".rodata",
      map_name: "prog.rodata",
      offset: 24,
      size: 8,
      type: {:array, :u16, 4},
      readonly: true
    },
    %{
      name: "live_flag",
      section: ".data",
      map_name: "prog.data",
      offset: 0,
      size: 1,
      type: :bool,
      readonly: false
    },
    %{
      name: "tag_bytes",
      section: ".data",
      map_name: "prog.data",
      offset: 4,
      size: 4,
      type: {:bytes, 4},
      readonly: false
    },
    %{
      name: "drop_limit",
      section: ".bss",
      map_name: "prog.bss",
      offset: 0,
      size: 8,
      type: :u64,
      readonly: false
    }
  ]

  defp initial_sections do
    rodata =
      <<1000::little-32, 1::8, 0::24>> <>
        <<"default", 0::size(72)>> <>
        <<80::little-16, 443::little-16, 0::little-16, 0::little-16>>

    data = <<1::8, 0::24, 0xDE, 0xAD, 0xBE, 0xEF>>
    bss = <<0::little-64>>

    %{
      "prog.rodata" => rodata,
      "prog.data" => data,
      "prog.bss" => bss
    }
  end

  defp start_section_store do
    {:ok, agent} = Agent.start_link(fn -> initial_sections() end)
    agent
  end

  defp mock_opts(agent) do
    [
      layout: Map.new(@sample_vars, &{&1.name, &1}),
      read_initial: fn _obj, mname -> {:ok, Agent.get(agent, &Map.fetch!(&1, mname))} end,
      write_initial: fn _obj, mname, bin ->
        Agent.update(agent, &Map.put(&1, mname, bin))
        :ok
      end,
      lookup_map: fn _obj, mname, <<0::little-32>> ->
        {:ok, Agent.get(agent, &Map.fetch!(&1, mname))}
      end,
      update_map: fn _obj, mname, <<0::little-32>>, bin, :any ->
        Agent.update(agent, &Map.put(&1, mname, bin))
        :ok
      end
    ]
  end

  describe "normalize_overrides/1" do
    test "accepts nil, empty, map, and keyword list with atom or string keys" do
      assert {:ok, %{}} = Globals.normalize_overrides(nil)
      assert {:ok, %{}} = Globals.normalize_overrides(%{})
      assert {:ok, %{}} = Globals.normalize_overrides([])

      assert {:ok, %{"enabled" => false, "max_pps" => 500}} =
               Globals.normalize_overrides(%{"max_pps" => 500, enabled: false})

      assert {:ok, %{"enabled" => true}} = Globals.normalize_overrides(enabled: true)
      assert {:error, {:invalid_globals, 42}} = Globals.normalize_overrides(42)
    end
  end

  describe "apply_globals/3 pre-load patching" do
    test "patches only overridden fields and preserves untouched C defaults" do
      agent = start_section_store()
      opts = mock_opts(agent)

      assert :ok =
               Globals.apply_globals(
                 :mock_obj,
                 %{
                   max_pps: 25_000,
                   target_comm: "curl",
                   ports: [8443, 9443],
                   drop_limit: 99
                 },
                 opts
               )

      assert {:ok, all} = Globals.get_globals(:mock_obj, opts)
      assert all["max_pps"] == 25_000
      # Untouched .rodata global preserved!
      assert all["enabled"] == true
      assert all["target_comm"] == "curl"
      assert all["ports"] == [8443, 9443, 0, 0]
      # Untouched .data globals preserved!
      assert all["live_flag"] == true
      assert all["tag_bytes"] == <<0xDE, 0xAD, 0xBE, 0xEF>>
      assert all["drop_limit"] == 99
    end

    test "rejects unknown globals unless ignore_unknown: true" do
      agent = start_section_store()
      opts = mock_opts(agent)

      assert {:error, {:unknown_global, "missing_var", avail}} =
               Globals.apply_globals(:mock_obj, %{missing_var: 1}, opts)

      assert "max_pps" in avail

      assert :ok =
               Globals.apply_globals(
                 :mock_obj,
                 %{missing_var: 1, max_pps: 7},
                 Keyword.put(opts, :ignore_unknown, true)
               )

      assert {:ok, 7} = Globals.get_global(:mock_obj, :max_pps, opts)
    end

    test "rejects invalid types and overlong strings cleanly" do
      agent = start_section_store()
      opts = mock_opts(agent)

      assert {:error, {:invalid_global_value, "target_comm", {:string_too_long, 16, 15}}} =
               Globals.apply_globals(:mock_obj, %{target_comm: String.duplicate("a", 16)}, opts)

      assert {:error, {:invalid_global_value, "enabled", {:invalid_value, :bool, "yes"}}} =
               Globals.apply_globals(:mock_obj, %{enabled: "yes"}, opts)
    end
  end

  describe "post-load get_global/3 and put_global/4" do
    test "reads and updates .data and .bss globals while rejecting .rodata writes" do
      agent = start_section_store()
      opts = mock_opts(agent)

      assert {:ok, 1000} = Globals.get_global(:mock_obj, :max_pps, opts)
      assert {:ok, true} = Globals.get_global(:mock_obj, :live_flag, opts)

      assert :ok = Globals.put_global(:mock_obj, :live_flag, false, opts)
      assert :ok = Globals.put_global(:mock_obj, :tag_bytes, <<1, 2, 3, 4>>, opts)
      assert :ok = Globals.put_global(:mock_obj, :drop_limit, 123_456, opts)

      assert {:ok, false} = Globals.get_global(:mock_obj, :live_flag, opts)
      assert {:ok, <<1, 2, 3, 4>>} = Globals.get_global(:mock_obj, :tag_bytes, opts)
      assert {:ok, 123_456} = Globals.get_global(:mock_obj, :drop_limit, opts)

      assert {:error, {:readonly_global, "max_pps", hint}} =
               Globals.put_global(:mock_obj, :max_pps, 999, opts)

      assert hint =~ "hot_swap"
    end
  end
end
