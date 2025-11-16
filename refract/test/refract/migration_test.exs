defmodule Refract.MigrationTest do
  use ExUnit.Case, async: true

  alias Refract.Migration
  alias Refract.Migration.Plan
  alias Refract.Schema

  describe "Migration.plan/3" do
    test "plans reuse_fd for identical maps, create_new for added, drop_old for removed" do
      old_specs = [
        Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 4),
        Schema.map_spec("legacy_tbl", :hash, key: :ipv4, value: :u32, max_entries: 128),
        Schema.map_spec("events", :ringbuf, max_entries: 65_536)
      ]

      new_specs = [
        Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 4),
        Schema.map_spec("events", :ringbuf, max_entries: 65_536),
        Schema.map_spec("blocklist", :lpm_trie, key: :lpm_ipv4, value: :u8, max_entries: 512)
      ]

      assert {:ok, %Plan{actions: actions}} = Migration.plan(old_specs, new_specs)

      assert actions == [
               {:reuse_fd, "pkt_cnt"},
               {:reuse_fd, "events"},
               {:create_new, "blocklist"},
               {:drop_old, "legacy_tbl"}
             ]
    end

    test "plans automatic :identity migration when only max_entries changes" do
      old_spec = Schema.map_spec("blocklist", :hash, key: :ipv4, value: :u32, max_entries: 1024)
      new_spec = Schema.map_spec("blocklist", :hash, key: :ipv4, value: :u32, max_entries: 8192)

      assert {:ok, %Plan{actions: [{:migrate, "blocklist", :identity}]}} =
               Migration.plan([old_spec], [new_spec])
    end

    test "plans automatic additive struct migration with explicit scoped or flat defaults" do
      old_spec =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 1024
        )

      new_spec =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64, drops: :u64, last_seen_ns: :u64],
          max_entries: 4096
        )

      # Flat defaults
      assert {:ok, %Plan{actions: [{:migrate, "flow_stats", transform_fn}]}} =
               Migration.plan([old_spec], [new_spec], defaults: %{drops: 0, last_seen_ns: 0})

      assert is_function(transform_fn, 2)

      assert {:ok, %{packets: 10, bytes: 640, drops: 0, last_seen_ns: 0}} =
               transform_fn.({{192, 0, 2, 1}, 443}, %{packets: 10, bytes: 640})

      # Map-scoped defaults
      assert {:ok, %Plan{actions: [{:migrate, "flow_stats", scoped_fn}]}} =
               Migration.plan([old_spec], [new_spec],
                 defaults: %{"flow_stats" => %{drops: 7, last_seen_ns: 99}}
               )

      assert {:ok, %{packets: 1, bytes: 64, drops: 7, last_seen_ns: 99}} =
               scoped_fn.({{192, 0, 2, 1}, 53}, %{packets: 1, bytes: 64})
    end

    test "plans custom migrate_fns with :skip filtering and key transforms" do
      old_spec =
        Schema.map_spec("flows", :hash,
          key: :ipv4,
          value: [packets: :u64, stale: :u8],
          max_entries: 512
        )

      new_spec =
        Schema.map_spec("flows", :hash,
          key: {:ipv4, :be16},
          value: [packets: :u64],
          max_entries: 512
        )

      migrate_fn = fn _key, %{packets: p, stale: s} ->
        if s == 1, do: :skip, else: {:ok, %{packets: p}}
      end

      key_fn = fn ip -> {:ok, {ip, 0}} end

      assert {:ok, %Plan{actions: [{:migrate, "flows", ^migrate_fn}], key_transforms: kt}} =
               Migration.plan([old_spec], [new_spec],
                 migrate_fns: %{"flows" => migrate_fn},
                 migrate_key_fns: %{"flows" => key_fn}
               )

      assert kt == %{"flows" => key_fn}
    end

    test "plans reopen_ringbuf when ringbuf max_entries changes" do
      old_rb = Schema.map_spec("events", :ringbuf, max_entries: 65_536)
      new_rb = Schema.map_spec("events", :ringbuf, max_entries: 262_144)

      assert {:ok, %Plan{actions: [{:reopen_ringbuf, "events"}]}} =
               Migration.plan([old_rb], [new_rb])
    end

    test "fails closed on incompatible schema changes before touching any kernel object" do
      # 1. Map type change (:array -> :hash)
      arr = Schema.map_spec("counters", :array, key: :u32, value: :u64, max_entries: 16)
      hash = Schema.map_spec("counters", :hash, key: :u32, value: :u64, max_entries: 16)

      assert {:error,
              {:map_schema_incompatible, "counters", {:changed, %{type: {:array, :hash}}}}} =
               Migration.plan([arr], [hash])

      # 2. Key schema change without migrate_key_fn (even with same 4-byte size)
      k_u32 = Schema.map_spec("tbl", :hash, key: :u32, value: :u64, max_entries: 64)
      k_ip = Schema.map_spec("tbl", :hash, key: :ipv4, value: :u64, max_entries: 64)

      assert {:error, {:map_schema_incompatible, "tbl", {:changed, %{key: _}}}} =
               Migration.plan([k_u32], [k_ip])

      # 3. Removed struct field without migrate_fn
      v_wide =
        Schema.map_spec("stats", :hash,
          key: :ipv4,
          value: [packets: :u64, bytes: :u64],
          max_entries: 64
        )

      v_narrow =
        Schema.map_spec("stats", :hash,
          key: :ipv4,
          value: [packets: :u64],
          max_entries: 64
        )

      assert {:error,
              {:map_schema_incompatible, "stats", {:changed, %{value: %{removed_fields: [_]}}}}} =
               Migration.plan([v_wide], [v_narrow])

      # 4. Additive struct field missing explicit default
      v_added =
        Schema.map_spec("stats", :hash,
          key: :ipv4,
          value: [packets: :u64, bytes: :u64, drops: :u64],
          max_entries: 64
        )

      assert {:error,
              {:map_schema_incompatible, "stats", {:changed, %{value: %{added_fields: [_]}}}}} =
               Migration.plan([v_wide], [v_added])

      # 5. Additive struct field with invalid default value fails at plan time
      assert {:error, {:invalid_migration_default, "stats", :drops, {:out_of_range, :u64, -1}}} =
               Migration.plan([v_wide], [v_added], defaults: %{drops: -1})

      # 6. Changed field type without migrate_fn
      v_retyped =
        Schema.map_spec("stats", :hash,
          key: :ipv4,
          value: [packets: :u32, bytes: :u64],
          max_entries: 64
        )

      assert {:error,
              {:map_schema_incompatible, "stats", {:changed, %{value: %{changed_fields: [_]}}}}} =
               Migration.plan([v_wide], [v_retyped])

      # 7. Same-size endianness drift on value (:u16 -> :be16) without migrate_fn
      v_le = Schema.map_spec("ports", :hash, key: :ipv4, value: :u16, max_entries: 64)
      v_be = Schema.map_spec("ports", :hash, key: :ipv4, value: :be16, max_entries: 64)

      assert {:error, {:map_schema_incompatible, "ports", {:changed, %{value: _}}}} =
               Migration.plan([v_le], [v_be])
    end

    test "validates planner inputs and options strictly" do
      s = Schema.map_spec("dup", :array, key: :u32, value: :u64, max_entries: 4)
      assert {:error, {:duplicate_map_name, "dup"}} = Migration.plan([s, s], [s])
      assert {:error, {:invalid_map_spec, :not_a_spec}} = Migration.plan([:not_a_spec], [])

      assert {:error, {:invalid_migrate_fn, "dup", :bad}} =
               Migration.plan([s], [s], migrate_fns: %{"dup" => :bad})

      assert {:error, {:invalid_reconcile_mode, :bogus}} =
               Migration.plan([s], [s], reconcile_mode: :bogus)
    end
  end

  describe "Migration.execute/3 transactional lifecycle and failure rollback" do
    test "enforces strict execution order: reuse_fd -> load_new_obj -> copy -> swap_links -> reconcile" do
      keep_spec = Schema.map_spec("shared_cfg", :array, key: :u32, value: :u64, max_entries: 2)
      old_cnt = Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 2)
      new_cnt = Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 4)

      assert {:ok, plan} = Migration.plan([keep_spec, old_cnt], [keep_spec, new_cnt])

      {:ok, log_agent} = Agent.start_link(fn -> [] end)
      record = fn event -> Agent.update(log_agent, fn xs -> xs ++ [event] end) end

      k0 = Schema.encode!(:u32, 0)
      v10 = Schema.encode!(:u64, 10)

      callbacks = %{
        reuse_fd: fn :new_obj, name, :old_obj ->
          record.({:reuse_fd, name})
          :ok
        end,
        load_new_obj: fn :new_obj ->
          record.(:load_new_obj)
          :ok
        end,
        dump_entries: fn obj, name ->
          record.({:dump_entries, obj, name})
          {:ok, [{k0, v10}]}
        end,
        put_entry: fn :new_obj, name, _k, _v ->
          record.({:put_entry, name})
          :ok
        end,
        lookup_entry: fn :new_obj, name, _k ->
          record.({:lookup_entry, name})
          {:ok, v10}
        end,
        swap_links: fn :new_obj ->
          record.(:swap_links)
          :ok
        end
      }

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters
               )

      assert summary.reused == ["shared_cfg"]
      assert summary.migrated == [%{name: "pkt_cnt", copied: 1, skipped: 0, delta_merged: 0}]

      assert Agent.get(log_agent, & &1) == [
               {:reuse_fd, "shared_cfg"},
               :load_new_obj,
               {:dump_entries, :old_obj, "pkt_cnt"},
               {:put_entry, "pkt_cnt"},
               :swap_links,
               {:dump_entries, :old_obj, "pkt_cnt"}
             ]
    end

    test "verifier failure on load_new_obj aborts immediately with zero mutations to live maps or links" do
      keep_spec = Schema.map_spec("shared_cfg", :array, key: :u32, value: :u64, max_entries: 2)
      old_cnt = Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 2)
      new_cnt = Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 4)

      assert {:ok, plan} = Migration.plan([keep_spec, old_cnt], [keep_spec, new_cnt])

      sim =
        start_kernel_sim(%{
          "shared_cfg" => %{Schema.encode!(:u32, 0) => Schema.encode!(:u64, 99)},
          "pkt_cnt" => %{Schema.encode!(:u32, 0) => Schema.encode!(:u64, 500)}
        })

      callbacks = %{
        reuse_fd: fn _new_obj, _name, _old_obj -> :ok end,
        load_new_obj: fn _new_obj ->
          {:error, {:verifier_rejected, "R1 offset outside packet"}}
        end,
        dump_entries: fn _obj, _name -> flunk("dump_entries must not run after load failure") end,
        put_entry: fn _obj, _name, _k, _v ->
          flunk("put_entry must not run after load failure")
        end,
        swap_links: fn _new_obj -> flunk("swap_links must not run after load failure") end
      }

      assert {:error, {:load_failed, {:verifier_rejected, "R1 offset outside packet"}}} =
               Migration.execute(plan, callbacks, old_obj: :old_obj, new_obj: :new_obj)

      # Live link still points to old_obj and old maps are untouched
      state = Agent.get(sim, & &1)
      assert state.active_obj == :old_obj

      assert state.objects[:old_obj]["pkt_cnt"][Schema.encode!(:u32, 0)] ==
               Schema.encode!(:u64, 500)

      assert state.objects[:new_obj] == %{}
    end

    test "put_entry failure during initial copy aborts before swap_links leaving live link untouched" do
      old_cnt = Schema.map_spec("pkt_cnt", :hash, key: :u32, value: :u64, max_entries: 16)
      new_cnt = Schema.map_spec("pkt_cnt", :hash, key: :u32, value: :u64, max_entries: 4)

      assert {:ok, plan} = Migration.plan([old_cnt], [new_cnt])

      callbacks = %{
        reuse_fd: fn _, _, _ -> :ok end,
        load_new_obj: fn _ -> :ok end,
        dump_entries: fn :old_obj, "pkt_cnt" ->
          {:ok, [{Schema.encode!(:u32, 1), Schema.encode!(:u64, 42)}]}
        end,
        put_entry: fn :new_obj, "pkt_cnt", _k, _v -> {:error, :e2big} end,
        swap_links: fn _ -> flunk("swap_links must not be called when copy fails") end
      }

      assert {:error, {:migrate_copy_failed, "pkt_cnt", {:put_entry_failed, :e2big}}} =
               Migration.execute(plan, callbacks, old_obj: :old_obj, new_obj: :new_obj)
    end

    test "reuse_fd failure aborts before load_new_obj and swap_links failure skips reconciliation" do
      keep_spec = Schema.map_spec("shared", :array, key: :u32, value: :u64, max_entries: 2)
      assert {:ok, reuse_plan} = Migration.plan([keep_spec], [keep_spec])

      assert {:error, {:reuse_fd_failed, "shared", :einval}} =
               Migration.execute(
                 reuse_plan,
                 %{
                   reuse_fd: fn _, "shared", _ -> {:error, :einval} end,
                   load_new_obj: fn _ ->
                     flunk("load_new_obj must not run after reuse_fd failure")
                   end,
                   swap_links: fn _ -> flunk("swap_links must not run after reuse_fd failure") end
                 },
                 old_obj: :old_obj,
                 new_obj: :new_obj
               )

      old_cnt = Schema.map_spec("cnt", :array, key: :u32, value: :u64, max_entries: 2)
      new_cnt = Schema.map_spec("cnt", :array, key: :u32, value: :u64, max_entries: 4)
      assert {:ok, mig_plan} = Migration.plan([old_cnt], [new_cnt])

      {:ok, dump_count} = Agent.start_link(fn -> 0 end)

      assert {:error, {:swap_links_failed, :ebusy}} =
               Migration.execute(
                 mig_plan,
                 %{
                   reuse_fd: fn _, _, _ -> :ok end,
                   load_new_obj: fn _ -> :ok end,
                   dump_entries: fn :old_obj, "cnt" ->
                     Agent.update(dump_count, &(&1 + 1))
                     {:ok, [{Schema.encode!(:u32, 0), Schema.encode!(:u64, 1)}]}
                   end,
                   put_entry: fn :new_obj, "cnt", _k, _v -> :ok end,
                   swap_links: fn _ -> {:error, :ebusy} end
                 },
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters
               )

      # Only the pre-swap initial copy dumped old_obj; post-swap reconciliation never ran
      assert Agent.get(dump_count, & &1) == 1
    end
  end

  describe "live hot-swap delta reconciliation (zero lost updates)" do
    test "preserves every counter increment landing during the swap window and post-swap" do
      old_spec = Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 4)
      new_spec = Schema.map_spec("pkt_cnt", :array, key: :u32, value: :u64, max_entries: 8)

      assert {:ok, plan} = Migration.plan([old_spec], [new_spec])

      k0 = Schema.encode!(:u32, 0)
      k1 = Schema.encode!(:u32, 1)
      k2 = Schema.encode!(:u32, 2)
      k3 = Schema.encode!(:u32, 3)

      sim =
        start_kernel_sim(%{
          "pkt_cnt" => %{
            k0 => Schema.encode!(:u64, 100),
            k1 => Schema.encode!(:u64, 50),
            k2 => Schema.encode!(:u64, 0),
            k3 => Schema.encode!(:u64, 250)
          }
        })

      # Simulate concurrent kernel traffic:
      # - Right after initial copy finishes (still before swap_links), live packets increment old_obj:
      #     k0 += 17, k2 += 9, k3 += 41 (k1 untouched)
      # - Right after swap_links switches traffic to new_obj (before reconciliation runs), live packets
      #   increment new_obj:
      #     k0 += 23, k1 += 11, k2 += 5, k3 += 100
      callbacks =
        sim_callbacks(sim,
          before_swap: fn ->
            sim_inc_u64(sim, "pkt_cnt", k0, 17)
            sim_inc_u64(sim, "pkt_cnt", k2, 9)
            sim_inc_u64(sim, "pkt_cnt", k3, 41)
          end,
          after_swap: fn ->
            sim_inc_u64(sim, "pkt_cnt", k0, 23)
            sim_inc_u64(sim, "pkt_cnt", k1, 11)
            sim_inc_u64(sim, "pkt_cnt", k2, 5)
            sim_inc_u64(sim, "pkt_cnt", k3, 100)
          end
        )

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters
               )

      # Only k0, k2, k3 mutated during the swap window (k1 had 0 delta so skipped!)
      assert summary.migrated == [%{name: "pkt_cnt", copied: 4, skipped: 0, delta_merged: 3}]

      # Verify exact totals: initial + swap_window_old + post_swap_new -> ZERO lost counts
      assert sim_read(sim, :new_obj, "pkt_cnt", k0, :u64) == 100 + 17 + 23
      assert sim_read(sim, :new_obj, "pkt_cnt", k1, :u64) == 50 + 0 + 11
      assert sim_read(sim, :new_obj, "pkt_cnt", k2, :u64) == 0 + 9 + 5
      assert sim_read(sim, :new_obj, "pkt_cnt", k3, :u64) == 250 + 41 + 100
    end

    test "reconciles additive composite struct counters, brand-new mid-swap keys, and counter_fields" do
      old_val = [packets: :u64, bytes: :u64, last_seen_ns: :u64]
      new_val = [packets: :u64, bytes: :u64, last_seen_ns: :u64, drops: :u64]

      old_spec =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: old_val,
          max_entries: 1024
        )

      new_spec =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: new_val,
          max_entries: 4096
        )

      assert {:ok, plan} =
               Migration.plan([old_spec], [new_spec], defaults: %{"flow_stats" => %{drops: 0}})

      k_existing = Schema.encode!({:ipv4, :be16}, {"192.0.2.10", 443})
      k_new_only_old = Schema.encode!({:ipv4, :be16}, {"192.0.2.20", 53})
      k_new_both = Schema.encode!({:ipv4, :be16}, {"192.0.2.30", 80})

      sim =
        start_kernel_sim(%{
          "flow_stats" => %{
            k_existing =>
              Schema.encode!(old_val, %{packets: 100, bytes: 6_400, last_seen_ns: 1_000})
          }
        })

      callbacks =
        sim_callbacks(sim,
          before_swap: fn ->
            # Existing flow gets +15 packets / +960 bytes on old_obj during swap window
            sim_put(
              sim,
              :old_obj,
              "flow_stats",
              k_existing,
              Schema.encode!(old_val, %{packets: 115, bytes: 7_360, last_seen_ns: 1_050})
            )

            # Brand-new flow #1 appears on old_obj only during swap window
            sim_put(
              sim,
              :old_obj,
              "flow_stats",
              k_new_only_old,
              Schema.encode!(old_val, %{packets: 7, bytes: 448, last_seen_ns: 1_060})
            )

            # Brand-new flow #2 appears on old_obj during swap window AND will also hit new_obj
            sim_put(
              sim,
              :old_obj,
              "flow_stats",
              k_new_both,
              Schema.encode!(old_val, %{packets: 9, bytes: 576, last_seen_ns: 1_070})
            )
          end,
          after_swap: fn ->
            # Existing flow gets +20 packets / +1280 bytes / +3 drops on new_obj after swap
            sim_put(
              sim,
              :new_obj,
              "flow_stats",
              k_existing,
              Schema.encode!(new_val, %{
                packets: 120,
                bytes: 7_680,
                last_seen_ns: 2_000,
                drops: 3
              })
            )

            # Brand-new flow #2 also receives +4 packets / +256 bytes / +1 drop on new_obj
            sim_put(
              sim,
              :new_obj,
              "flow_stats",
              k_new_both,
              Schema.encode!(new_val, %{
                packets: 4,
                bytes: 256,
                last_seen_ns: 2_100,
                drops: 1
              })
            )
          end
        )

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters,
                 counter_fields: %{"flow_stats" => [:packets, :bytes]}
               )

      assert summary.migrated == [%{name: "flow_stats", copied: 1, skipped: 0, delta_merged: 3}]

      # Existing flow: packets = 100+15+20 = 135, bytes = 6400+960+1280 = 8640,
      # last_seen_ns preserved from fresher new_obj (2000), drops preserved (3)!
      assert sim_read(sim, :new_obj, "flow_stats", k_existing, new_val) == %{
               packets: 135,
               bytes: 8_640,
               last_seen_ns: 2_000,
               drops: 3
             }

      # Brand-new flow #1 from swap window copied with default drops: 0
      assert sim_read(sim, :new_obj, "flow_stats", k_new_only_old, new_val) == %{
               packets: 7,
               bytes: 448,
               last_seen_ns: 1_060,
               drops: 0
             }

      # Brand-new flow #2 merged from BOTH old_obj (9/576) and new_obj (4/256, drops: 1, ts: 2100)
      assert sim_read(sim, :new_obj, "flow_stats", k_new_both, new_val) == %{
               packets: 13,
               bytes: 832,
               last_seen_ns: 2_100,
               drops: 1
             }
    end

    test "reconciles :percpu_array and :percpu_hash maps across all CPUs with zero lost counts" do
      old_val = [packets: :u64, bytes: :u64]
      new_val = [packets: :u64, bytes: :u64, drops: :u64]

      old_spec =
        Schema.map_spec("pcpu_stats", :percpu_array,
          key: :u32,
          value: old_val,
          max_entries: 2
        )

      new_spec =
        Schema.map_spec("pcpu_stats", :percpu_array,
          key: :u32,
          value: new_val,
          max_entries: 4
        )

      assert {:ok, plan} = Migration.plan([old_spec], [new_spec], defaults: %{drops: 0})

      k0 = Schema.encode!(:u32, 0)
      k1 = Schema.encode!(:u32, 1)

      encode_cpus = fn schema, list -> Enum.map(list, &Schema.encode!(schema, &1)) end

      sim =
        start_kernel_sim(%{
          "pcpu_stats" => %{
            k0 =>
              encode_cpus.(old_val, [
                %{packets: 10, bytes: 640},
                %{packets: 20, bytes: 1_280},
                %{packets: 30, bytes: 1_920},
                %{packets: 40, bytes: 2_560}
              ]),
            k1 =>
              encode_cpus.(old_val, [
                %{packets: 1, bytes: 64},
                %{packets: 0, bytes: 0},
                %{packets: 0, bytes: 0},
                %{packets: 0, bytes: 0}
              ])
          }
        })

      callbacks =
        sim_callbacks(sim,
          before_swap: fn ->
            # CPUs 0 and 2 increment k0 on old_obj during swap window (+5/+320, +7/+448)
            sim_put(
              sim,
              :old_obj,
              "pcpu_stats",
              k0,
              encode_cpus.(old_val, [
                %{packets: 15, bytes: 960},
                %{packets: 20, bytes: 1_280},
                %{packets: 37, bytes: 2_368},
                %{packets: 40, bytes: 2_560}
              ])
            )
          end,
          after_swap: fn ->
            # CPUs 0, 1, 3 increment k0 on new_obj after swap
            sim_put(
              sim,
              :new_obj,
              "pcpu_stats",
              k0,
              encode_cpus.(new_val, [
                %{packets: 12, bytes: 768, drops: 1},
                %{packets: 25, bytes: 1_600, drops: 0},
                %{packets: 30, bytes: 1_920, drops: 2},
                %{packets: 50, bytes: 3_200, drops: 0}
              ])
            )
          end
        )

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters
               )

      assert summary.migrated == [%{name: "pcpu_stats", copied: 2, skipped: 0, delta_merged: 1}]

      decoded_cpus =
        sim
        |> Agent.get(fn st -> st.objects[:new_obj]["pcpu_stats"][k0] end)
        |> Enum.map(&Schema.decode!(new_val, &1))

      assert decoded_cpus == [
               %{packets: 17, bytes: 1_088, drops: 1},
               %{packets: 25, bytes: 1_600, drops: 0},
               %{packets: 37, bytes: 2_368, drops: 2},
               %{packets: 50, bytes: 3_200, drops: 0}
             ]

      total_packets = Enum.reduce(decoded_cpus, 0, &(&1.packets + &2))
      # Initial 100 + swap_window 12 + post_swap 17 = 129
      assert total_packets == 129
    end

    test "reconciles blocklist hash map with :overwrite_missing without overwriting or resurrecting" do
      old_spec = Schema.map_spec("blocklist", :hash, key: :ipv4, value: :u32, max_entries: 64)
      new_spec = Schema.map_spec("blocklist", :hash, key: :ipv4, value: :u32, max_entries: 256)

      assert {:ok, plan} = Migration.plan([old_spec], [new_spec])

      ip1 = Schema.encode!(:ipv4, "192.0.2.1")
      ip2 = Schema.encode!(:ipv4, "192.0.2.2")
      ip3 = Schema.encode!(:ipv4, "192.0.2.3")
      ip4 = Schema.encode!(:ipv4, "192.0.2.4")

      sim =
        start_kernel_sim(%{
          "blocklist" => %{
            ip1 => Schema.encode!(:u32, 1),
            ip2 => Schema.encode!(:u32, 1)
          }
        })

      callbacks =
        sim_callbacks(sim,
          before_swap: fn ->
            # ip3 and ip4 added to old_obj during the swap window
            sim_put(sim, :old_obj, "blocklist", ip3, Schema.encode!(:u32, 1))
            sim_put(sim, :old_obj, "blocklist", ip4, Schema.encode!(:u32, 1))
          end,
          after_swap: fn ->
            # Post-swap control plane removes ip2 and sets ip4 => 99 in new_obj
            sim_delete(sim, :new_obj, "blocklist", ip2)
            sim_put(sim, :new_obj, "blocklist", ip4, Schema.encode!(:u32, 99))
          end
        )

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :overwrite_missing
               )

      assert summary.migrated == [%{name: "blocklist", copied: 2, skipped: 0, delta_merged: 1}]

      new_map = Agent.get(sim, fn st -> st.objects[:new_obj]["blocklist"] end)
      assert Schema.decode!(:u32, new_map[ip1]) == 1
      # Deleted ip2 must NOT be resurrected
      refute Map.has_key?(new_map, ip2)
      # Window-added ip3 copied cleanly
      assert Schema.decode!(:u32, new_map[ip3]) == 1
      # Fresher ip4 in new_obj must NOT be overwritten
      assert Schema.decode!(:u32, new_map[ip4]) == 99
    end

    test "supports custom migrate_fn with :skip, key migration, and fallback lookup without :lookup_entry" do
      old_spec =
        Schema.map_spec("hits", :hash,
          key: :u32,
          value: [cnt: :u32],
          max_entries: 64
        )

      new_spec =
        Schema.map_spec("hits", :hash,
          key: :u64,
          value: [packets: :u64],
          max_entries: 128
        )

      migrate_fn = fn _k, %{cnt: c} ->
        if c == 0, do: :skip, else: {:ok, %{packets: c}}
      end

      key_fn = fn k -> {:ok, k + 1000} end

      assert {:ok, plan} =
               Migration.plan([old_spec], [new_spec],
                 migrate_fns: %{"hits" => migrate_fn},
                 migrate_key_fns: %{"hits" => key_fn}
               )

      k_zero = Schema.encode!(:u32, 1)
      k_active = Schema.encode!(:u32, 2)

      sim =
        start_kernel_sim(%{
          "hits" => %{
            k_zero => Schema.encode!([cnt: :u32], %{cnt: 0}),
            k_active => Schema.encode!([cnt: :u32], %{cnt: 10})
          }
        })

      # Deliberately omit :lookup_entry to verify fallback to dump_entries.(new_obj, name)
      callbacks =
        sim_callbacks(sim,
          include_lookup: false,
          before_swap: fn ->
            # Key previously skipped at 0 receives 6 hits during swap window!
            sim_put(sim, :old_obj, "hits", k_zero, Schema.encode!([cnt: :u32], %{cnt: 6}))
            # Active key receives +4 hits during swap window (10 -> 14)
            sim_put(sim, :old_obj, "hits", k_active, Schema.encode!([cnt: :u32], %{cnt: 14}))
          end,
          after_swap: fn ->
            # Active key receives +5 hits on new_obj under transformed key 1002
            sim_put(
              sim,
              :new_obj,
              "hits",
              Schema.encode!(:u64, 1002),
              Schema.encode!([packets: :u64], %{packets: 15})
            )
          end
        )

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters
               )

      assert summary.migrated == [%{name: "hits", copied: 1, skipped: 1, delta_merged: 2}]

      assert sim_read(sim, :new_obj, "hits", Schema.encode!(:u64, 1001), packets: :u64) == %{
               packets: 6
             }

      assert sim_read(sim, :new_obj, "hits", Schema.encode!(:u64, 1002), packets: :u64) == %{
               packets: 19
             }
    end

    test "executes full multi-map hot-swap with reuse, counter migration, blocklist migration, ringbuf reopen, create, and drop" do
      old_specs = [
        Schema.map_spec("config", :array, key: :u32, value: :u32, max_entries: 4),
        Schema.map_spec("counters", :array, key: :u32, value: :u64, max_entries: 2),
        Schema.map_spec("blocklist", :hash, key: :ipv4, value: :u8, max_entries: 16),
        Schema.map_spec("events", :ringbuf, max_entries: 65_536),
        Schema.map_spec("obsolete", :hash, key: :u32, value: :u32, max_entries: 8)
      ]

      new_specs = [
        Schema.map_spec("config", :array, key: :u32, value: :u32, max_entries: 4),
        Schema.map_spec("counters", :array, key: :u32, value: :u64, max_entries: 4),
        Schema.map_spec("blocklist", :hash, key: :ipv4, value: :u8, max_entries: 64),
        Schema.map_spec("events", :ringbuf, max_entries: 262_144),
        Schema.map_spec("cidrs", :lpm_trie, key: :lpm_ipv4, value: :u8, max_entries: 128)
      ]

      assert {:ok, plan} =
               Migration.plan(old_specs, new_specs,
                 reconcile_mode: %{
                   "counters" => :merge_counters,
                   "blocklist" => :overwrite_missing
                 }
               )

      k0 = Schema.encode!(:u32, 0)
      ip1 = Schema.encode!(:ipv4, "203.0.113.1")
      ip2 = Schema.encode!(:ipv4, "203.0.113.2")

      sim =
        start_kernel_sim(%{
          "config" => %{k0 => Schema.encode!(:u32, 7)},
          "counters" => %{k0 => Schema.encode!(:u64, 100)},
          "blocklist" => %{ip1 => Schema.encode!(:u8, 1)}
        })

      {:ok, rb_agent} = Agent.start_link(fn -> [] end)

      callbacks =
        sim
        |> sim_callbacks(
          before_swap: fn ->
            sim_inc_u64(sim, "counters", k0, 12)
            sim_put(sim, :old_obj, "blocklist", ip2, Schema.encode!(:u8, 1))
          end,
          after_swap: fn ->
            sim_inc_u64(sim, "counters", k0, 8)
          end
        )
        |> Map.put(:reopen_ringbuf, fn :new_obj, name ->
          Agent.update(rb_agent, &[name | &1])
          :ok
        end)

      assert {:ok, summary} =
               Migration.execute(plan, callbacks, old_obj: :old_obj, new_obj: :new_obj)

      assert summary == %{
               reused: ["config"],
               migrated: [
                 %{name: "counters", copied: 1, skipped: 0, delta_merged: 1},
                 %{name: "blocklist", copied: 1, skipped: 0, delta_merged: 1}
               ],
               created: ["cidrs"],
               dropped: ["obsolete"],
               reopened_ringbufs: ["events"]
             }

      assert Agent.get(rb_agent, & &1) == ["events"]
      assert sim_read(sim, :new_obj, "counters", k0, :u64) == 120
      assert sim_read(sim, :new_obj, "blocklist", ip1, :u8) == 1
      assert sim_read(sim, :new_obj, "blocklist", ip2, :u8) == 1
    end

    test "migrates reordered struct fields safely instead of blindly reusing FD" do
      old_val = [packets: :u64, flags: :u32]
      new_val = [flags: :u32, packets: :u64]

      old_spec = Schema.map_spec("reordered", :hash, key: :u32, value: old_val, max_entries: 16)
      new_spec = Schema.map_spec("reordered", :hash, key: :u32, value: new_val, max_entries: 16)

      # Kernel sizes match, but struct layout fingerprint differs so planner must migrate, not reuse_fd
      assert Schema.compatible_for_reuse?(old_spec, new_spec)

      assert {:ok, %Plan{actions: [{:migrate, "reordered", tf}]}} =
               Migration.plan([old_spec], [new_spec])

      assert is_function(tf, 2)

      {:ok, plan} = Migration.plan([old_spec], [new_spec])
      k = Schema.encode!(:u32, 7)

      sim =
        start_kernel_sim(%{
          "reordered" => %{k => Schema.encode!(old_val, %{packets: 1234, flags: 9})}
        })

      assert {:ok, summary} =
               Migration.execute(plan, sim_callbacks(sim, []),
                 old_obj: :old_obj,
                 new_obj: :new_obj
               )

      assert summary.reused == []
      assert summary.migrated == [%{name: "reordered", copied: 1, skipped: 0, delta_merged: 0}]
      assert sim_read(sim, :new_obj, "reordered", k, new_val) == %{flags: 9, packets: 1234}
    end

    test "clamps counter delta overflow and ignores non-monotonic counter decreases safely" do
      old_spec = Schema.map_spec("small_cnt", :array, key: :u32, value: :u8, max_entries: 2)
      new_spec = Schema.map_spec("small_cnt", :array, key: :u32, value: :u8, max_entries: 4)

      assert {:ok, plan} = Migration.plan([old_spec], [new_spec])

      k_overflow = Schema.encode!(:u32, 0)
      k_reset = Schema.encode!(:u32, 1)

      sim =
        start_kernel_sim(%{
          "small_cnt" => %{
            k_overflow => Schema.encode!(:u8, 240),
            k_reset => Schema.encode!(:u8, 100)
          }
        })

      callbacks =
        sim_callbacks(sim,
          before_swap: fn ->
            # k_overflow increases by +10 (240 -> 250)
            sim_put(sim, :old_obj, "small_cnt", k_overflow, Schema.encode!(:u8, 250))
            # k_reset decreases (manual reset 100 -> 5): delta must clamp to 0, never underflow
            sim_put(sim, :old_obj, "small_cnt", k_reset, Schema.encode!(:u8, 5))
          end,
          after_swap: fn ->
            # k_overflow also increases to 252 on new_obj -> 252 + 10 saturates at 255
            sim_put(sim, :new_obj, "small_cnt", k_overflow, Schema.encode!(:u8, 252))
            sim_put(sim, :new_obj, "small_cnt", k_reset, Schema.encode!(:u8, 107))
          end
        )

      assert {:ok, summary} =
               Migration.execute(plan, callbacks,
                 old_obj: :old_obj,
                 new_obj: :new_obj,
                 reconcile_mode: :merge_counters
               )

      assert summary.migrated == [%{name: "small_cnt", copied: 2, skipped: 0, delta_merged: 1}]
      assert sim_read(sim, :new_obj, "small_cnt", k_overflow, :u8) == 255
      assert sim_read(sim, :new_obj, "small_cnt", k_reset, :u8) == 107
    end
  end

  # ==================== Stateful Simulated Kernel Helpers ====================

  defp start_kernel_sim(old_maps) do
    {:ok, pid} =
      Agent.start_link(fn ->
        %{
          active_obj: :old_obj,
          reused: %{},
          objects: %{
            old_obj: old_maps,
            new_obj: %{}
          }
        }
      end)

    pid
  end

  defp sim_callbacks(sim, opts) do
    before_swap = Keyword.get(opts, :before_swap, fn -> :ok end)
    after_swap = Keyword.get(opts, :after_swap, fn -> :ok end)
    include_lookup? = Keyword.get(opts, :include_lookup, true)

    base = %{
      reuse_fd: fn new_obj, name, old_obj ->
        Agent.update(sim, fn st ->
          %{st | reused: Map.put(st.reused, {new_obj, name}, {old_obj, name})}
        end)

        :ok
      end,
      load_new_obj: fn _new_obj -> :ok end,
      dump_entries: fn obj, name ->
        entries =
          Agent.get(sim, fn st ->
            st.objects
            |> Map.get(obj, %{})
            |> Map.get(name, %{})
            |> Map.to_list()
          end)

        {:ok, entries}
      end,
      put_entry: fn obj, name, k_bin, v_raw ->
        sim_put(sim, obj, name, k_bin, v_raw)
        :ok
      end,
      swap_links: fn new_obj ->
        before_swap.()
        Agent.update(sim, fn st -> %{st | active_obj: new_obj} end)
        after_swap.()
        :ok
      end
    }

    if include_lookup? do
      Map.put(base, :lookup_entry, fn obj, name, k_bin ->
        Agent.get(sim, fn st ->
          case st.objects |> Map.get(obj, %{}) |> Map.get(name, %{}) |> Map.fetch(k_bin) do
            {:ok, v} -> {:ok, v}
            :error -> :not_found
          end
        end)
      end)
    else
      base
    end
  end

  defp sim_put(sim, obj, name, k_bin, v_raw) do
    Agent.update(sim, fn st ->
      obj_maps = Map.get(st.objects, obj, %{})
      tbl = Map.get(obj_maps, name, %{})
      updated = Map.put(st.objects, obj, Map.put(obj_maps, name, Map.put(tbl, k_bin, v_raw)))
      %{st | objects: updated}
    end)
  end

  defp sim_delete(sim, obj, name, k_bin) do
    Agent.update(sim, fn st ->
      obj_maps = Map.get(st.objects, obj, %{})
      tbl = obj_maps |> Map.get(name, %{}) |> Map.delete(k_bin)
      updated = Map.put(st.objects, obj, Map.put(obj_maps, name, tbl))
      %{st | objects: updated}
    end)
  end

  defp sim_inc_u64(sim, name, k_bin, delta) do
    Agent.update(sim, fn st ->
      obj = st.active_obj
      obj_maps = Map.get(st.objects, obj, %{})
      tbl = Map.get(obj_maps, name, %{})

      cur =
        case Map.fetch(tbl, k_bin) do
          {:ok, bin} -> Schema.decode!(:u64, bin)
          :error -> 0
        end

      next_bin = Schema.encode!(:u64, cur + delta)
      updated = Map.put(st.objects, obj, Map.put(obj_maps, name, Map.put(tbl, k_bin, next_bin)))
      %{st | objects: updated}
    end)
  end

  defp sim_read(sim, obj, name, k_bin, schema) do
    raw =
      Agent.get(sim, fn st ->
        st.objects |> Map.fetch!(obj) |> Map.fetch!(name) |> Map.fetch!(k_bin)
      end)

    Schema.decode!(schema, raw)
  end
end
