defmodule Refract.TargetTest do
  use ExUnit.Case, async: true

  alias Refract.Target

  describe "parse_proc_cgroup/1 and join_cgroup_path/2" do
    test "parses unified cgroup v2 paths including hybrid hierarchies, root, and colons" do
      assert {:ok, "/user.slice/app.service"} =
               Target.parse_proc_cgroup("0::/user.slice/app.service\n")

      hybrid = """
      12:memory:/docker/abc
      1:name=systemd:/system.slice/demo.service
      0::/system.slice/demo.service
      """

      assert {:ok, "/system.slice/demo.service"} = Target.parse_proc_cgroup(hybrid)
      assert {:ok, "/"} = Target.parse_proc_cgroup("0::/\r\n")

      assert {:ok, "/system.slice/foo:bar.service"} =
               Target.parse_proc_cgroup("0::/system.slice/foo:bar.service\n")
    end

    test "rejects cgroup v1-only, empty, or traversal paths" do
      assert {:error, :cgroup_v2_not_found} = Target.parse_proc_cgroup("")
      assert {:error, :cgroup_v2_not_found} = Target.parse_proc_cgroup("1:cpu:/legacy\n")
      assert {:error, :cgroup_v2_not_found} = Target.parse_proc_cgroup("0::\n")
      assert {:error, :cgroup_v2_not_found} = Target.parse_proc_cgroup(nil)

      assert {:error, {:invalid_cgroup_path, "/../etc"}} =
               Target.parse_proc_cgroup("0::/../etc\n")
    end

    test "joins relative paths cleanly under /sys/fs/cgroup" do
      assert {:ok, "/sys/fs/cgroup"} = Target.join_cgroup_path("/")
      assert {:ok, "/sys/fs/cgroup/app.slice"} = Target.join_cgroup_path("/app.slice")
      assert {:ok, "/sys/fs/cgroup/app.slice"} = Target.join_cgroup_path("app.slice")

      assert {:ok, "/mnt/cg/sub/app"} =
               Target.join_cgroup_path("/sub/app", "/mnt/cg/")

      assert {:error, {:invalid_cgroup_path, ""}} = Target.join_cgroup_path("")

      assert {:error, {:invalid_cgroup_path, "/a/../b"}} =
               Target.join_cgroup_path("/a/../b")
    end
  end

  describe "resolve/2" do
    test "validates and passes through xdp, tcx, tracepoint, and none targets" do
      assert {:ok, :none} = Target.resolve(:none)
      assert {:ok, {:xdp, "eth0"}} = Target.resolve({:xdp, "eth0"})
      assert {:ok, {:xdp, 2, [mode: :generic]}} = Target.resolve({:xdp, 2, [mode: :generic]})
      assert {:ok, {:tcx, "veth0", :egress}} = Target.resolve({:tcx, "veth0", :egress})

      assert {:ok, {:tcx, "veth0", :ingress, [position: :first]}} =
               Target.resolve({:tcx, "veth0", :ingress, [position: :first]})

      assert {:ok, {:tracepoint, "syscalls", "sys_enter_openat"}} =
               Target.resolve({:tracepoint, "syscalls", "sys_enter_openat"})

      assert {:ok, {:tracepoint, "raw_syscalls", "sys_enter", [pids: [42]]}} =
               Target.resolve({:tracepoint, "raw_syscalls", "sys_enter", [pids: [42]]})

      assert {:error, {:invalid_interface, ""}} = Target.resolve({:xdp, ""})
      assert {:error, {:invalid_interface, 0}} = Target.resolve({:xdp, 0})

      assert {:error, {:invalid_target, {:tcx, "eth0", :sideways}}} =
               Target.resolve({:tcx, "eth0", :sideways})

      assert {:error, {:invalid_tracepoint_category, ""}} =
               Target.resolve({:tracepoint, "", "sys_enter"})

      assert {:error, {:invalid_target, :bogus}} = Target.resolve(:bogus)
    end

    test "validates cgroup paths and verifies directory existence on Linux" do
      assert {:ok, {:cgroup, "/sys/fs/cgroup/demo"}} =
               Target.resolve({:cgroup, "/sys/fs/cgroup/demo"}, os_type: {:unix, :darwin})

      assert {:ok, {:cgroup, "/sys/fs/cgroup/demo"}} =
               Target.resolve({:cgroup, "/sys/fs/cgroup/demo"},
                 os_type: {:unix, :linux},
                 dir_exists?: fn "/sys/fs/cgroup/demo" -> true end
               )

      assert {:error, {:cgroup_not_found, "/sys/fs/cgroup/missing"}} =
               Target.resolve({:cgroup, "/sys/fs/cgroup/missing"},
                 os_type: {:unix, :linux},
                 dir_exists?: fn _ -> false end,
                 path_exists?: fn _ -> false end
               )

      assert {:error, {:cgroup_not_directory, "/tmp/not_a_dir"}} =
               Target.resolve({:cgroup, "/tmp/not_a_dir"},
                 os_type: {:unix, :linux},
                 dir_exists?: fn _ -> false end,
                 path_exists?: fn _ -> true end
               )

      assert {:error, {:invalid_cgroup_path, ""}} = Target.resolve({:cgroup, ""})
    end

    test "resolves {:systemd, unit} via systemctl and reports inactive units cleanly" do
      ok_runner = fn "systemctl", ["show", "-p", "ControlGroup", "--value", "nginx.service"], _ ->
        {"/system.slice/nginx.service\n", 0}
      end

      assert {:ok, {:cgroup, "/sys/fs/cgroup/system.slice/nginx.service"}} =
               Target.resolve({:systemd, "nginx.service"},
                 os_type: {:unix, :linux},
                 cmd_runner: ok_runner,
                 dir_exists?: fn "/sys/fs/cgroup/system.slice/nginx.service" -> true end
               )

      inactive_runner = fn "systemctl",
                           ["show", "-p", "ControlGroup", "--value", "stopped.service"],
                           _ ->
        {"\n", 0}
      end

      assert {:error, {:systemd_unit_not_active, "stopped.service"}} =
               Target.resolve({:systemd, "stopped.service"},
                 os_type: {:unix, :linux},
                 cmd_runner: inactive_runner
               )

      err_runner = fn "systemctl", _args, _ -> {"Failed to connect to bus\n", 1} end

      assert {:error, {:systemd_error, "bad.service", 1, "Failed to connect to bus"}} =
               Target.resolve({:systemd, "bad.service"},
                 os_type: {:unix, :linux},
                 cmd_runner: err_runner
               )

      missing_runner = fn "systemctl", _args, _ -> raise ErlangError, original: :enoent end

      assert {:error, {:systemctl_not_found, "demo.service"}} =
               Target.resolve({:systemd, "demo.service"},
                 os_type: {:unix, :linux},
                 cmd_runner: missing_runner
               )

      assert {:error, {:invalid_systemd_unit, ""}} = Target.resolve({:systemd, ""})
    end

    test "resolves {:pid, os_pid} from /proc/<pid>/cgroup" do
      reader = fn
        "/proc/1234/cgroup" -> {:ok, "0::/refract_scope_a\n"}
        "/proc/9999/cgroup" -> {:error, :enoent}
      end

      assert {:ok, {:cgroup, "/sys/fs/cgroup/refract_scope_a"}} =
               Target.resolve({:pid, 1234},
                 os_type: {:unix, :linux},
                 read_file: reader,
                 dir_exists?: fn "/sys/fs/cgroup/refract_scope_a" -> true end
               )

      assert {:error, {:pid_not_found, 9999}} =
               Target.resolve({:pid, 9999}, os_type: {:unix, :linux}, read_file: reader)

      assert {:error, {:invalid_pid, 0}} = Target.resolve({:pid, 0})
      assert {:error, {:invalid_pid, -5}} = Target.resolve({:pid, -5})
      assert {:error, {:invalid_pid, "123"}} = Target.resolve({:pid, "123"})
    end
  end

  describe "target classification predicates and extract_pids/1" do
    test "distinguishes target lists from named-hook keyword lists unambiguously" do
      # Target lists (note: 2-tuples like {:systemd, "a"} are valid Keyword lists in Elixir!)
      systemd_list = [{:systemd, "a.service"}, {:systemd, "b.service"}]
      cgroup_list = [{:cgroup, "/sys/fs/cgroup/a"}, {:pid, 1234}]
      xdp_list = [{:xdp, "eth0"}, {:xdp, "eth1"}]

      assert Target.target_list?(systemd_list)
      refute Target.named_hooks?(systemd_list)

      assert Target.target_list?(cgroup_list)
      refute Target.named_hooks?(cgroup_list)

      assert Target.target_list?(xdp_list)
      refute Target.named_hooks?(xdp_list)

      # Named hooks for one multi-hook module (even when hook name matches a target tag!)
      multi_hooks = [ingress: {:xdp, "eth0"}, egress: {:cgroup, "/sys/fs/cgroup/app"}]
      tricky_hooks = [cgroup: {:cgroup, "/sys/fs/cgroup/app"}, xdp: {:xdp, "eth0"}]

      assert Target.named_hooks?(multi_hooks)
      refute Target.target_list?(multi_hooks)

      assert Target.named_hooks?(tricky_hooks)
      refute Target.target_list?(tricky_hooks)

      refute Target.target_list?([])
      refute Target.named_hooks?([])
    end

    test "extract_pids/1 peels :pids from tracepoint target options" do
      assert {{:tracepoint, "raw_syscalls", "sys_enter"}, [10, 20]} =
               Target.extract_pids({:tracepoint, "raw_syscalls", "sys_enter", pids: [10, 20]})

      assert {{:tracepoint, "raw_syscalls", "sys_enter", other: true}, [10]} =
               Target.extract_pids(
                 {:tracepoint, "raw_syscalls", "sys_enter", pids: [10], other: true}
               )

      assert {{:cgroup, "/sys/fs/cgroup/a"}, nil} =
               Target.extract_pids({:cgroup, "/sys/fs/cgroup/a"})
    end
  end
end
