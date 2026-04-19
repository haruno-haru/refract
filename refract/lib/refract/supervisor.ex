defmodule Refract.Supervisor do
  @moduledoc """
  Standard OTP `Supervisor` managing one or more `Refract` policy workers.

  Stopping the supervisor via `Refract.detach/1` or `Refract.Supervisor.stop/1..2`
  shuts down every child in reverse startup order so every unpinned kernel
  `bpf_link` is automatically detached.

  Accepted child entries:
    * Standard OTP child spec maps (`%{id: ..., start: ...}`)
    * `{PolicyMod, target: target, ...}` or `{PolicyMod, targets: [...]}`
    * Concise target shorthand: `{PolicyMod, {:xdp, "eth0"}}`,
      `{PolicyMod, {:cgroup, "/sys/fs/cgroup/app"}}`,
      `{PolicyMod, {:systemd, "app.service"}}`, `{PolicyMod, {:pid, os_pid}}`
    * `{PolicyMod, target, extra_opts}`
    * Any module implementing `child_spec/1`
  """

  use Supervisor

  alias Refract.Target

  @sup_init_keys [:strategy, :max_restarts, :max_seconds]
  @sup_start_keys [:name]

  @doc """
  Starts a linked `Refract.Supervisor` supervising `children`.

  Options:
    * `:name` - optional registered supervisor name
    * `:strategy` - OTP restart strategy (default `:one_for_one`)
    * `:max_restarts` - supervisor restart intensity
    * `:max_seconds` - supervisor restart period
  """
  @spec start_link([term()], keyword()) :: Supervisor.on_start()
  def start_link(children, opts \\ []) when is_list(children) and is_list(opts) do
    {start_opts, rest} = Keyword.split(opts, @sup_start_keys)
    {init_opts, _unknown} = Keyword.split(rest, @sup_init_keys)
    normalized_children = Enum.map(children, &normalize_child/1)
    Supervisor.start_link(__MODULE__, {normalized_children, init_opts}, start_opts)
  end

  @doc """
  Stops a `Refract.Supervisor` cleanly, tearing down every supervised policy
  worker and detaching all unpinned kernel links.
  """
  @spec stop(Supervisor.supervisor(), term(), timeout()) :: :ok
  def stop(supervisor, reason \\ :normal, timeout \\ :infinity) do
    Supervisor.stop(supervisor, reason, timeout)
  end

  @doc """
  Normalizes shorthand policy child entries into standard OTP child specs.
  """
  @spec normalize_child(term()) :: Supervisor.child_spec() | {module(), term()} | module()
  def normalize_child(%{id: _, start: _} = spec), do: spec

  def normalize_child({mod, target, opts}) when is_atom(mod) and is_list(opts) do
    cond do
      Target.target?(target) ->
        {mod, Keyword.put(opts, :target, target)}

      is_list(target) or is_map(target) ->
        {mod, Keyword.put(opts, :targets, target)}

      true ->
        {mod, Keyword.put(opts, :target, target)}
    end
  end

  def normalize_child({mod, arg}) when is_atom(mod) do
    cond do
      Target.target?(arg) ->
        {mod, [target: arg]}

      is_map(arg) ->
        {mod, [targets: arg]}

      is_list(arg) ->
        {mod, arg}

      true ->
        {mod, arg}
    end
  end

  def normalize_child(mod) when is_atom(mod), do: mod
  def normalize_child(other), do: other

  @doc """
  Returns `true` if `pid_or_name` refers to a live OTP `Supervisor` process.
  """
  @spec supervisor_process?(GenServer.server()) :: boolean()
  def supervisor_process?(pid_or_name) do
    case GenServer.whereis(pid_or_name) do
      pid when is_pid(pid) ->
        case Process.info(pid, :dictionary) do
          {:dictionary, dict} ->
            case Keyword.get(dict, :"$initial_call") do
              {:supervisor, _mod, _arity} -> true
              _ -> false
            end

          _ ->
            false
        end

      _ ->
        false
    end
  end

  @impl true
  def init({children, init_opts}) do
    opts = Keyword.put_new(init_opts, :strategy, :one_for_one)
    Supervisor.init(children, opts)
  end
end
