defmodule ExICE.ICEAgent do
  @moduledoc """
  ICE Agent.

  Not to be confused with Elixir Agent.
  """
  use GenServer

  require Logger

  alias ExICE.{Candidate, CandidatePair}

  @typedoc """
  ICE agent role.

  `:controlling` agent is responsible for nominating a pair.
  """
  @type role() :: :controlling | :controlled

  @typedoc """
  Emitted when gathering process state has changed.

  For exact meaning refer to the W3C WebRTC standard, sec 5.6.3.
  """
  @type gathering_state_change() :: {:gathering_state_change, :new | :gathering | :complete}

  @typedoc """
  Emitted when connection state has changed.

  For exact meaning refer to the W3C WebRTC standard, sec. 5.6.4.

  `:disconnected` is emitted in the `:connected` or `:completed` state when nothing
  has been received on the pair in use for `disconnected_timeout` (see `t:opts/0`).
  Data can still be sent. The agent goes back to the previous state as soon as
  anything is received on that pair again, or to `:failed` once `failed_timeout` expires.
  """
  @type connection_state_change() ::
          {:connection_state_change,
           :checking | :connected | :completed | :disconnected | :failed | :closed}

  @typedoc """
  Messages sent by the ExICE.
  """
  @type signal() ::
          {:ex_ice, pid(),
           gathering_state_change()
           | connection_state_change()
           | {:data, binary()}
           | {:new_candidate, String.t()}}

  @typedoc """
  Filter applied when gathering host candidates.
  """
  @type ip_filter() :: (:inet.ip_address() -> boolean)

  @typedoc """
  Function called for each host candidate to derive a new "fabricated" srflx candidate from it.
  This function takes host's ip as an argument and should return srflx's ip as a result or nil if for given host candidate
  there should be no srflx one.

  Note that each returned IP address must be unique.
  If the mapping function repeatedly returns the same address,
  it will be ignored, and only one server reflexive candidate will be created.

  This function is meant to be used for server implementations where the public addresses are well known.
  NAT uses 1 to 1 port mapping and using STUN server for discovering public IP is undesirable
  (e.g. because of unknown response time).
  """
  @type host_to_srflx_ip_mapper() :: (:inet.ip_address() -> :inet.ip_address() | nil)

  @typedoc """
  ICE Agent configuration options.
  All notifications are by default sent to a process that spawns `ExICE`.
  This behavior can be overwritten using the following options.

  * `role` - agent's role. If not set, it can be later choosen with `set_role/2`. Please note, that
    until role is set, adding remote candidates or gathering local candidates won't possible, and calls to these
    functions will be ignored. Defaults to `nil`.
  * `ip_filter` - filter applied when gathering host candidates
  * `transport` - transport protocol to be used.
    * `udp` - use UDP only (default).
    * `tcp`- use TCP only. Note that relay candidates for TCP transport are not yet supported.
  * `ports` - ports that will be used when gathering host candidates, otherwise the ports are chosen by the OS.
    Warning: when using `transport: :tcp` and setting this option, make sure that this port range is used only by ICE Agents
    from this Erlang VM instance. Refer to the source code (`lib/ex_ice/priv/transport/tcp.ex`) for more info.
  * `ice_servers` - list of STUN/TURN servers
  * `ice_transport_policy` - candidate types to be used.
    * `all` - all ICE candidates will be considered (default).
    * `relay` - only relay candidates will be considered.
  * `aggressive_nomination` - whether to use aggressive nomination from RFC 5245.
  ExICE aims to implement RFC 8445, which removes aggressive nomination.
  In particular, RFC 8445 assumes that data can be sent on any valid pair (there is no need for nomination).
  While this behavior is supported by most of the implementations, some of them still require
  a pair to be nominated by the controlling agent before they can start sending data.
  Defaults to false.
  * `on_gathering_state_change` - where to send gathering state change notifications. Defaults to a process that spawns `ExICE`.
  * `on_connection_state_change` - where to send connection state change notifications. Defaults to a process that spawns `ExICE`.
  * `on_data` - where to send data. Defaults to a process that spawns `ExICE`.
  * `on_new_candidate` - where to send new candidates. Defaults to a process that spawns `ExICE`.
  * `host_to_srflx_ip_mapper` - function called for each host candidate to derive a new "fabricated" srflx candidate from it.
  * `logger_metadata` - a keyword list of metadata to be attached to the Logger for all logs emitted by the ICEAgent process.
  This function takes host's ip as an argument and should return srflx's ip as a result or nil if for given host candidate
  there should be no srflx one.
  * `disconnected_timeout` - time in milliseconds without receiving anything on the pair in use
  after which the `:disconnected` state is reported. Defaults to `5_000`.
  * `failed_timeout` - time in milliseconds without receiving consent on a pair after which
  the pair is marked as failed and no longer used (RFC 7675). Consent is only granted by
  authenticated responses to our connectivity checks and keepalives, so incoming data alone doesn't
  keep a pair alive. When there are no other pairs left, the agent moves to the `:failed` state.
  Defaults to `30_000`.
  * `keepalive_interval` - average interval in milliseconds between keepalives (STUN binding requests)
  sent on valid pairs. Each interval is randomized by +/-20%. Defaults to `2_000`.

  The timeouts must satisfy `failed_timeout > disconnected_timeout > keepalive_interval`,
  otherwise the agent fails to start with an `ArgumentError`.
  """
  @type opts() :: [
          role: role() | nil,
          ip_filter: ip_filter(),
          transport: :udp | :tcp,
          ports: Enumerable.t(non_neg_integer()),
          ice_servers: [
            %{
              :urls => [String.t()] | String.t(),
              optional(:username) => String.t(),
              optional(:credential) => String.t()
            }
          ],
          ice_transport_policy: :all | :relay,
          aggressive_nomination: boolean(),
          on_gathering_state_change: pid() | nil,
          on_connection_state_change: pid() | nil,
          on_data: pid() | nil,
          on_new_candidate: pid() | nil,
          host_to_srflx_ip_mapper: host_to_srflx_ip_mapper() | nil,
          logger_metadata: Enumerable.t({atom(), term()}),
          disconnected_timeout: pos_integer(),
          failed_timeout: pos_integer(),
          keepalive_interval: pos_integer()
        ]

  @doc """
  Starts and links a new ICE agent.

  Process calling this function is called a `controlling process` and
  has to be prepared for receiving ExICE messages described by `t:signal/0`.
  """
  @spec start_link(opts()) :: GenServer.on_start()
  def start_link(opts \\ []) when is_list(opts) do
    GenServer.start_link(__MODULE__, opts ++ [controlling_process: self()])
  end

  @doc """
  Configures where to send gathering state change notifications.
  """
  @spec on_gathering_state_change(pid(), pid() | nil) :: :ok
  def on_gathering_state_change(ice_agent, send_to) do
    GenServer.call(ice_agent, {:on_gathering_state_change, send_to})
  end

  @doc """
  Configures where to send connection state change notifications.
  """
  @spec on_connection_state_change(pid(), pid() | nil) :: :ok
  def on_connection_state_change(ice_agent, send_to) do
    GenServer.call(ice_agent, {:on_connection_state_change, send_to})
  end

  @doc """
  Configures where to send data.
  """
  @spec on_data(pid(), pid() | nil) :: :ok
  def on_data(ice_agent, send_to) do
    GenServer.call(ice_agent, {:on_data, send_to})
  end

  @doc """
  Configures where to send new candidates.
  """
  @spec on_new_candidate(pid(), pid() | nil) :: :ok
  def on_new_candidate(ice_agent, send_to) do
    GenServer.call(ice_agent, {:on_new_candidate, send_to})
  end

  @doc """
  Gets agent's role.
  """
  @spec get_role(pid()) :: role() | nil
  def get_role(ice_agent) do
    GenServer.call(ice_agent, :get_role)
  end

  @doc """
  Gets local credentials.

  They remain unchanged until ICE restart.
  """
  @spec get_local_credentials(pid()) :: {:ok, ufrag :: binary(), pwd :: binary()}
  def get_local_credentials(ice_agent) do
    GenServer.call(ice_agent, :get_local_credentials)
  end

  @doc """
  Gets all local candidates that have already been gathered.
  """
  @spec get_local_candidates(pid()) :: [String.t()]
  def get_local_candidates(ice_agent) do
    GenServer.call(ice_agent, :get_local_candidates)
  end

  @doc """
  Gets all remote candidates.

  This includes candidates supplied by `add_remote_candidate/2` and candidates
  discovered during ICE connection establishment process (so called `prflx` candidates).
  """
  @spec get_remote_candidates(pid()) :: [String.t()]
  def get_remote_candidates(ice_agent) do
    GenServer.call(ice_agent, :get_remote_candidates)
  end

  @doc """
  Sets agent's role.

  In case of WebRTC, agent's role depends on who sends the first offer.
  Since an agent has to be initialized at the very beginning, there is no
  possibility to set its role in the constructor.

  This function can only be called once. Subsequent calls will be ignored.
  """
  @spec set_role(pid(), role()) :: :ok
  def set_role(ice_agent, role) do
    GenServer.cast(ice_agent, {:set_role, role})
  end

  @doc """
  Sets remote credentials.

  Call to this function is mandatory to start connectivity checks.
  """
  @spec set_remote_credentials(pid(), binary(), binary()) :: :ok
  def set_remote_credentials(ice_agent, ufrag, passwd)
      when is_binary(ufrag) and is_binary(passwd) do
    GenServer.cast(ice_agent, {:set_remote_credentials, ufrag, passwd})
  end

  @doc """
  Starts ICE gathering process.

  Once a new candidate is discovered, it is sent as a message to the controlling process.
  See `t:signal/0` for a message structure.
  """
  @spec gather_candidates(pid()) :: :ok
  def gather_candidates(ice_agent) do
    GenServer.cast(ice_agent, :gather_candidates)
  end

  @doc """
  Adds a remote candidate.

  If an ICE agent has already gathered any local candidates and
  have remote credentials set, adding a remote candidate will start
  connectivity checks.
  """
  @spec add_remote_candidate(pid(), String.t()) :: :ok
  def add_remote_candidate(ice_agent, candidate) when is_binary(candidate) do
    GenServer.cast(ice_agent, {:add_remote_candidate, candidate})
  end

  @doc """
  Informs ICE agent that a remote side finished its gathering process.

  Call to this function is mandatory to nominate a pair (when an agent is the `controlling` one)
  and in turn move to the `completed` state.
  """
  @spec end_of_candidates(pid()) :: :ok
  def end_of_candidates(ice_agent) do
    GenServer.cast(ice_agent, :end_of_candidates)
  end

  @doc """
  Sends data.

  Can only be called after moving to the `connected` state.
  """
  @spec send_data(pid(), binary()) :: :ok
  def send_data(ice_agent, data) when is_binary(data) do
    GenServer.cast(ice_agent, {:send_data, data})
  end

  @doc """
  Gathers ICE agent statistics.

  * `bytes_sent` - data bytes sent. This does not include connectivity checks and UDP/IP header sizes.
  * `bytes_received` - data bytes received. This does not include connectivity checks and UDP/IP header sizes.
  * `packets_sent` - data packets sent. This does not include connectivity checks.
  * `packets_received` - data packets received. This does not include connectivity checks.
  * `unmatched_requests` - number of incoming STUN Binding requests rejected during
    validation, authentication, or ICE role conflict resolution.
  * `candidate_pairs` - list of current candidate pairs. Changes after doing an ICE restart.
  * `selected_candidate_pair_id` - ID of the selected pair in `candidate_pairs`, or `nil` if no
    pair is selected. Its `local_cand_id` and `remote_cand_id` identify the corresponding entries
    in `local_candidates` and `remote_candidates`.
  * `selected_candidate_pair_changes` - number of changes to `selected_candidate_pair_id`,
    including changes to and from `nil`.
  """
  @spec get_stats(pid(), timeout()) :: %{
          bytes_sent: non_neg_integer(),
          bytes_received: non_neg_integer(),
          packets_sent: non_neg_integer(),
          packets_received: non_neg_integer(),
          unmatched_requests: non_neg_integer(),
          selected_candidate_pair_id: non_neg_integer() | nil,
          selected_candidate_pair_changes: non_neg_integer(),
          state: atom(),
          role: atom(),
          local_ufrag: binary(),
          local_candidates: [Candidate.t()],
          remote_candidates: [Candidate.t()],
          candidate_pairs: [CandidatePair.t()]
        }
  def get_stats(ice_agent, timeout \\ 5000) do
    GenServer.call(ice_agent, :get_stats, timeout)
  end

  @doc """
  Restarts ICE.

  This can be done in any state but `:closed`, including `:failed`.
  Setting remote credentials different from the current ones with
  `set_remote_credentials/3` also restarts ICE.
  Then, `gather_candidates/1` has to be called again.

  Sockets of the previous ICE session are closed and its TURN allocations are released.
  """
  @spec restart(pid()) :: :ok
  def restart(ice_agent) do
    GenServer.cast(ice_agent, :restart)
  end

  @doc """
  Irreversibly closes ICE agent and all of its sockets but does not terminate its process.

  The only practical thing that you can do after closing an agent,
  is to get its stats using `get_stats/1`.
  Most of the other functions have no effect.

  To terminate ICE agent process, see `stop/1`.
  """
  @spec close(pid()) :: :ok
  def close(ice_agent) do
    GenServer.call(ice_agent, :close)
  end

  @doc """
  Stops ICE agent process.
  """
  @spec stop(pid()) :: :ok
  def stop(ice_agent) do
    GenServer.stop(ice_agent)
  end

  ### Server

  @impl true
  def init(opts) do
    if Keyword.has_key?(opts, :logger_metadata), do: Logger.metadata(opts[:logger_metadata])

    # Trap exits so terminate/2 runs when our linked parent dies abruptly.
    # Without this, a parent crash kills us before we can emit TURN
    # Refresh(lifetime=0), leaving the allocation live on the server and
    # setting up a later 437 Allocation Mismatch on port reuse.
    Process.flag(:trap_exit, true)

    opts =
      if opts[:transport] == :tcp do
        opts ++ [transport_module: ExICE.Priv.Transport.TCP]
      else
        opts ++ [transport_module: ExICE.Priv.Transport.UDP]
      end

    ice_agent = ExICE.Priv.ICEAgent.new(opts)
    {:ok, %{ice_agent: ice_agent, pending_eoc: false, pending_remote_cands: MapSet.new()}}
  end

  @impl true
  def handle_call({:on_gathering_state_change, send_to}, _from, state) do
    ice_agent = ExICE.Priv.ICEAgent.on_gathering_state_change(state.ice_agent, send_to)
    {:reply, :ok, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_call({:on_connection_state_change, send_to}, _from, state) do
    ice_agent = ExICE.Priv.ICEAgent.on_connection_state_change(state.ice_agent, send_to)
    {:reply, :ok, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_call({:on_data, send_to}, _from, state) do
    ice_agent = ExICE.Priv.ICEAgent.on_data(state.ice_agent, send_to)
    {:reply, :ok, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_call({:on_new_candidate, send_to}, _from, state) do
    ice_agent = ExICE.Priv.ICEAgent.on_new_candidate(state.ice_agent, send_to)
    {:reply, :ok, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_call(:get_role, _from, state) do
    role = ExICE.Priv.ICEAgent.get_role(state.ice_agent)
    {:reply, role, state}
  end

  @impl true
  def handle_call(:get_local_credentials, _from, state) do
    {local_ufrag, local_pwd} = ExICE.Priv.ICEAgent.get_local_credentials(state.ice_agent)
    {:reply, {:ok, local_ufrag, local_pwd}, state}
  end

  @impl true
  def handle_call(:get_local_candidates, _from, state) do
    candidates = ExICE.Priv.ICEAgent.get_local_candidates(state.ice_agent)
    {:reply, candidates, state}
  end

  @impl true
  def handle_call(:get_remote_candidates, _from, state) do
    candidates = ExICE.Priv.ICEAgent.get_remote_candidates(state.ice_agent)
    {:reply, candidates, state}
  end

  @impl true
  def handle_call(:get_stats, _from, state) do
    stats = ExICE.Priv.ICEAgent.get_stats(state.ice_agent)
    {:reply, stats, state}
  end

  @impl true
  def handle_call(:close, _from, state) do
    ice_agent = ExICE.Priv.ICEAgent.close(state.ice_agent)
    {:reply, :ok, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_cast({:set_role, role}, state) do
    ice_agent = ExICE.Priv.ICEAgent.set_role(state.ice_agent, role)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_cast({:set_remote_credentials, ufrag, pwd}, state) do
    ice_agent = ExICE.Priv.ICEAgent.set_remote_credentials(state.ice_agent, ufrag, pwd)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_cast(:gather_candidates, state) do
    ice_agent = ExICE.Priv.ICEAgent.gather_candidates(state.ice_agent)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_cast({:add_remote_candidate, remote_cand}, state) do
    task =
      Task.async(fn ->
        Logger.debug("Unmarshalling remote candidate: #{remote_cand}")

        case ExICE.Priv.ICEAgent.unmarshal_remote_candidate(remote_cand) do
          {:ok, cand} -> {:unmarshal_task, {:ok, cand, remote_cand}}
          {:error, reason} -> {:unmarshal_task, {:error, reason, remote_cand}}
        end
      end)

    pending_remote_cands = MapSet.put(state.pending_remote_cands, task.ref)
    state = %{state | pending_remote_cands: pending_remote_cands}
    {:noreply, state}
  end

  @impl true
  def handle_cast(:end_of_candidates, state) do
    if MapSet.size(state.pending_remote_cands) == 0 do
      ice_agent = ExICE.Priv.ICEAgent.end_of_candidates(state.ice_agent)
      {:noreply, %{state | ice_agent: ice_agent}}
    else
      {:noreply, %{state | pending_eoc: true}}
    end
  end

  @impl true
  def handle_cast({:send_data, data}, state) do
    ice_agent = ExICE.Priv.ICEAgent.send_data(state.ice_agent, data)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_cast(:restart, state) do
    ice_agent = ExICE.Priv.ICEAgent.restart(state.ice_agent)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info(:ta_timeout, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_ta_timeout(state.ice_agent)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({:tr_rtx_timeout, tr_id}, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_tr_rtx_timeout(state.ice_agent, tr_id)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info(:eoc_timeout, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_eoc_timeout(state.ice_agent)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info(:pair_timeout, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_pair_timeout(state.ice_agent)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({:keepalive_timeout, id}, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_keepalive_timeout(state.ice_agent, id)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({:udp, socket, src_ip, src_port, packet}, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_udp(state.ice_agent, socket, src_ip, src_port, packet)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({:tcp, socket, src_ip, src_port, packet}, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_tcp(state.ice_agent, socket, src_ip, src_port, packet)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({:ex_turn, ref, msg}, state) do
    ice_agent = ExICE.Priv.ICEAgent.handle_ex_turn_msg(state.ice_agent, ref, msg)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({_ref, {:unmarshal_task, {:ok, %Candidate{} = cand, raw_cand}}}, state) do
    Logger.debug("""
    Successfully unmarshaled candidate.
    Raw candidate: #{raw_cand}.
    Unmarshaled candidate: #{inspect(cand)}
    """)

    ice_agent = ExICE.Priv.ICEAgent.add_remote_candidate(state.ice_agent, cand)
    {:noreply, %{state | ice_agent: ice_agent}}
  end

  @impl true
  def handle_info({_ref, {:unmarshal_task, {:error, reason, raw_cand}}}, state) do
    Logger.debug("""
    Couldn't unmarshal candidate, reason: #{inspect(reason)}.
    Candidate: #{raw_cand}
    """)

    {:noreply, state}
  end

  @impl true
  def handle_info({:DOWN, ref, _, _, _}, state) do
    if MapSet.member?(state.pending_remote_cands, ref) do
      pending_remote_cands = MapSet.delete(state.pending_remote_cands, ref)
      state = %{state | pending_remote_cands: pending_remote_cands}

      if MapSet.size(state.pending_remote_cands) == 0 and state.pending_eoc == true do
        ice_agent = ExICE.Priv.ICEAgent.end_of_candidates(state.ice_agent)
        {:noreply, %{state | ice_agent: ice_agent, pending_eoc: false}}
      else
        {:noreply, state}
      end
    else
      {:noreply, state}
    end
  end

  @impl true
  def handle_info({:EXIT, _from, :normal}, state), do: {:noreply, state}

  @impl true
  def handle_info({:EXIT, _from, reason}, state) do
    # Stop so terminate/2 can release TURN allocations
    {:stop, reason, state}
  end

  @impl true
  def handle_info(msg, state) do
    Logger.warning("Got unexpected msg: #{inspect(msg)}")
    {:noreply, state}
  end

  @impl true
  def terminate(reason, state) do
    Logger.debug("Stopping ICE agent with reason: #{inspect(reason)}")

    # Run the normal close path to ensure correct socket/allocation teardown
    ExICE.Priv.ICEAgent.close(state.ice_agent)
    :ok
  end
end
