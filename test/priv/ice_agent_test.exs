defmodule ExICE.Priv.ICEAgentTest do
  use ExUnit.Case, async: true

  alias ExICE.Priv.{Candidate, CandidatePair, IfDiscovery, ICEAgent}
  alias ExICE.Priv.Attribute.{ICEControlled, ICEControlling, Priority, UseCandidate}
  alias ExICE.Support.Transport

  alias ExSTUN.Message
  alias ExSTUN.Message.Type
  alias ExSTUN.Message.Attribute.{ErrorCode, Nonce, Realm, Username, XORMappedAddress}

  alias ExTURN.Attribute.{Data, Lifetime, XORRelayedAddress, XORPeerAddress}

  defmodule IfDiscovery.MockSingle do
    @behaviour ExICE.Priv.IfDiscovery

    @impl true
    def getifaddrs() do
      ifs = [{~c"mockif", [{:flags, [:up, :running]}, {:addr, {192, 168, 0, 1}}]}]
      {:ok, ifs}
    end
  end

  defmodule IfDiscovery.MockMulti do
    @behaviour ExICE.Priv.IfDiscovery

    @impl true
    def getifaddrs() do
      ifs = [
        {~c"mockif1", [{:flags, [:up, :running]}, {:addr, {192, 168, 0, 1}}]},
        {~c"mockif2", [{:flags, [:up, :running]}, {:addr, {192, 168, 0, 2}}]}
      ]

      {:ok, ifs}
    end
  end

  defmodule IfDiscovery.IPV6.Mock do
    @behaviour ExICE.Priv.IfDiscovery

    @impl true
    def getifaddrs() do
      ifs = [{~c"mockif", [{:flags, [:up, :running]}, {:addr, {64_512, 0, 0, 0, 0, 0, 0, 1}}]}]
      {:ok, ifs}
    end
  end

  defmodule Candidate.Mock do
    @moduledoc false
    @behaviour ExICE.Priv.Candidate

    alias ExICE.Priv.CandidateBase

    @type t() :: %__MODULE__{base: CandidateBase.t()}

    @enforce_keys [:base]
    defstruct @enforce_keys

    @impl true
    def new(config) do
      %__MODULE__{base: CandidateBase.new(:host, config)}
    end

    @impl true
    def marshal(cand), do: CandidateBase.marshal(cand.base)

    @impl true
    def family(cand), do: CandidateBase.family(cand.base)

    @impl true
    def tcp_type(cand), do: CandidateBase.tcp_type(cand.base)

    @impl true
    def to_candidate(cand), do: CandidateBase.to_candidate(cand.base)

    @impl true
    def send_data(cand, _dst_ip, _dst_port, _data) do
      {:error, :invalid_data, cand}
    end
  end

  @remote_cand ExICE.Candidate.new(:host, address: {192, 168, 0, 2}, port: 8445, priority: 123)
  @remote_cand2 ExICE.Candidate.new(:host, address: {192, 168, 0, 3}, port: 8445, priority: 122)

  describe "unmarshal_remote_candidate/1" do
    test "with correct candidate" do
      cand = "1 1 UDP 1686052863 127.0.0.1 57940 typ srflx raddr 0.0.0.0 rport 0"
      assert {:ok, %ExICE.Candidate{}} = ICEAgent.unmarshal_remote_candidate(cand)
    end

    test "with invalid candidate" do
      assert {:error, _reason} = ICEAgent.unmarshal_remote_candidate("some invalid cand string")
    end

    test "with invalid address" do
      cand = "1 1 UDP 1686052863 someincalidmdnsadddress 57940 typ srflx raddr 0.0.0.0 rport 0"
      assert {:error, _reason} = ICEAgent.unmarshal_remote_candidate(cand)
    end

    test "with MDNS resolver not started" do
      # this test checks what happens when MDNS resolver has not been started due to too old Erlang version

      # stop MDNS resolver
      pid = Process.whereis(ExICE.Priv.MDNS.Resolver)
      assert :ok == GenServer.stop(pid)
      assert nil == Process.whereis(ExICE.Priv.MDNS.Resolver)

      # try to resolve some address
      cand = "1 1 UDP 1686052863 example.local 57940 typ srflx raddr 0.0.0.0 rport 0"

      assert {:error, {:resolve_address, :mdns_resolver_not_alive}} =
               ICEAgent.unmarshal_remote_candidate(cand)
    end
  end

  describe "add_remote_candidate/2" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
        |> ICEAgent.gather_candidates()

      %{ice_agent: ice_agent}
    end

    test "with correct remote candidate", %{ice_agent: ice_agent} do
      # assert there are no remote candidates and no pairs
      assert %{} == ice_agent.remote_cands
      assert %{} == ice_agent.checklist

      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)

      assert [%ExICE.Candidate{} = r_cand] = Map.values(ice_agent.remote_cands)
      # override id for the purpose of comparison
      r_cand = %ExICE.Candidate{r_cand | id: @remote_cand.id}
      assert r_cand == @remote_cand

      # assert that a new pair has been created
      assert [%CandidatePair{} = cand_pair] = Map.values(ice_agent.checklist)
      assert cand_pair.remote_cand_id == r_cand.id
    end

    test "with duplicated prflx candidate", %{ice_agent: ice_agent} do
      # Try to add a remote host candidate that has already been discovered as prflx candidate.
      # This should result in updating candidate's type and priority and pair's priority.
      # Also, selected_pair_id should change.
      assert %{} == ice_agent.remote_cands
      assert %{} == ice_agent.checklist

      # prepare candiadtes
      remote_cand1 =
        ExICE.Candidate.new(:host, address: {192, 168, 0, 2}, port: 8445, priority: 123)

      remote_cand2 =
        ExICE.Candidate.new(:host, address: {192, 168, 0, 3}, port: 8445, priority: 122)

      [socket] = ice_agent.sockets

      # discover prflx candidate
      req =
        binding_request(
          ice_agent.role,
          ice_agent.tiebreaker,
          ice_agent.remote_ufrag,
          ice_agent.local_ufrag,
          ice_agent.local_pwd,
          priority: 120
        )

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand1.address, remote_cand1.port, req)

      assert [prflx_cand] = Map.values(ice_agent.remote_cands)
      assert [prflx_pair] = Map.values(ice_agent.checklist)
      assert prflx_cand.type == :prflx
      prflx_pair = %{prflx_pair | state: :succeeded, valid?: true}
      ice_agent = put_in(ice_agent.checklist[prflx_pair.id], prflx_pair)

      # add another remote candidate that will result in higher pair priority
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, remote_cand2)

      host_pair =
        Enum.find(Map.values(ice_agent.checklist), fn pair ->
          pair.remote_cand_id == remote_cand2.id
        end)

      assert host_pair.priority > prflx_pair.priority
      host_pair = %{host_pair | state: :succeeded, valid?: true}
      ice_agent = put_in(ice_agent.checklist[host_pair.id], host_pair)
      ice_agent = %{ice_agent | selected_pair_id: host_pair.id}

      # try to add host candidate that is the same as prflx candidate
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, remote_cand1)

      host_pair2 =
        Enum.find(Map.values(ice_agent.checklist), fn pair ->
          pair.remote_cand_id == prflx_cand.id
        end)

      # assert that prflx candidate change its type and priority, and the relevant pair
      # also changed its priority and became a new selected pair
      host_cand =
        Enum.find(Map.values(ice_agent.remote_cands), fn cand ->
          cand.id == prflx_cand.id
        end)

      assert host_cand.type == :host
      assert host_cand.priority > prflx_cand.priority
      assert host_pair2.priority > prflx_pair.priority
      assert host_pair2.priority > host_pair.priority
      assert ice_agent.selected_pair_id == host_pair2.id
    end

    test "with duplicated remote candidate", %{ice_agent: ice_agent} do
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)

      # assert there is only one remote candidate and one pair
      assert [%ExICE.Candidate{}] = Map.values(ice_agent.remote_cands)
      assert [%CandidatePair{}] = Map.values(ice_agent.checklist)
    end

    test "without remote credentials", %{ice_agent: ice_agent} do
      ice_agent = %{ice_agent | remote_ufrag: nil, remote_pwd: nil}
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)
      assert %{} == ice_agent.remote_cands
    end

    test "without role", %{ice_agent: ice_agent} do
      ice_agent = %{ice_agent | role: nil}
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)
      assert %{} == ice_agent.remote_cands
    end

    test "after setting end-of-candidates", %{ice_agent: ice_agent} do
      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)
      assert %{} == ice_agent.remote_cands
    end
  end

  test "set_role/2" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: nil,
        if_discovery_module: IfDiscovery.MockSingle,
        transport_module: Transport.Mock
      )
      |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")

    ice_agent = ICEAgent.set_role(ice_agent, :controlling)
    assert ice_agent.role == :controlling

    # role shouldn't change as we don't allow for changing the role once it has been initialized
    ice_agent = ICEAgent.set_role(ice_agent, :controlled)
    assert ice_agent.role == :controlling

    # assert that timer has not been fired as there is no work to do
    refute_receive :ta_timeout
  end

  describe "gather_candidates/1" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")

      %{ice_agent: ice_agent}
    end

    test "when there already are remote candidates", %{ice_agent: ice_agent} do
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)

      # assert that there are no pairs and no local cands
      assert [] == Map.values(ice_agent.checklist)
      assert [] == Map.values(ice_agent.local_cands)

      # gather candidates
      ice_agent = ICEAgent.gather_candidates(ice_agent)
      [host_cand] = Map.values(ice_agent.local_cands)

      # assert that a new pair has been created
      assert [%CandidatePair{} = cand_pair] = Map.values(ice_agent.checklist)
      assert cand_pair.local_cand_id == host_cand.base.id
    end

    test "without role", %{ice_agent: ice_agent} do
      ice_agent = %{ice_agent | role: nil}
      ice_agent = ICEAgent.gather_candidates(ice_agent)
      assert %{} == ice_agent.local_cands
    end
  end

  test "handle_udp/5" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        if_discovery_module: IfDiscovery.MockSingle,
        transport_module: Transport.Mock
      )
      |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    # mark candidate/pair as closed/failed
    [cand] = Map.values(ice_agent.local_cands)
    cand = put_in(cand.base.closed?, true)
    ice_agent = put_in(ice_agent.local_cands[cand.base.id], cand)

    [pair] = Map.values(ice_agent.checklist)
    pair = %{pair | state: :failed, valid?: false}
    ice_agent = put_in(ice_agent.checklist[pair.id], pair)

    # try to feed data on closed candidate, it should be ignored
    [socket] = ice_agent.sockets
    # make sure agent is not in the state failed before feeding data
    assert ice_agent.state != :failed

    # stun message
    req =
      binding_request(
        ice_agent.role,
        ice_agent.tiebreaker,
        "remoteufrag",
        ice_agent.local_ufrag,
        ice_agent.local_pwd
      )

    new_ice_agent =
      ICEAgent.handle_udp(
        ice_agent,
        socket,
        @remote_cand.address,
        @remote_cand.port,
        req
      )

    assert new_ice_agent == ice_agent

    # custom data
    new_ice_agent =
      ICEAgent.handle_udp(
        ice_agent,
        socket,
        @remote_cand.address,
        @remote_cand.port,
        "some binary"
      )

    assert new_ice_agent == ice_agent
  end

  test "get_stats/1 links the selected pair to stable candidate IDs" do
    %{ice_agent: agent} = controlling_agent_in_completed(aggressive_nomination: false)
    selected = selected_pair(agent)

    stats = ICEAgent.get_stats(agent)
    assert [pair] = stats.candidate_pairs
    assert [local] = stats.local_candidates
    assert [remote] = stats.remote_candidates
    assert local.id == pair.local_cand_id
    assert remote.id == pair.remote_cand_id
    assert stats.selected_candidate_pair_id == selected.id
    assert pair.id == stats.selected_candidate_pair_id
    assert ICEAgent.get_stats(agent).local_candidates == [local]

    assert ICEAgent.get_stats(ICEAgent.restart(agent)).selected_candidate_pair_id == nil
  end

  test "close/1" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        if_discovery_module: IfDiscovery.MockSingle,
        transport_module: Transport.Mock
      )
      |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    assert_receive {:ex_ice, _pid, {:gathering_state_change, :complete}}

    ice_agent = ICEAgent.close(ice_agent)

    assert ice_agent.state == :closed
    assert ice_agent.gathering_state == :complete
    assert [%{state: :failed, valid?: false} = pair] = Map.values(ice_agent.checklist)
    assert [%{base: %{closed?: true}}] = Map.values(ice_agent.local_cands)
    # make sure that sockets and remote cands were not cleared
    assert [_remote_cand] = Map.values(ice_agent.remote_cands)
    assert [socket] = ice_agent.sockets

    # check stats
    stats = ICEAgent.get_stats(ice_agent)
    assert stats.local_candidates != []
    assert stats.remote_candidates != []
    assert stats.candidate_pairs != []
    assert stats.state == :closed

    refute_received {:ex_ice, _pid, {:connection_state_change, :closed}}
    refute_received {:ex_ice, _pid, {:gathering_state_change, :complete}}

    # assert these functions are ignored
    assert ice_agent == ICEAgent.set_role(ice_agent, :controlled)
    assert ice_agent == ICEAgent.set_remote_credentials(ice_agent, "remoteufrag2", "remotepwd2")
    assert ice_agent == ICEAgent.gather_candidates(ice_agent)
    assert ice_agent == ICEAgent.add_remote_candidate(ice_agent, @remote_cand2)
    assert ice_agent == ICEAgent.end_of_candidates(ice_agent)
    assert ice_agent == ICEAgent.send_data(ice_agent, <<0, 1, 2>>)
    assert ice_agent == ICEAgent.restart(ice_agent)
    assert ice_agent == ICEAgent.handle_ta_timeout(ice_agent)
    # only eoc_timer should change to nil
    assert %{ice_agent | eoc_timer: nil} == ICEAgent.handle_eoc_timeout(ice_agent)
    assert ice_agent == ICEAgent.handle_pair_timeout(ice_agent)
    assert ice_agent == ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)

    assert ice_agent ==
             ICEAgent.handle_udp(
               ice_agent,
               socket,
               @remote_cand.address,
               @remote_cand.port,
               "some data"
             )
  end

  test "doesn't add pairs with srflx local candidate to the checklist" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        transport_module: Transport.Mock,
        if_discovery_module: IfDiscovery.MockSingle
      )
      |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
      |> ICEAgent.gather_candidates()

    [socket] = ice_agent.sockets
    [host_cand] = Map.values(ice_agent.local_cands)

    srflx_cand =
      ExICE.Priv.Candidate.Srflx.new(
        address: {192, 168, 0, 2},
        port: 1234,
        base_address: host_cand.base.base_address,
        base_port: host_cand.base.base_port,
        priority: host_cand.base.priority - 1,
        transport_module: ice_agent.transport_module,
        socket: socket
      )

    local_cands = %{host_cand.base.id => host_cand, srflx_cand.base.id => srflx_cand}
    ice_agent = %{ice_agent | local_cands: local_cands}

    ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)

    # assert there is only one pair with host local candidate
    assert [pair] = Map.values(ice_agent.checklist)
    assert pair.local_cand_id == host_cand.base.id
  end

  test "forwards data received on a faild pair and re-schedules" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        transport_module: Transport.Mock,
        if_discovery_module: IfDiscovery.MockSingle
      )
      |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    [socket] = ice_agent.sockets

    # mark pair as failed
    [pair] = Map.values(ice_agent.checklist)
    ice_agent = put_in(ice_agent.checklist[pair.id], %{pair | state: :failed, valid?: false})

    # clear ta_timer, ignore outgoing binding request that has been generated
    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    assert ice_agent.ta_timer == nil

    # feed some data
    ice_agent =
      ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, "some data")

    # assert that data has been passed
    assert_receive {:ex_ice, _pid, {:data, "some data"}}

    # assert that pair is re-scheduled
    assert [pair] = Map.values(ice_agent.checklist)
    assert pair.state == :waiting
    assert ice_agent.ta_timer != nil
  end

  describe "re-schedules failed pair on incoming binding request" do
    test "with controlling ice agent" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      test_rescheduling(ice_agent, @remote_cand)
    end

    test "with controlled ice agent" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlled,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      test_rescheduling(ice_agent, @remote_cand)
    end

    defp test_rescheduling(ice_agent, remote_cand) do
      [socket] = ice_agent.sockets

      # make sure we won't overflow when modifying tiebreakers later on
      ice_agent = %{ice_agent | tiebreaker: 100}

      # mark pair as failed
      [pair] = Map.values(ice_agent.checklist)
      ice_agent = put_in(ice_agent.checklist[pair.id], %{pair | state: :failed, valid?: false})
      # clear ta_timer, ignore outgoing binding request that has been generated
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert ice_agent.ta_timer == nil

      # feed incoming binding request
      ice_attrs =
        if ice_agent.role == :controlled do
          [%ICEControlling{tiebreaker: ice_agent.tiebreaker + 1}, %UseCandidate{}]
        else
          [%ICEControlled{tiebreaker: ice_agent.tiebreaker - 1}]
        end

      attrs =
        [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234}
        ] ++ ice_attrs

      request =
        Message.new(%Type{class: :request, method: :binding}, attrs)
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, raw_request)

      # assert that pair is re-scheduled
      assert [pair] = Map.values(ice_agent.checklist)
      assert pair.state == :waiting
      assert ice_agent.ta_timer != nil
    end
  end

  describe "keepalive" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      %{ice_agent: ice_agent}
    end

    test "timeout on connected pair", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)
      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)

      assert packet = Transport.Mock.recv(socket)
      assert {:ok, msg} = ExSTUN.Message.decode(packet)
      assert msg.type == %ExSTUN.Message.Type{class: :request, method: :binding}

      # assert there are required attributes
      username = "#{ice_agent.remote_ufrag}:#{ice_agent.local_ufrag}"
      assert length(msg.attributes) == 5

      assert {:ok, %Username{value: ^username}} = ExSTUN.Message.get_attribute(msg, Username)
      assert {:ok, %ICEControlling{}} = ExSTUN.Message.get_attribute(msg, ICEControlling)
      assert {:ok, %Priority{}} = ExSTUN.Message.get_attribute(msg, Priority)

      # authenticate and check fingerprint
      assert :ok == ExSTUN.Message.check_fingerprint(msg)
      assert :ok == ExSTUN.Message.authenticate(msg, ice_agent.remote_pwd)

      # check stats
      new_pair = Map.fetch!(ice_agent.checklist, pair.id)
      assert new_pair.requests_sent == pair.requests_sent + 1
      assert new_pair.responses_received == pair.responses_received
    end

    test "reschedules with a jittered keepalive interval" do
      ice_agent =
        [disconnected_timeout: 2_000, failed_timeout: 10_000, keepalive_interval: 1_000]
        |> new_ice_agent()
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)
        |> connect()

      [pair] = Map.values(ice_agent.checklist)
      assert_keepalive_timer(pair, 1_000)

      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      [pair] = Map.values(ice_agent.checklist)
      assert_keepalive_timer(pair, 1_000)
    end

    defp assert_keepalive_timer(pair, interval) do
      remaining = Process.read_timer(pair.keepalive_timer)
      assert is_integer(remaining)
      assert remaining >= interval * 0.8 - 10
      assert remaining <= interval * 1.2
    end

    test "timeout on unconnected pair", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)
      ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)

      assert nil == Transport.Mock.recv(socket)

      # check stats
      new_pair = Map.fetch!(ice_agent.checklist, pair.id)
      assert new_pair.requests_sent == pair.requests_sent
      assert new_pair.responses_received == pair.responses_received
    end

    test "success response", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [pair] = Map.values(ice_agent.checklist)

      # trigger keepalive request
      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      # create a response
      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      # wait so that we can observe a change in last_seen later on
      Process.sleep(1)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.last_seen > pair.last_seen
      assert new_pair.last_consent > pair.last_consent
      assert new_pair.responses_received == pair.responses_received + 1
    end

    test "invalid success response", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [pair] = Map.values(ice_agent.checklist)

      # trigger keepalive request
      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      # create a response using wrong password
      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.local_pwd
        )

      # wait so there will be a change in last_seen if something went wrong
      Process.sleep(1)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.last_seen == pair.last_seen
      assert new_pair.last_consent == pair.last_consent
      assert new_pair.responses_received == pair.responses_received + 1
    end

    test "non-symmetric success response", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [pair] = Map.values(ice_agent.checklist)

      # trigger keepalive request
      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      # wait so there will be a change in last_seen if something went wrong
      Process.sleep(1)

      # modify port so that addresses are non-symmetic
      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port + 1, resp)

      [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.last_seen == pair.last_seen
      assert new_pair.last_consent == pair.last_consent
      assert new_pair.responses_received == pair.responses_received

      assert new_pair.non_symmetric_responses_received ==
               pair.non_symmetric_responses_received + 1
    end

    test "error response", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [pair] = Map.values(ice_agent.checklist)

      # trigger keepalive request
      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      resp =
        Message.new(req.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 400}
        ])
        |> Message.encode()

      # wait so there will be a change in last_seen if something went wrong
      Process.sleep(1)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.last_seen == pair.last_seen
      assert new_pair.last_consent == pair.last_consent
      assert new_pair.responses_received == pair.responses_received + 1
    end

    test "success response for pruned pair", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      {_, ice_agent} = pop_in(ice_agent.checklist[pair.id])
      assert ice_agent.checklist == %{}

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      assert ice_agent.checklist == %{}
      assert ice_agent.keepalives == %{}
    end

    test "error response for pruned pair", %{ice_agent: ice_agent} do
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      resp =
        Message.new(req.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 400}
        ])
        |> Message.encode()

      {_, ice_agent} = pop_in(ice_agent.checklist[pair.id])
      assert ice_agent.checklist == %{}

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      assert ice_agent.checklist == %{}
      assert ice_agent.keepalives == %{}
    end
  end

  describe "incoming binding request" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )

      ice_agent = ICEAgent.gather_candidates(ice_agent)

      %{ice_agent: ice_agent, remote_cand: @remote_cand}
    end

    test "with correct attributes", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert packet = Transport.Mock.recv(socket)
      assert {:ok, msg} = ExSTUN.Message.decode(packet)
      assert msg.type == %ExSTUN.Message.Type{class: :success_response, method: :binding}
      assert msg.transaction_id == request.transaction_id
      assert length(msg.attributes) == 3

      assert {:ok, %XORMappedAddress{address: {192, 168, 0, 2}, port: 8445}} =
               ExSTUN.Message.get_attribute(msg, XORMappedAddress)

      assert :ok == ExSTUN.Message.check_fingerprint(msg)
      assert :ok == ExSTUN.Message.authenticate(msg, ice_agent.local_pwd)
    end

    test "with use candidate", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234},
          %UseCandidate{}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_bad_request_error_response(socket, request)
    end

    test "with role conflict", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      binding_request = fn tiebreaker ->
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlling{tiebreaker: tiebreaker},
          %UseCandidate{}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()
      end

      # feed binding request with higher tiebreaker
      request = binding_request.(ice_agent.tiebreaker + 1)
      raw_request = Message.encode(request)

      new_ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      # agent should switch its role and send success response
      assert new_ice_agent.role == :controlled
      assert new_ice_agent.tiebreaker == ice_agent.tiebreaker
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, msg} = ExSTUN.Message.decode(packet)
      assert msg.type == %ExSTUN.Message.Type{class: :success_response, method: :binding}

      # feed binding request with smaller tiebreaker
      request = binding_request.(ice_agent.tiebreaker - 1)
      raw_request = Message.encode(request)

      new_ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      # agent shouldn't switch its role and should send 487 error response
      assert new_ice_agent.role == :controlling
      assert new_ice_agent.tiebreaker == ice_agent.tiebreaker
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, msg} = ExSTUN.Message.decode(packet)
      assert msg.type == %ExSTUN.Message.Type{class: :error_response, method: :binding}
      assert {:ok, %ErrorCode{code: 487, reason: ""}} = Message.get_attribute(msg, ErrorCode)
    end

    test "without username", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_bad_request_error_response(socket, request)
    end

    test "without message-integrity", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_bad_request_error_response(socket, request)
    end

    test "without fingerprint", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_silently_discarded(socket)
    end

    test "without role", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_bad_request_error_response(socket, request)
    end

    test "without priority", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_bad_request_error_response(socket, request)
    end

    test "with non-matching username", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag <> "1"}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_unauthenticated_error_response(socket, request)
      assert ICEAgent.get_stats(ice_agent).unmatched_requests == 1
    end

    test "with non-matching fingerprint", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()
        |> Message.encode()

      # modify last byte to make fingerprint incorrect
      <<start::binary-size(byte_size(^request) - 1), last_byte>> = request
      request = <<start::binary, last_byte + 1>>

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          request
        )

      assert_silently_discarded(socket)
    end

    test "with non-matching message integrity", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd <> "1")
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      _ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      assert_unauthenticated_error_response(socket, request)
    end

    test "before setting remote candidates", %{
      ice_agent: ice_agent,
      remote_cand: remote_cand
    } do
      # 1. Receive binding request from the remote side
      # 2. This will create prflx candidate, pair it with our local candidates
      # 3. Timer should not be started as we don't have remote credentials
      # 4. Set remote credentials
      # 5. Timer should be started as we have conn checks to execute and we also have remote credentials
      [socket] = ice_agent.sockets

      request =
        Message.new(%Type{class: :request, method: :binding}, [
          %Username{value: "#{ice_agent.local_ufrag}:someufrag"},
          %Priority{priority: 1234},
          %ICEControlled{tiebreaker: 1234}
        ])
        |> Message.with_integrity(ice_agent.local_pwd)
        |> Message.with_fingerprint()

      raw_request = Message.encode(request)

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          raw_request
        )

      # flush the response
      Transport.Mock.recv(socket)

      # assert timer was not started
      refute_receive :ta_timeout

      # make sure that even if timer was started, handle_ta_timeout wouldn't try to send conn check
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil == Transport.Mock.recv(socket)

      # set remote credentials and assert timer was started
      ice_agent = ICEAgent.set_remote_credentials(ice_agent, "remote_ufrag", "remote_pwd")
      assert_receive :ta_timeout

      # handle timer without errors
      ICEAgent.handle_ta_timeout(ice_agent)
    end

    defp assert_bad_request_error_response(socket, request) do
      assert packet = Transport.Mock.recv(socket)
      assert is_binary(packet)
      assert {:ok, msg} = ExSTUN.Message.decode(packet)
      assert msg.type == %ExSTUN.Message.Type{class: :error_response, method: :binding}
      assert msg.transaction_id == request.transaction_id
      assert length(msg.attributes) == 2

      assert {:ok, %ErrorCode{code: 400, reason: ""}} =
               ExSTUN.Message.get_attribute(msg, ErrorCode)

      assert :ok == ExSTUN.Message.check_fingerprint(msg)
    end

    defp assert_unauthenticated_error_response(socket, request) do
      assert packet = Transport.Mock.recv(socket)
      assert is_binary(packet)
      assert {:ok, msg} = ExSTUN.Message.decode(packet)
      assert msg.type == %ExSTUN.Message.Type{class: :error_response, method: :binding}
      assert msg.transaction_id == request.transaction_id
      assert length(msg.attributes) == 2

      assert {:ok, %ErrorCode{code: 401, reason: ""}} =
               ExSTUN.Message.get_attribute(msg, ErrorCode)

      assert :ok == ExSTUN.Message.check_fingerprint(msg)
    end

    defp assert_silently_discarded(socket) do
      assert nil == Transport.Mock.recv(socket)
    end
  end

  describe "incoming binding indication (keepalive)" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      %{ice_agent: ice_agent}
    end

    test "on succeeded pair", %{ice_agent: ice_agent} do
      [remote_cand] = Map.values(ice_agent.remote_cands)

      # make ice_agent connected
      ice_agent = connect(ice_agent)

      [socket] = ice_agent.sockets
      [pair_before] = Map.values(ice_agent.checklist)

      # wait so that we can observe a change in last_seen later on
      Process.sleep(1)

      # receive binding indication
      msg = binding_indication()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, msg)

      # assert that last_seen of the pair has changed
      [pair_after] = Map.values(ice_agent.checklist)

      assert pair_after.last_seen > pair_before.last_seen
      assert pair_after.last_consent == pair_before.last_consent
    end

    test "on failed pair", %{ice_agent: ice_agent} do
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [socket] = ice_agent.sockets

      # mark pair as failed
      [pair_before] = Map.values(ice_agent.checklist)
      pair_before = %{pair_before | state: :failed, valid?: false}
      ice_agent = put_in(ice_agent.checklist[pair_before.id], pair_before)

      # wait so that there is a change in last_seen in case of
      # incorrect behaviour
      Process.sleep(1)

      # receive binding indication
      msg = binding_indication()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, msg)

      # assert that nothing has changed
      [pair_after] = Map.values(ice_agent.checklist)
      assert pair_after.state == :failed
      assert pair_after.valid? == false
      assert pair_after.last_seen == pair_before.last_seen
    end

    test "on a pair that hasn't been checked yet", %{ice_agent: ice_agent} do
      [remote_cand] = Map.values(ice_agent.remote_cands)
      [socket] = ice_agent.sockets

      [pair_before] = Map.values(ice_agent.checklist)
      assert pair_before.last_seen == nil

      Process.sleep(1)

      # receive binding indication
      msg = binding_indication()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, msg)

      # assert last_seen has been set
      [pair_after] = Map.values(ice_agent.checklist)
      assert pair_after.last_seen != nil
    end
  end

  @conn_check_byte_size 92
  @conn_check_with_nomination_byte_size 96

  describe "connectivity check" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          aggressive_nomination: false,
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      %{ice_agent: ice_agent, remote_cand: @remote_cand}
    end

    test "get_stats/1 links an in-progress pair to both candidates before nomination", %{
      ice_agent: ice_agent
    } do
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      stats = ICEAgent.get_stats(ice_agent)

      assert stats.selected_candidate_pair_id == nil
      assert [%{state: :in_progress, nominated?: false} = pair] = stats.candidate_pairs
      assert [local] = stats.local_candidates
      assert [remote] = stats.remote_candidates
      assert pair.local_cand_id == local.id
      assert pair.remote_cand_id == remote.id
    end

    test "request", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      [pair] = Map.values(ice_agent.checklist)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      assert packet = Transport.Mock.recv(socket)
      assert is_binary(packet)
      assert {:ok, req} = ExSTUN.Message.decode(packet)
      assert :ok == ExSTUN.Message.check_fingerprint(req)
      assert :ok == ExSTUN.Message.authenticate(req, ice_agent.remote_pwd)

      assert length(req.attributes) == 5

      assert {:ok, %Username{value: "#{ice_agent.remote_ufrag}:#{ice_agent.local_ufrag}"}} ==
               ExSTUN.Message.get_attribute(req, Username)

      assert {:ok, %ICEControlling{}} = ExSTUN.Message.get_attribute(req, ICEControlling)
      assert {:ok, %Priority{}} = ExSTUN.Message.get_attribute(req, Priority)

      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :in_progress
      assert new_pair.requests_sent == pair.requests_sent + 1
    end

    test "success response", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          resp
        )

      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :succeeded
      assert new_pair.responses_received == pair.responses_received + 1
      assert new_pair.last_consent != nil
      assert ice_agent.state == :connected
    end

    test "success response with non-matching message integrity", %{
      ice_agent: ice_agent,
      remote_cand: remote_cand
    } do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      <<first_byte, rest::binary>> = ice_agent.remote_pwd
      invalid_remote_pwd = <<first_byte + 1, rest::binary>>

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          invalid_remote_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          resp
        )

      # Unauthenticated response is ignored as it was never received.
      # Hence, no impact on pair's state but we count it in the stats
      # to be able to observe that something is received.
      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :in_progress
      assert new_pair.responses_received == pair.responses_received + 1
      assert new_pair.last_consent == nil
    end

    test "success response with the xor address of a local candidate with a different socket." do
      # 1. L sends a binding request using the {LC1, RC1} pair.
      # 2. L receives a binding response with an XOR address LC2, which utilizes a different socket.
      # 3. L selects the {LC1, RC2} pair as the discovered pair.

      # Setup ice_agent to have two local candidates
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          aggressive_nomination: false,
          role: :controlling,
          if_discovery_module: IfDiscovery.MockMulti,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      # send connectivity check
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      # find candidate pair on which connectivity check was sent
      [{_pair_id, pair}] =
        Enum.filter(ice_agent.checklist, fn {_pair_id, pair} -> pair.state == :in_progress end)

      local_cand = Map.fetch!(ice_agent.local_cands, pair.local_cand_id)
      req = read_binding_request(local_cand.base.socket, ice_agent.remote_pwd)

      # create a response that includes the address of the second local candidate and its corresponding socket
      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          Enum.find(ice_agent.sockets, &(&1 != local_cand.base.socket)),
          ice_agent.remote_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          local_cand.base.socket,
          @remote_cand.address,
          @remote_cand.port,
          resp
        )

      assert [pair_1, pair_2] =
               ice_agent.checklist
               |> Map.values()
               |> Enum.sort(&(&1.priority > &2.priority))

      # verify that because these two paris use local candidates with different sockets,
      # they are not linked together via succeeded/discovered pair ids
      assert pair_1.state == :succeeded
      assert pair_1.id == pair_1.succeeded_pair_id
      assert pair_1.succeeded_pair_id == pair_1.discovered_pair_id

      assert pair_2.state == :waiting
      assert pair_2.succeeded_pair_id == nil
      assert pair_2.discovered_pair_id == nil
    end

    test "bad request error response", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        Message.new(req.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 400}
        ])
        |> Message.with_fingerprint()
        |> Message.encode()

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          resp
        )

      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :failed
      assert new_pair.responses_received == pair.responses_received + 1
    end

    test "role conflict error response" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      [socket] = ice_agent.sockets

      # trigger check
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      [pair1] = Map.values(ice_agent.checklist)
      req1 = read_binding_request(socket, ice_agent.remote_pwd)

      # Add the second candidate and trigger another check.
      # We add candidate after generating the first check to be sure
      # it is related to @remote_cand2.
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand2)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      [pair2] = Map.values(ice_agent.checklist) |> Enum.reject(&(&1.id == pair1.id))
      req2 = read_binding_request(socket, ice_agent.remote_pwd)

      # reply to the first check with role conflict error response
      resp =
        Message.new(req1.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 487}
        ])
        |> Message.with_integrity(ice_agent.remote_pwd)
        |> Message.with_fingerprint()
        |> Message.encode()

      new_ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          @remote_cand.address,
          @remote_cand.port,
          resp
        )

      # assert that the agent changed its role and tiebreaker
      assert new_ice_agent.role != ice_agent.role
      assert new_ice_agent.tiebreaker != ice_agent.tiebreaker
      assert Map.fetch!(new_ice_agent.checklist, pair1.id).state == :waiting

      # reply to the second check with role conflict error response
      resp =
        Message.new(req2.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 487}
        ])
        |> Message.with_integrity(new_ice_agent.remote_pwd)
        |> Message.with_fingerprint()
        |> Message.encode()

      new_ice_agent2 =
        ICEAgent.handle_udp(
          new_ice_agent,
          socket,
          @remote_cand2.address,
          @remote_cand2.port,
          resp
        )

      # assert that agent didn't switch its role and tiebreaker
      assert new_ice_agent2.role == new_ice_agent.role
      assert new_ice_agent2.tiebreaker == new_ice_agent.tiebreaker
      assert Map.fetch!(new_ice_agent2.checklist, pair2.id).state == :waiting
    end

    test "unauthenticated error response", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        Message.new(req.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 401}
        ])
        |> Message.with_fingerprint()
        |> Message.encode()

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          remote_cand.address,
          remote_cand.port,
          resp
        )

      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :failed
      assert new_pair.responses_received == pair.responses_received + 1
    end

    test "response from non-symmetric address", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      {a, b, c, d} = remote_cand.address

      ice_agent =
        ICEAgent.handle_udp(
          ice_agent,
          socket,
          {a, b, c, d + 1},
          remote_cand.port + 1,
          resp
        )

      assert [%CandidatePair{state: :failed, valid?: false}] = Map.values(ice_agent.checklist)
      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :failed
      assert new_pair.responses_received == pair.responses_received
      assert new_pair.last_consent == nil

      assert new_pair.non_symmetric_responses_received ==
               pair.non_symmetric_responses_received + 1
    end

    test "concluding", %{ice_agent: ice_agent, remote_cand: remote_cand} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      assert ice_agent.state == :connected

      # assert that setting end-of-candidates triggers nomination check and concludes ICE
      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      assert ice_agent.state == :connected
      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, resp)

      assert ice_agent.state == :completed
    end

    test "failure on send" do
      # 1. replace candidate with the mock one that always fails to send data
      # 2. assert that after unsuccessful conn check sending, ice_agent moves conn pair to the failed state

      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)
        |> ICEAgent.end_of_candidates()

      assert ice_agent.gathering_state == :complete

      # replace candidate with the mock one
      [local_cand] = Map.values(ice_agent.local_cands)
      mock_cand = %Candidate.Mock{base: local_cand.base}
      ice_agent = %{ice_agent | local_cands: %{mock_cand.base.id => mock_cand}}

      # try to send conn check
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      # assert that the candidate pair has moved to a failed state
      # and that the state was updated after the packet was discarded
      assert [
               %{
                 state: :failed,
                 valid?: false,
                 packets_discarded_on_send: 1,
                 bytes_discarded_on_send: @conn_check_byte_size
               }
             ] = Map.values(ice_agent.checklist)

      assert ice_agent.state == :failed
    end

    test "failure on send, when nominating" do
      # 1. make ice agent connected
      # 2. replace candidate with the mock one that always fails to send data
      # 3. assert that after unsuccessful nomination sending, ice_agent moves conn pair to the failed state

      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      assert ice_agent.gathering_state == :complete

      # make ice_agent connected
      ice_agent = connect(ice_agent)

      # replace candidate with the mock one
      [local_cand] = Map.values(ice_agent.local_cands)
      mock_cand = %Candidate.Mock{base: local_cand.base}
      ice_agent = %{ice_agent | local_cands: %{mock_cand.base.id => mock_cand}}

      # trigger pair nomination
      ice_agent = ICEAgent.end_of_candidates(ice_agent)

      # assert that the candidate pair has moved to a failed state
      # and that the state was updated after the packet was discarded
      assert [
               %{
                 state: :failed,
                 valid?: false,
                 packets_discarded_on_send: 1,
                 bytes_discarded_on_send: @conn_check_with_nomination_byte_size
               }
             ] = Map.values(ice_agent.checklist)

      assert ice_agent.state == :failed
    end
  end

  describe "connectivity check with aggressive nomination" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          aggressive_nomination: true,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()

      %{ice_agent: ice_agent}
    end

    test "request", %{ice_agent: ice_agent} do
      rcand1 = ExICE.Candidate.new(:srflx, address: {192, 168, 0, 2}, port: 8445, priority: 123)
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, rcand1)

      [socket] = ice_agent.sockets

      [pair] = Map.values(ice_agent.checklist)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      assert packet = Transport.Mock.recv(socket)
      assert is_binary(packet)
      assert {:ok, req} = ExSTUN.Message.decode(packet)
      assert :ok == ExSTUN.Message.check_fingerprint(req)
      assert :ok == ExSTUN.Message.authenticate(req, ice_agent.remote_pwd)

      assert length(req.attributes) == 6

      assert {:ok, %Username{value: "#{ice_agent.remote_ufrag}:#{ice_agent.local_ufrag}"}} ==
               ExSTUN.Message.get_attribute(req, Username)

      assert {:ok, %ICEControlling{}} = ExSTUN.Message.get_attribute(req, ICEControlling)
      assert {:ok, %Priority{}} = ExSTUN.Message.get_attribute(req, Priority)
      assert {:ok, %UseCandidate{}} = ExSTUN.Message.get_attribute(req, UseCandidate)

      assert [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.state == :in_progress
      assert new_pair.requests_sent == pair.requests_sent + 1
    end

    test "success response", %{ice_agent: ice_agent} do
      rcand1 = ExICE.Candidate.new(:srflx, address: {192, 168, 0, 2}, port: 8445, priority: 122)
      rcand2 = ExICE.Candidate.new(:host, address: {192, 168, 0, 3}, port: 8445, priority: 123)

      ice_agent = ICEAgent.add_remote_candidate(ice_agent, rcand1)

      [socket] = ice_agent.sockets

      # execute cc on srflx cand
      [srflx_pair] = Map.values(ice_agent.checklist)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, rcand1.address, rcand1.port, resp)

      # make sure that ICE has not moved to the completed state
      assert ice_agent.state == :connected
      assert [new_srflx_pair] = Map.values(ice_agent.checklist)
      assert new_srflx_pair.state == :succeeded
      assert new_srflx_pair.nominated? == true
      assert new_srflx_pair.responses_received == srflx_pair.responses_received + 1
      assert ice_agent.selected_pair_id == new_srflx_pair.id

      # execut cc on host cand
      ice_agent = ICEAgent.add_remote_candidate(ice_agent, rcand2)
      [host_pair] = Map.values(ice_agent.checklist) |> Enum.filter(&(&1.id != srflx_pair.id))
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, rcand2.address, rcand2.port, resp)

      assert [new_host_pair] =
               Map.values(ice_agent.checklist) |> Enum.filter(&(&1.id != srflx_pair.id))

      assert new_host_pair.state == :succeeded
      assert new_host_pair.nominated? == true
      assert new_host_pair.responses_received == host_pair.responses_received + 1
      assert ice_agent.selected_pair_id == new_host_pair.id
    end

    test "success response after setting eoc and finishing candidate gathering", %{
      ice_agent: ice_agent
    } do
      # this test checks if we move from checking directly to complete
      # when eoc is set and local candidates gathering has finished

      rcand1 = ExICE.Candidate.new(:host, address: {192, 168, 0, 2}, port: 8445, priority: 123)

      ice_agent =
        ice_agent
        |> ICEAgent.add_remote_candidate(rcand1)
        |> ICEAgent.end_of_candidates()

      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      assert ice_agent.state == :checking
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, rcand1.address, rcand1.port, resp)
      assert ice_agent.state == :completed
    end

    test "concluding", %{ice_agent: ice_agent} do
      rcand1 = ExICE.Candidate.new(:host, address: {192, 168, 0, 2}, port: 8445, priority: 123)

      ice_agent = ICEAgent.add_remote_candidate(ice_agent, rcand1)

      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_binding_request(socket, ice_agent.remote_pwd)

      resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, rcand1.address, rcand1.port, resp)

      assert ice_agent.state == :connected

      # assert that setting end-of-candidates flag concludes ice
      # and there is no additional conn check sent (as we use aggressive nomination)
      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      assert ice_agent.state == :completed
      assert Transport.Mock.recv(socket) == nil
    end
  end

  defp read_binding_request(socket, remote_pwd) do
    packet = Transport.Mock.recv(socket)
    {:ok, req} = ExSTUN.Message.decode(packet)
    :ok = ExSTUN.Message.authenticate(req, remote_pwd)
    req
  end

  describe "connectivity check rtx" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)

      %{ice_agent: ice_agent, remote_cand: @remote_cand}
    end

    test "retransmits cc when there is no response", %{
      ice_agent: ice_agent,
      remote_cand: remote_cand
    } do
      [socket] = ice_agent.sockets

      # trigger binding request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      [pair] = Map.values(ice_agent.checklist)
      raw_req = Transport.Mock.recv(socket)
      assert raw_req != nil
      {:ok, req} = ExSTUN.Message.decode(raw_req)

      # trigger rtx timeout
      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      rtx_raw_req = Transport.Mock.recv(socket)

      # assert this is exactly the same message
      assert raw_req == rtx_raw_req

      # assert that requests_sent is not incremented as it does not count retransmissions
      [new_pair] = Map.values(ice_agent.checklist)
      assert new_pair.requests_sent == pair.requests_sent

      # provide a response and ensure no more retransmissions are sent
      raw_resp =
        binding_response(
          req.transaction_id,
          ice_agent.transport_module,
          socket,
          ice_agent.remote_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, remote_cand.address, remote_cand.port, raw_resp)

      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      _ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil == Transport.Mock.recv(socket)
    end

    test "stop retransmissions when pair times out", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      # trigger binding request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      raw_req = Transport.Mock.recv(socket)
      assert raw_req != nil
      {:ok, req} = ExSTUN.Message.decode(raw_req)

      # trigger rtx timeout
      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil != Transport.Mock.recv(socket)

      # mock cc send time so we can timeout it
      [cc] = Map.values(ice_agent.conn_checks)
      cc = %{cc | send_time: cc.send_time - 2000}
      ice_agent = put_in(ice_agent.conn_checks[req.transaction_id], cc)

      # timeout cc
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert %{} == ice_agent.conn_checks

      # trigger rtx timeout and assert there is no retransmission
      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil == Transport.Mock.recv(socket)
      assert [] == ice_agent.tr_rtx
    end
  end

  describe "srflx gathering tr rtx" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock,
          ice_servers: [%{urls: ["stun:192.168.0.10:8445"]}]
        )

      %{ice_agent: ice_agent, stun_addr: %{ip: {192, 168, 0, 10}, port: 8445}}
    end

    test "retransmits tr when there is no response", %{ice_agent: ice_agent, stun_addr: stun_addr} do
      ice_agent = ICEAgent.gather_candidates(ice_agent)
      [socket] = ice_agent.sockets

      # trigger binding request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      raw_req = Transport.Mock.recv(socket)
      assert raw_req != nil
      {:ok, req} = ExSTUN.Message.decode(raw_req)

      # trigger rtx timeout
      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      rtx_raw_req = Transport.Mock.recv(socket)

      # assert this is exactly the same message
      assert raw_req == rtx_raw_req

      # provide a response and ensure no more retransmissions are sent
      {:ok, {sock_ip, sock_port}} = ice_agent.transport_module.sockname(socket)

      raw_resp =
        Message.new(req.transaction_id, %Type{class: :success_response, method: :binding}, [
          %XORMappedAddress{address: sock_ip, port: sock_port}
        ])
        |> Message.with_fingerprint()
        |> Message.encode()

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, stun_addr.ip, stun_addr.port, raw_resp)

      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      _ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil == Transport.Mock.recv(socket)
    end

    test "stop retransmissions when tr times out", %{ice_agent: ice_agent} do
      ice_agent = ICEAgent.gather_candidates(ice_agent)
      [socket] = ice_agent.sockets

      # trigger binding request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      raw_req = Transport.Mock.recv(socket)
      assert raw_req != nil
      {:ok, req} = ExSTUN.Message.decode(raw_req)

      # trigger rtx timeout
      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil != Transport.Mock.recv(socket)

      # mock tr send time so we can timeout it
      [tr] = Map.values(ice_agent.gathering_transactions)
      tr = %{tr | send_time: tr.send_time - 2000}
      ice_agent = put_in(ice_agent.gathering_transactions[req.transaction_id], tr)

      # timeout tr
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert %{} == ice_agent.gathering_transactions

      # trigger rtx timeout and assert there is no retransmission
      ice_agent = ICEAgent.handle_tr_rtx_timeout(ice_agent, req.transaction_id)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert nil == Transport.Mock.recv(socket)
      assert [] == ice_agent.tr_rtx
    end
  end

  test "pair timeout" do
    # 1. make ice agent connected
    # 2. mock the time a pair has received something from the peer
    # 3. trigger pair timeout
    # 4. assert that the pair has been marked as failed
    # 5. trigger eoc timeout and assert that ice agent moved to the failed state

    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        if_discovery_module: IfDiscovery.MockSingle,
        transport_module: Transport.Mock
      )
      |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    # Make sure we are not gathering local candidates.
    # That's important for moving to the failed state later on.
    assert ice_agent.gathering_state == :complete

    # make ice_agent connected
    ice_agent = connect(ice_agent)

    # mock the time the pair has last received a consent response
    ice_agent = back_date(ice_agent, :last_consent, ice_agent.failed_timeout)

    # trigger pair timeout
    ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

    # assert that the pair is marked as failed
    assert [%CandidatePair{state: :failed, valid?: false}] = Map.values(ice_agent.checklist)

    # trigger eoc timeout
    ice_agent = ICEAgent.handle_eoc_timeout(ice_agent)

    # assert ice agent moved to the failed state
    assert ice_agent.state == :failed
  end

  describe "liveness timeouts" do
    test "defaults" do
      ice_agent = new_ice_agent()

      assert ice_agent.disconnected_timeout == 5_000
      assert ice_agent.failed_timeout == 30_000
      assert ice_agent.keepalive_interval == 2_000
    end

    test "custom values" do
      ice_agent =
        new_ice_agent(disconnected_timeout: 300, failed_timeout: 1_500, keepalive_interval: 100)

      assert ice_agent.disconnected_timeout == 300
      assert ice_agent.failed_timeout == 1_500
      assert ice_agent.keepalive_interval == 100
    end

    test "invalid values" do
      for opts <- [
            [disconnected_timeout: 0],
            [failed_timeout: -1],
            [keepalive_interval: 1.5],
            [disconnected_timeout: "5000"],
            [disconnected_timeout: 30_000],
            [failed_timeout: 5_000],
            [keepalive_interval: 5_000],
            [disconnected_timeout: 1_000, failed_timeout: 2_000, keepalive_interval: 1_000]
          ] do
        assert_raise ArgumentError, fn -> new_ice_agent(opts) end
      end
    end

    test "pair timer interval is derived from disconnected_timeout" do
      for {disconnected_timeout, interval} <- [
            {5_000, 1_000},
            {300, 60},
            {20, 10},
            {60_000, 1_000}
          ] do
        ice_agent =
          new_ice_agent(
            disconnected_timeout: disconnected_timeout,
            failed_timeout: disconnected_timeout * 6,
            keepalive_interval: div(disconnected_timeout, 2)
          )

        assert_pair_timer(ice_agent, interval)

        # the timer is re-armed with the same interval
        ice_agent = ICEAgent.handle_pair_timeout(ice_agent)
        assert_pair_timer(ice_agent, interval)
      end
    end

    test "pair timeout arrives after the derived interval" do
      _ice_agent =
        new_ice_agent(disconnected_timeout: 100, failed_timeout: 1_000, keepalive_interval: 50)

      refute_receive :pair_timeout, 10
      assert_receive :pair_timeout, 100
    end

    defp assert_pair_timer(ice_agent, interval) do
      remaining = Process.read_timer(ice_agent.pair_timer)
      assert is_integer(remaining)
      assert remaining <= interval
      assert remaining > interval - 10
    end
  end

  describe "disconnected state" do
    setup do
      ice_agent =
        [aggressive_nomination: true]
        |> new_ice_agent()
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)
        |> connect()

      # with aggressive nomination, the pair is selected right away
      assert ice_agent.selected_pair_id != nil
      flush_ice_mailbox()

      %{ice_agent: ice_agent}
    end

    test "is reported once in connected state", %{ice_agent: ice_agent} do
      assert_disconnects_once(ice_agent, :connected)
    end

    test "is reported once in completed state", %{ice_agent: ice_agent} do
      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      assert ice_agent.state == :completed
      flush_ice_mailbox()
      assert_disconnects_once(ice_agent, :completed)
    end

    test "is not reported while data is received", %{ice_agent: ice_agent} do
      ice_agent = back_date(ice_agent, :last_seen, ice_agent.disconnected_timeout - 100)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      refute ice_agent.disconnected?
      refute_received {:ex_ice, _pid, {:connection_state_change, :disconnected}}
    end

    test "keeps sending data", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = disconnect(ice_agent)

      ice_agent = ICEAgent.send_data(ice_agent, "somedata")

      assert Transport.Mock.recv(socket) == "somedata"
      assert [%CandidatePair{packets_sent: 1}] = Map.values(ice_agent.checklist)
    end

    test "is reported by get_stats/1", %{ice_agent: ice_agent} do
      assert ICEAgent.get_stats(ice_agent).state == :connected
      ice_agent = disconnect(ice_agent)
      assert ICEAgent.get_stats(ice_agent).state == :disconnected
    end

    test "recovers on incoming data", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = disconnect(ice_agent)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, "data")

      assert_recovered(ice_agent, :connected)
      assert_received {:ex_ice, _pid, {:data, "data"}}
    end

    test "recovers on keepalive response", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = disconnect(ice_agent)

      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, ice_agent.selected_pair_id)
      req = read_binding_request(socket, ice_agent.remote_pwd)
      resp = binding_response(req.transaction_id, Transport.Mock, socket, ice_agent.remote_pwd)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, resp)

      assert_recovered(ice_agent, :connected)
    end

    test "recovers on binding request", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = disconnect(ice_agent)

      req =
        binding_request(
          ice_agent.role,
          ice_agent.tiebreaker,
          ice_agent.remote_ufrag,
          ice_agent.local_ufrag,
          ice_agent.local_pwd
        )

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, req)

      assert_recovered(ice_agent, :connected)
    end

    test "recovers into completed state", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = ice_agent |> ICEAgent.end_of_candidates() |> disconnect()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, "data")

      assert_recovered(ice_agent, :completed)
    end

    test "does not recover on data received on a non-selected pair", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      [local_cand] = Map.values(ice_agent.local_cands)

      # add another valid pair that is not selected
      pair = CandidatePair.new(local_cand, @remote_cand2, :controlling, :succeeded, valid?: true)
      pair = %{pair | discovered_pair_id: pair.id, succeeded_pair_id: pair.id}
      ice_agent = put_in(ice_agent.remote_cands[@remote_cand2.id], @remote_cand2)
      ice_agent = put_in(ice_agent.checklist[pair.id], pair)

      ice_agent = disconnect(ice_agent)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand2.address, @remote_cand2.port, "data")

      assert_received {:ex_ice, _pid, {:data, "data"}}
      assert ice_agent.disconnected?
      refute_received {:ex_ice, _pid, {:connection_state_change, _state}}
    end

    test "postpones completed notification until recovery", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = disconnect(ice_agent)

      ice_agent = ICEAgent.handle_eoc_timeout(ice_agent)

      assert ice_agent.state == :completed
      assert ice_agent.disconnected?
      assert ICEAgent.get_stats(ice_agent).state == :disconnected
      refute_received {:ex_ice, _pid, {:connection_state_change, _state}}

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, "data")

      assert_recovered(ice_agent, :completed)
    end

    test "is cleared by ICE restart", %{ice_agent: ice_agent} do
      ice_agent = ice_agent |> disconnect() |> ICEAgent.restart()

      refute ice_agent.disconnected?
      assert ice_agent.state == :checking
      assert_received {:ex_ice, _pid, {:connection_state_change, :checking}}
    end

    test "is cleared by close", %{ice_agent: ice_agent} do
      ice_agent = ice_agent |> disconnect() |> ICEAgent.close()

      refute ice_agent.disconnected?
      assert ice_agent.state == :closed
    end

    test "is followed by failed", %{ice_agent: ice_agent} do
      ice_agent = ice_agent |> ICEAgent.end_of_candidates() |> disconnect()

      ice_agent = back_date(ice_agent, [:last_seen, :last_consent], ice_agent.failed_timeout)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert ice_agent.state == :failed
      refute ice_agent.disconnected?
      assert_received {:ex_ice, _pid, {:connection_state_change, :failed}}
    end

    test "is skipped when the failed timeout expires at once", %{ice_agent: ice_agent} do
      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      flush_ice_mailbox()

      ice_agent = back_date(ice_agent, [:last_seen, :last_consent], ice_agent.failed_timeout)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert ice_agent.state == :failed
      assert_received {:ex_ice, _pid, {:connection_state_change, :failed}}
      refute_received {:ex_ice, _pid, {:connection_state_change, :disconnected}}
    end

    defp assert_disconnects_once(ice_agent, state) do
      selected_pair_id = ice_agent.selected_pair_id

      ice_agent = disconnect(ice_agent)

      assert ice_agent.state == state
      assert ice_agent.selected_pair_id == selected_pair_id
      assert [%CandidatePair{state: :succeeded, valid?: true}] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert ice_agent.disconnected?
      refute_received {:ex_ice, _pid, {:connection_state_change, _state}}
    end

    defp disconnect(ice_agent) do
      ice_agent = back_date(ice_agent, :last_seen, ice_agent.disconnected_timeout)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert ice_agent.disconnected?
      assert_received {:ex_ice, _pid, {:connection_state_change, :disconnected}}
      ice_agent
    end

    defp assert_recovered(ice_agent, state) do
      refute ice_agent.disconnected?
      assert ice_agent.state == state
      assert_received {:ex_ice, _pid, {:connection_state_change, ^state}}
    end
  end

  describe "consent freshness" do
    setup do
      ice_agent =
        [aggressive_nomination: true]
        |> new_ice_agent()
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)
        |> connect()
        |> ICEAgent.end_of_candidates()

      assert ice_agent.state == :completed
      flush_ice_mailbox()

      %{ice_agent: ice_agent}
    end

    test "expires without consent responses, even when data is received", %{
      ice_agent: ice_agent
    } do
      [socket] = ice_agent.sockets
      ice_agent = back_date(ice_agent, :last_consent, ice_agent.failed_timeout)

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, "data")

      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert [%CandidatePair{state: :failed, valid?: false}] = Map.values(ice_agent.checklist)
      assert ice_agent.state == :failed
      assert_received {:ex_ice, _pid, {:connection_state_change, :failed}}
      refute_received {:ex_ice, _pid, {:connection_state_change, :disconnected}}
    end

    test "does not expire while consent is fresh", %{ice_agent: ice_agent} do
      ice_agent = back_date(ice_agent, :last_seen, ice_agent.failed_timeout)
      ice_agent = back_date(ice_agent, :last_consent, ice_agent.failed_timeout - 100)

      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert [%CandidatePair{state: :succeeded, valid?: true}] = Map.values(ice_agent.checklist)
      assert ice_agent.state == :completed
      assert ice_agent.disconnected?
      refute_received {:ex_ice, _pid, {:connection_state_change, :failed}}
    end

    test "is not refreshed by data, requests or indications", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = back_date(ice_agent, :last_consent, 1_000)
      [pair] = Map.values(ice_agent.checklist)

      req =
        binding_request(
          ice_agent.role,
          ice_agent.tiebreaker,
          ice_agent.remote_ufrag,
          ice_agent.local_ufrag,
          ice_agent.local_pwd
        )

      ice_agent =
        Enum.reduce(["data", req, binding_indication()], ice_agent, fn packet, ice_agent ->
          ICEAgent.handle_udp(ice_agent, socket, @remote_cand.address, @remote_cand.port, packet)
        end)

      assert [%CandidatePair{last_consent: last_consent}] = Map.values(ice_agent.checklist)
      assert last_consent == pair.last_consent
    end

    test "is exposed in stats", %{ice_agent: ice_agent} do
      [pair] = Map.values(ice_agent.checklist)

      assert [%ExICE.CandidatePair{last_consent: last_consent}] =
               ICEAgent.get_stats(ice_agent).candidate_pairs

      assert is_integer(last_consent)
      assert last_consent == pair.last_consent
    end

    test "keepalives without a response are pruned", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      [pair] = Map.values(ice_agent.checklist)

      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      [{stale_t_id, {pair_id, sent_at}}] = Map.to_list(ice_agent.keepalives)
      stale = {pair_id, sent_at - ice_agent.failed_timeout}
      ice_agent = put_in(ice_agent.keepalives[stale_t_id], stale)

      ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
      _stale_req = read_binding_request(socket, ice_agent.remote_pwd)
      fresh_req = read_binding_request(socket, ice_agent.remote_pwd)

      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert Map.keys(ice_agent.keepalives) == [fresh_req.transaction_id]
    end
  end

  defp new_ice_agent(opts \\ []) do
    [
      controlling_process: self(),
      role: :controlling,
      if_discovery_module: IfDiscovery.MockSingle,
      transport_module: Transport.Mock
    ]
    |> Keyword.merge(opts)
    |> ICEAgent.new()
  end

  # Moves the given pair field(s) `ms` milliseconds into the past for all pairs.
  defp back_date(ice_agent, fields, ms) do
    time = System.monotonic_time(:millisecond) - ms

    checklist =
      Map.new(ice_agent.checklist, fn {id, pair} ->
        {id, Enum.reduce(List.wrap(fields), pair, &Map.replace!(&2, &1, time))}
      end)

    %{ice_agent | checklist: checklist}
  end

  defp flush_ice_mailbox() do
    receive do
      {:ex_ice, _pid, _msg} -> flush_ice_mailbox()
    after
      0 -> :ok
    end
  end

  test "agent state and behavior after it fails" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        transport_module: Transport.Mock,
        if_discovery_module: IfDiscovery.MockSingle
      )
      |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    # assert initial state, just to be sure it's correct before we move further
    assert map_size(ice_agent.local_cands) == 1
    assert map_size(ice_agent.remote_cands) == 1
    assert map_size(ice_agent.checklist) == 1

    ice_agent = connect(ice_agent)

    # mark pair as failed
    [pair] = Map.values(ice_agent.checklist)
    ice_agent = put_in(ice_agent.checklist[pair.id], %{pair | state: :failed, valid?: false})

    # set eoc flag
    failed_ice_agent = ICEAgent.end_of_candidates(ice_agent)

    # agent should have moved to the failed state
    assert failed_ice_agent.state == :failed
    assert failed_ice_agent.sockets == ice_agent.sockets
    assert [%{base: %{closed?: true}}] = Map.values(failed_ice_agent.local_cands)
    assert failed_ice_agent.remote_cands == ice_agent.remote_cands
    assert failed_ice_agent.gathering_transactions == %{}
    assert failed_ice_agent.selected_pair_id == nil
    assert failed_ice_agent.conn_checks == %{}
    assert failed_ice_agent.keepalives == %{}
    assert failed_ice_agent.tr_rtx == []
    assert failed_ice_agent.checklist == ice_agent.checklist
    assert failed_ice_agent.local_ufrag == ice_agent.local_ufrag
    assert failed_ice_agent.local_pwd == ice_agent.local_pwd
    assert failed_ice_agent.remote_ufrag == ice_agent.remote_ufrag
    assert failed_ice_agent.remote_pwd == ice_agent.remote_pwd
    assert failed_ice_agent.eoc == true
    assert failed_ice_agent.nominating? == {false, nil}

    [socket] = ice_agent.sockets

    # assert that handle_udp ignores incoming data i.e. the state of ice agent didn't change
    new_ice_agent =
      ICEAgent.handle_udp(
        failed_ice_agent,
        socket,
        @remote_cand.address,
        @remote_cand.port,
        "some data"
      )

    assert failed_ice_agent == new_ice_agent

    # the same with incoming binding request
    req =
      binding_request(
        failed_ice_agent.role,
        failed_ice_agent.tiebreaker,
        "remoteufrag",
        failed_ice_agent.local_ufrag,
        failed_ice_agent.local_pwd
      )

    new_ice_agent =
      ICEAgent.handle_udp(failed_ice_agent, socket, @remote_cand.address, @remote_cand.port, req)

    assert failed_ice_agent == new_ice_agent

    # and handle_ta_timeout
    new_ice_agent = ICEAgent.handle_ta_timeout(failed_ice_agent)
    assert failed_ice_agent == new_ice_agent
  end

  test "agent state and behavior after it completes" do
    r_cand1 = ExICE.Candidate.new(:host, address: {192, 168, 0, 3}, port: 8445, priority: 123)
    r_cand2 = ExICE.Candidate.new(:srflx, address: {192, 168, 0, 4}, port: 8445, priority: 120)
    r_cand3 = ExICE.Candidate.new(:srflx, address: {192, 168, 0, 5}, port: 8445, priority: 119)

    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlled,
        transport_module: Transport.Mock,
        if_discovery_module: IfDiscovery.MockSingle
      )
      |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(r_cand1)

    [socket] = ice_agent.sockets

    raw_req =
      binding_request(
        ice_agent.role,
        ice_agent.tiebreaker,
        "remoteufrag",
        ice_agent.local_ufrag,
        ice_agent.local_pwd
      )

    ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand1.address, r_cand1.port, raw_req)
    # read binding response
    _ = Transport.Mock.recv(socket)
    # assert there is nothing else on socket
    assert nil == Transport.Mock.recv(socket)

    # execute conn-check
    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    assert req = Transport.Mock.recv(socket)
    {:ok, req} = ExSTUN.Message.decode(req)

    resp = binding_response(req.transaction_id, ice_agent.transport_module, socket, "remotepwd")
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand1.address, r_cand1.port, resp)

    # add second candidate and repeat
    ice_agent = ICEAgent.add_remote_candidate(ice_agent, r_cand2)
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand2.address, r_cand2.port, raw_req)
    _ = Transport.Mock.recv(socket)
    assert nil == Transport.Mock.recv(socket)

    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    assert req = Transport.Mock.recv(socket)
    {:ok, req} = ExSTUN.Message.decode(req)
    resp = binding_response(req.transaction_id, ice_agent.transport_module, socket, "remotepwd")
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand2.address, r_cand2.port, resp)

    # add third candidate but with error response
    ice_agent = ICEAgent.add_remote_candidate(ice_agent, r_cand3)
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand3.address, r_cand3.port, raw_req)
    _ = Transport.Mock.recv(socket)
    assert nil == Transport.Mock.recv(socket)

    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    assert req = Transport.Mock.recv(socket)
    {:ok, req} = ExSTUN.Message.decode(req)

    resp =
      Message.new(req.transaction_id, %Type{class: :error_response, method: :binding}, [
        %ErrorCode{code: 400}
      ])
      |> Message.encode()

    ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand3.address, r_cand3.port, resp)

    # assert ice agent is connected, and it has two succeeded pairs and one failed pair
    assert :connected == ice_agent.state

    assert [:succeeded, :succeeded, :failed] --
             Enum.map(ice_agent.checklist, fn {_id, pair} -> pair.state end) == []

    # set end-of-candidates
    ice_agent = ICEAgent.end_of_candidates(ice_agent)

    # assert ice agent changed its state to completed
    # and it still has three pairs and three remote candidates
    assert ice_agent.state == :completed

    assert [:succeeded, :succeeded, :failed] --
             Enum.map(ice_agent.checklist, fn {_id, pair} -> pair.state end) == []

    # Because this test simulates aggressive nomination, two pairs will be nominated.
    assert [true, true, false] --
             Enum.map(ice_agent.checklist, fn {_id, pair} -> pair.nominated? end) == []

    assert map_size(ice_agent.local_cands) == 1
    assert map_size(ice_agent.remote_cands) == 3

    # try to feed data from the srflx remote cand - it should be accepted
    ice_agent =
      ICEAgent.handle_udp(ice_agent, socket, r_cand2.address, r_cand2.port, "some data")

    assert_receive {:ex_ice, _pid, {:data, "some data"}}

    # try to handle keepalive on the srflx pair, it should be ignored
    {_id, srflx_pair} =
      Enum.find(ice_agent.checklist, fn {_pair_id, pair} -> pair.remote_cand_id == r_cand2.id end)

    new_ice_agent = ICEAgent.handle_keepalive_timeout(ice_agent, srflx_pair.id)
    assert ice_agent == new_ice_agent

    # try to handle binding request on failed pair, it should be ignored
    req =
      binding_request(
        ice_agent.role,
        ice_agent.tiebreaker,
        "remoteufrag",
        ice_agent.local_ufrag,
        ice_agent.local_pwd
      )

    new_ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand3.address, r_cand3.port, req)

    # assert we still have two succeeded and one failed pair
    assert [:succeeded, :succeeded, :failed] --
             Enum.map(new_ice_agent.checklist, fn {_id, pair} -> pair.state end) == []

    # assert there is no response
    assert nil == Transport.Mock.recv(socket)

    # try to handle binding request from unknown remote candidate
    prflx_cand = ExICE.Candidate.new(:prflx, address: {192, 168, 0, 6}, port: 8445, priority: 122)

    new_ice_agent =
      ICEAgent.handle_udp(ice_agent, socket, prflx_cand.address, prflx_cand.port, req)

    # assert there is a new prflx candidate together with a new pair (RFC 8445, sec. 7.3.1.4)
    [%ExICE.Candidate{type: :prflx} = r_prflx_cand] =
      Map.values(new_ice_agent.remote_cands) -- Map.values(ice_agent.remote_cands)

    assert [%CandidatePair{} = new_pair] =
             Map.values(new_ice_agent.checklist) -- Map.values(ice_agent.checklist)

    assert new_pair.remote_cand_id == r_prflx_cand.id
    assert new_pair.state == :in_progress
    assert new_pair.nominate? == true
    assert new_ice_agent.state == :completed

    # assert there is a response and a triggered check
    assert {:ok, %Message{type: %Type{class: :success_response}}} =
             ExSTUN.Message.decode(Transport.Mock.recv(socket))

    assert {:ok, %Message{type: %Type{class: :request}}} =
             ExSTUN.Message.decode(Transport.Mock.recv(socket))

    assert nil == Transport.Mock.recv(socket)
  end

  describe "remote transport address change in completed state" do
    setup do
      r_cand = ExICE.Candidate.new(:host, address: {192, 168, 0, 3}, port: 8445, priority: 123)

      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlled,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle
        )
        |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(r_cand)

      [socket] = ice_agent.sockets

      # binding request with use candidate, as sent by the controlling side
      raw_req =
        binding_request(
          ice_agent.role,
          ice_agent.tiebreaker,
          "remoteufrag",
          ice_agent.local_ufrag,
          ice_agent.local_pwd
        )

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, r_cand.address, r_cand.port, raw_req)
      # binding response
      drain_packets(socket)
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      ice_agent = answer_conn_check(ice_agent, socket, r_cand.address, r_cand.port)
      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      drain_packets(socket)

      assert ice_agent.state == :completed
      assert %CandidatePair{remote_cand_id: r_cand_id} = selected_pair(ice_agent)
      assert r_cand_id == r_cand.id

      %{ice_agent: ice_agent, socket: socket, raw_req: raw_req, r_cand: r_cand}
    end

    test "verifies and selects pair with the new address", %{
      ice_agent: ice_agent,
      socket: socket,
      raw_req: raw_req
    } do
      # the remote NAT changed its mapping: consent checks and data now come from a new address
      new_addr = {192, 168, 0, 100}
      new_port = 9999

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, raw_req)

      assert {:ok, %Message{type: %Type{class: :success_response}} = resp} =
               ExSTUN.Message.decode(Transport.Mock.recv(socket))

      assert {:ok, %XORMappedAddress{address: ^new_addr, port: ^new_port}} =
               ExSTUN.Message.get_attribute(resp, XORMappedAddress)

      # data that arrives before the new pair is verified must not crash the agent
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, "some data")
      assert_receive {:ex_ice, _pid, {:data, "some data"}}

      # answer the triggered check
      ice_agent = answer_conn_check(ice_agent, socket, new_addr, new_port)

      assert ice_agent.state == :completed
      assert %CandidatePair{state: :succeeded, nominated?: true} = pair = selected_pair(ice_agent)
      remote_cand = Map.fetch!(ice_agent.remote_cands, pair.remote_cand_id)
      assert {remote_cand.address, remote_cand.port} == {new_addr, new_port}

      # data from the new address is still accepted
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, "more data")
      assert_receive {:ex_ice, _pid, {:data, "more data"}}

      # outgoing data goes through the new pair
      ice_agent = ICEAgent.send_data(ice_agent, "outgoing")
      assert "outgoing" == Transport.Mock.recv(socket)
      assert selected_pair(ice_agent).packets_sent == 1
    end

    test "re-sends triggered check on next binding request when previous one was lost", %{
      ice_agent: ice_agent,
      socket: socket,
      raw_req: raw_req
    } do
      new_addr = {192, 168, 0, 100}
      new_port = 9999

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, raw_req)
      # drop the response and the triggered check
      drain_packets(socket)
      assert map_size(ice_agent.conn_checks) == 1

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, raw_req)

      assert {:ok, %Message{type: %Type{class: :success_response}}} =
               ExSTUN.Message.decode(Transport.Mock.recv(socket))

      # only the newest check is pending
      assert map_size(ice_agent.conn_checks) == 1
      ice_agent = answer_conn_check(ice_agent, socket, new_addr, new_port)

      remote_cand = Map.fetch!(ice_agent.remote_cands, selected_pair(ice_agent).remote_cand_id)
      assert {remote_cand.address, remote_cand.port} == {new_addr, new_port}
    end

    test "ignores data from a known remote candidate without a pair", %{
      ice_agent: ice_agent,
      socket: socket
    } do
      orphan = ExICE.Candidate.new(:prflx, address: {192, 168, 0, 101}, port: 9999, priority: 1)
      ice_agent = put_in(ice_agent.remote_cands[orphan.id], orphan)

      new_ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, orphan.address, orphan.port, "some data")

      assert new_ice_agent == ice_agent
      refute_receive {:ex_ice, _pid, {:data, _}}
    end
  end

  describe "remote transport address change in completed state as controlling agent" do
    test "re-sends triggered check on next binding request when previous one was lost" do
      %{ice_agent: ice_agent, socket: socket, raw_req: raw_req, r_cand: r_cand} =
        controlling_agent_in_completed(aggressive_nomination: false)

      selected_pair_id = ice_agent.selected_pair_id
      new_addr = {192, 168, 0, 100}
      new_port = 9999

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, raw_req)
      # drop the response and the triggered check
      drain_packets(socket)
      assert map_size(ice_agent.conn_checks) == 1

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, raw_req)

      assert {:ok, %Message{type: %Type{class: :success_response}}} =
               ExSTUN.Message.decode(Transport.Mock.recv(socket))

      # only the newest check is pending
      assert map_size(ice_agent.conn_checks) == 1
      req = read_binding_request(socket, "remotepwd")
      assert nil == ExSTUN.Message.get_attribute(req, UseCandidate)
      resp = binding_response(req.transaction_id, ice_agent.transport_module, socket, "remotepwd")
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, resp)

      # the new pair is verified, but we don't re-nominate in the completed state
      assert [%CandidatePair{state: :succeeded, nominated?: false}] =
               Enum.filter(Map.values(ice_agent.checklist), fn pair ->
                 remote_cand = Map.fetch!(ice_agent.remote_cands, pair.remote_cand_id)
                 {remote_cand.address, remote_cand.port} == {new_addr, new_port}
               end)

      assert ice_agent.state == :completed
      assert ice_agent.selected_pair_id == selected_pair_id
      assert selected_pair(ice_agent).remote_cand_id == r_cand.id
    end

    test "with aggressive nomination selects verified pair with higher priority" do
      %{ice_agent: ice_agent, socket: socket, raw_req: raw_req} =
        controlling_agent_in_completed(aggressive_nomination: true)

      new_addr = {192, 168, 0, 100}
      new_port = 9999

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, raw_req)

      assert {:ok, %Message{type: %Type{class: :success_response}}} =
               ExSTUN.Message.decode(Transport.Mock.recv(socket))

      # with aggressive nomination, every check we send nominates
      req = read_binding_request(socket, "remotepwd")
      assert {:ok, %UseCandidate{}} = ExSTUN.Message.get_attribute(req, UseCandidate)
      resp = binding_response(req.transaction_id, ice_agent.transport_module, socket, "remotepwd")
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, new_addr, new_port, resp)

      # the prflx pair has higher priority than the selected one, so we switch to it
      assert ice_agent.state == :completed
      assert %CandidatePair{state: :succeeded, nominated?: true} = pair = selected_pair(ice_agent)
      remote_cand = Map.fetch!(ice_agent.remote_cands, pair.remote_cand_id)
      assert {remote_cand.address, remote_cand.port} == {new_addr, new_port}
    end
  end

  defp controlling_agent_in_completed(opts) do
    r_cand = ExICE.Candidate.new(:host, address: {192, 168, 0, 3}, port: 8445, priority: 123)

    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        aggressive_nomination: Keyword.fetch!(opts, :aggressive_nomination),
        transport_module: Transport.Mock,
        if_discovery_module: IfDiscovery.MockSingle
      )
      |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(r_cand)
      |> ICEAgent.end_of_candidates()

    [socket] = ice_agent.sockets

    # conn check (with nomination when aggressive)
    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    ice_agent = answer_conn_check(ice_agent, socket, r_cand.address, r_cand.port)

    # with regular nomination, the next Ta tick sends the nominating check
    ice_agent =
      if ice_agent.state == :completed do
        ice_agent
      else
        ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
        answer_conn_check(ice_agent, socket, r_cand.address, r_cand.port)
      end

    drain_packets(socket)

    assert ice_agent.state == :completed
    assert selected_pair(ice_agent).remote_cand_id == r_cand.id

    # binding request without use candidate, as sent by the controlled side
    raw_req =
      binding_request(
        ice_agent.role,
        ice_agent.tiebreaker,
        "remoteufrag",
        ice_agent.local_ufrag,
        ice_agent.local_pwd
      )

    %{ice_agent: ice_agent, socket: socket, raw_req: raw_req, r_cand: r_cand}
  end

  defp selected_pair(ice_agent), do: Map.fetch!(ice_agent.checklist, ice_agent.selected_pair_id)

  defp answer_conn_check(ice_agent, socket, src_ip, src_port) do
    req = read_binding_request(socket, "remotepwd")
    resp = binding_response(req.transaction_id, ice_agent.transport_module, socket, "remotepwd")
    ICEAgent.handle_udp(ice_agent, socket, src_ip, src_port, resp)
  end

  @stun_ip {192, 168, 0, 3}
  @stun_ip_str :inet.ntoa(@stun_ip)
  @stun_port 19_302

  describe "gather srflx candidates" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          ice_servers: [%{urls: "stun:#{@stun_ip_str}:#{@stun_port}"}]
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()

      [socket] = ice_agent.sockets

      # assert no transactions are started until handle_ta_timeout is called
      assert nil == Transport.Mock.recv(socket)

      %{ice_agent: ice_agent}
    end

    test "success response", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      {:ok, {_sock_ip, sock_port}} = ice_agent.transport_module.sockname(socket)
      srflx_ip = {192, 168, 0, 2}
      srflx_port = sock_port + 1

      # assert ice agent started gathering transaction by sending a binding request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)
      assert req.type.class == :request
      assert req.type.method == :binding

      resp =
        Message.new(req.transaction_id, %Type{class: :success_response, method: :binding}, [
          %XORMappedAddress{address: srflx_ip, port: srflx_port}
        ])
        |> Message.encode()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @stun_ip, @stun_port, resp)

      # assert there is a new, srflx candidate
      assert %ExICE.Priv.Candidate.Srflx{} =
               srflx_cand =
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :srflx))

      assert srflx_cand.base.address == srflx_ip
      assert srflx_cand.base.port == srflx_port
      assert ice_agent.gathering_transactions == %{}
    end

    test "error response", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)

      resp =
        Message.new(req.transaction_id, %Type{class: :error_response, method: :binding}, [
          %ErrorCode{code: 400}
        ])
        |> Message.encode()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @stun_ip, @stun_port, resp)

      # assert there are no new srflx candidates
      assert nil ==
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :srflx))

      assert ice_agent.gathering_transactions == %{}
    end
  end

  @turn_ip {192, 168, 0, 3}
  @turn_ip_str :inet.ntoa(@turn_ip)
  @turn_port 19_302
  @turn_relay_ip {192, 168, 0, 3}
  @turn_relay_port 12_345
  @turn_realm "testrealm"
  @turn_nonce "testnonce"
  @turn_username "testusername"
  @turn_password "testpassword"

  describe "gather relay candidates" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          ice_transport_policy: :relay,
          ice_servers: [
            %{
              urls: "turn:#{@turn_ip_str}:#{@turn_port}?transport=udp",
              username: @turn_username,
              credential: @turn_password
            }
          ]
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()

      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)

      [socket] = ice_agent.sockets

      # assert no transactions are started until handle_ta_timeout is called
      assert nil == Transport.Mock.recv(socket)

      %{ice_agent: ice_agent}
    end

    test "success response", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      # assert ice agent started gathering transaction by sending an allocate request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)

      # TURN uses long-term authentication mechanism
      # where the first response is an error response with
      # attributes that client will use in the next request
      resp = allocate_error_response(req.transaction_id)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      # assert ice agent repeats an allocate request
      req = read_allocate_request(socket)

      # reply with allocate success response
      resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      # assert there is a new relay candidate
      assert %ExICE.Priv.Candidate.Relay{} =
               relay_cand =
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :relay))

      assert relay_cand.base.address == @turn_relay_ip
      assert relay_cand.base.port == @turn_relay_port
      assert ice_agent.gathering_transactions == %{}

      # assert there is a new pair
      assert [%CandidatePair{} = pair] = Map.values(ice_agent.checklist)
      assert pair.local_cand_id == relay_cand.base.id
    end

    test "error response", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_allocate_request(socket)

      resp = allocate_error_response(req.transaction_id)

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      req = read_allocate_request(socket)

      # reply with allocate error response
      resp =
        Message.new(req.transaction_id, %Type{class: :error_response, method: :allocate}, [
          # allocation quota reached
          %ErrorCode{code: 486}
        ])
        |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
        |> Message.encode()

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      # assert there isn't a new relay candidate
      assert nil ==
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :relay))

      assert ice_agent.gathering_transactions == %{}
    end

    test "invalid response", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_allocate_request(socket)

      resp = allocate_error_response(req.transaction_id)

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      req = read_allocate_request(socket)

      # reply with invalid response (no attributes)
      resp =
        Message.new(req.transaction_id, %Type{class: :success_response, method: :allocate}, [])
        |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
        |> Message.encode()

      ice_agent =
        ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      # assert there isn't a new relay candidate
      assert nil ==
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :relay))

      # assert gathering transaction is still in-progress
      turn_tr_id = {socket, {@turn_ip, @turn_port}}
      assert ice_agent.gathering_transactions[turn_tr_id].state == :in_progress

      # TODO reply with correct response and assert there is a new relay-cand
      # after fixing https://github.com/elixir-webrtc/ex_turn/issues/3
    end

    test "ex_turn timeout", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

      req = read_allocate_request(socket)

      resp = allocate_error_response(req.transaction_id)

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      req = read_allocate_request(socket)

      turn_tr_id = {socket, {@turn_ip, @turn_port}}
      tr = Map.fetch!(ice_agent.gathering_transactions, turn_tr_id)

      ice_agent =
        ICEAgent.handle_ex_turn_msg(
          ice_agent,
          tr.client.ref,
          {:transaction_timeout, req.transaction_id}
        )

      # assert gathering transaction failed
      assert ice_agent.gathering_transactions == %{}
    end

    test "ex_turn permission expired", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)
      req = read_allocate_request(socket)
      resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      cand = ice_agent.local_cands |> Map.values() |> Enum.find(&(&1.base.type == :relay))
      ip = @remote_cand.address

      cand =
        put_in(cand.client.permissions[ip], %{
          refresh_timer: make_ref(),
          exp_timer: make_ref()
        })

      ice_agent = put_in(ice_agent.local_cands[cand.base.id], cand)

      ice_agent =
        ICEAgent.handle_ex_turn_msg(
          ice_agent,
          cand.client.ref,
          {:permission_expired, ip}
        )

      cand = ice_agent.local_cands[cand.base.id]
      refute Map.has_key?(cand.client.permissions, ip)
    end

    test "ex_turn channel expired", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)
      req = read_allocate_request(socket)
      resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      cand = ice_agent.local_cands |> Map.values() |> Enum.find(&(&1.base.type == :relay))
      addr = {@remote_cand.address, @remote_cand.port}
      channel_number = 0x4000

      client = %{
        cand.client
        | addr_channel: %{addr => channel_number},
          channel_addr: %{channel_number => addr},
          channel_timer: %{channel_number => make_ref()}
      }

      cand = %{cand | client: client}
      ice_agent = put_in(ice_agent.local_cands[cand.base.id], cand)

      ice_agent =
        ICEAgent.handle_ex_turn_msg(
          ice_agent,
          cand.client.ref,
          {:channel_expired, addr}
        )

      cand = ice_agent.local_cands[cand.base.id]
      refute Map.has_key?(cand.client.addr_channel, addr)
      refute Map.has_key?(cand.client.channel_addr, channel_number)
    end

    test "send failure on gathering transaction via handle_ex_turn_msg", %{
      ice_agent: ice_agent
    } do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)

      turn_tr_id = {socket, {@turn_ip, @turn_port}}
      tr = Map.fetch!(ice_agent.gathering_transactions, turn_tr_id)

      Transport.Mock.fail_send(socket)

      ice_agent =
        ICEAgent.handle_ex_turn_msg(
          ice_agent,
          tr.client.ref,
          {:socket_data, @turn_ip, @turn_port, resp}
        )

      assert ice_agent.gathering_transactions == %{}
    end

    test "send failure on gathering transaction via handle_udp", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)

      Transport.Mock.fail_send(socket)

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      assert ice_agent.gathering_transactions == %{}

      assert nil ==
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :relay))
    end

    test "send failure on relay candidate", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)
      req = read_allocate_request(socket)
      resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      cand = ice_agent.local_cands |> Map.values() |> Enum.find(&(&1.base.type == :relay))
      assert %ExICE.Priv.Candidate.Relay{} = cand
      refute cand.base.closed?

      Transport.Mock.fail_send(socket)

      ice_agent =
        ICEAgent.handle_ex_turn_msg(
          ice_agent,
          cand.client.ref,
          :refresh_alloc
        )

      updated_cand = ice_agent.local_cands[cand.base.id]
      assert updated_cand.base.closed?
    end

    test "invalid TURN URL" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          ice_servers: [
            %{
              urls: "turn:invalid.turn.url:#{@turn_port}?transport=udp",
              username: @turn_username,
              credential: @turn_password
            }
          ]
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")

      assert %ICEAgent{gathering_state: :complete} = ICEAgent.gather_candidates(ice_agent)
    end

    test "non-matching IP families" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.IPV6.Mock,
          ice_servers: [
            %{
              urls: "turn:#{@turn_ip_str}:#{@turn_port}?transport=udp",
              username: @turn_username,
              credential: @turn_password
            }
          ]
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")

      assert %ICEAgent{gathering_state: :complete} = ICEAgent.gather_candidates(ice_agent)
    end
  end

  describe "close with TURN allocation" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          ice_transport_policy: :relay,
          ice_servers: [
            %{
              urls: "turn:#{@turn_ip_str}:#{@turn_port}?transport=udp",
              username: @turn_username,
              credential: @turn_password
            }
          ]
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()

      ice_agent = ICEAgent.add_remote_candidate(ice_agent, @remote_cand)

      %{ice_agent: ice_agent}
    end

    test "sends TURN Refresh(lifetime=0) for an allocated relay candidate",
         %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      # Drive TURN allocation to success.
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      req = read_allocate_request(socket)
      resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      assert %ExICE.Priv.Candidate.Relay{client: %ExTURN.Client{state: :allocated}} =
               ice_agent.local_cands
               |> Map.values()
               |> Enum.find(&(&1.base.type == :relay))

      drain_packets(socket)

      ice_agent = ICEAgent.close(ice_agent)
      assert ice_agent.state == :closed

      refresh_packet = Transport.Mock.recv(socket)
      assert refresh_packet != nil, "expected close to emit a TURN Refresh packet"

      {:ok, req} = Message.decode(refresh_packet)
      assert req.type == %Type{class: :request, method: :refresh}
      assert {:ok, %Lifetime{value: 0}} = Message.get_attribute(req, Lifetime)
      assert {:ok, %Username{value: @turn_username}} = Message.get_attribute(req, Username)
      assert {:ok, %Realm{value: @turn_realm}} = Message.get_attribute(req, Realm)
      assert {:ok, %Nonce{value: @turn_nonce}} = Message.get_attribute(req, Nonce)
    end

    test "does not send Refresh while the allocation is still being negotiated",
         %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      # Kick off gathering; after handle_ta_timeout the TURN client is in :auth
      # (first Allocate sent, no credentials yet). No allocation exists on the
      # server — closing must not emit a Refresh.
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      _req = read_allocate_request(socket)

      drain_packets(socket)

      _ice_agent = ICEAgent.close(ice_agent)

      assert Transport.Mock.recv(socket) == nil
    end
  end

  defp drain_packets(socket) do
    case Transport.Mock.recv(socket) do
      nil -> :ok
      _ -> drain_packets(socket)
    end
  end

  @turn_port_2 3478

  describe "two UDP TURN servers on one socket" do
    setup do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          ice_transport_policy: :relay,
          ice_servers: [
            %{
              urls: [
                "turn:#{@turn_ip_str}:#{@turn_port}?transport=udp",
                "turn:#{@turn_ip_str}:#{@turn_port_2}?transport=udp"
              ],
              username: @turn_username,
              credential: @turn_password
            }
          ]
        )
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()

      %{ice_agent: ICEAgent.add_remote_candidate(ice_agent, @remote_cand)}
    end

    test "a packet from the second server goes to that server's relay candidate",
         %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets
      ice_agent = allocate_on_every_turn_server(ice_agent, socket)

      relay_cands =
        ice_agent.local_cands |> Map.values() |> Enum.filter(&(&1.base.type == :relay))

      assert relay_cands |> Enum.map(& &1.client.turn_port) |> Enum.sort() ==
               Enum.sort([@turn_port, @turn_port_2])

      assert Enum.all?(relay_cands, &(&1.base.socket == socket))

      # A Data indication from a peer without a permission: the right client
      # ignores it. Before routing by TURN address, whichever relay candidate
      # came first on the socket got it, and a client for the other server
      # raised FunctionClauseError.
      indication =
        Message.new(%Type{class: :indication, method: :data}, [
          %XORPeerAddress{address: {192, 0, 2, 77}, port: 9999},
          %Data{value: "hello"}
        ])
        |> Message.encode()

      for port <- [@turn_port, @turn_port_2] do
        ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, port, indication)
        assert ice_agent.local_cands |> Map.values() |> Enum.count(&(&1.base.type == :relay)) == 2
      end
    end
  end

  # Each Ta tick starts one gathering transaction; answer it from the server it
  # went to (a 401 first, then success) until every server has an allocation.
  defp allocate_on_every_turn_server(ice_agent, socket, rounds \\ 10)

  defp allocate_on_every_turn_server(ice_agent, _socket, 0), do: ice_agent

  defp allocate_on_every_turn_server(ice_agent, socket, rounds) do
    before = in_progress_turn_servers(ice_agent)
    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)

    ice_agent =
      case MapSet.to_list(MapSet.difference(in_progress_turn_servers(ice_agent), before)) do
        [{ip, port}] -> allocate_on(ice_agent, socket, ip, port)
        [] -> ice_agent
      end

    if ice_agent.gathering_transactions == %{},
      do: ice_agent,
      else: allocate_on_every_turn_server(ice_agent, socket, rounds - 1)
  end

  defp in_progress_turn_servers(ice_agent) do
    for {{_socket, addr}, %{state: :in_progress}} <- ice_agent.gathering_transactions,
        into: MapSet.new(),
        do: addr
  end

  defp allocate_on(ice_agent, socket, ip, port) do
    req = next_allocate_request(socket)
    resp = allocate_error_response(req.transaction_id)
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, ip, port, resp)

    req = next_allocate_request(socket)
    resp = relay_allocate_response(req.transaction_id, socket, port)
    ICEAgent.handle_udp(ice_agent, socket, ip, port, resp)
  end

  # An allocated relay candidate already sends CreatePermission on the shared
  # socket; skip anything that isn't an Allocate.
  defp next_allocate_request(socket) do
    assert packet = Transport.Mock.recv(socket)
    assert {:ok, req} = Message.decode(packet)

    if req.type == %Type{class: :request, method: :allocate},
      do: req,
      else: next_allocate_request(socket)
  end

  # Each server relays on its own port, so the two candidates aren't duplicates.
  defp relay_allocate_response(t_id, socket, turn_port) do
    {:ok, {sock_ip, sock_port}} = Transport.Mock.sockname(socket)

    Message.new(t_id, %Type{class: :success_response, method: :allocate}, [
      %XORRelayedAddress{address: @turn_relay_ip, port: @turn_relay_port + turn_port},
      %Lifetime{value: 600},
      %XORMappedAddress{address: sock_ip, port: sock_port}
    ])
    |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
    |> Message.encode()
  end

  describe "host to prefabricated srflx mapper" do
    alias ExICE.Priv.Candidate

    @ipv4 {10, 10, 10, 10}

    test "adds srflx candidate" do
      ice_agent =
        %ICEAgent{gathering_state: :complete} =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlled,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          host_to_srflx_ip_mapper: fn _ip -> @ipv4 end
        )
        |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
        |> ICEAgent.gather_candidates()

      assert [%Candidate.Srflx{base: %{address: @ipv4}}] = srflx_candidates(ice_agent)

      assert_receive {:ex_ice, _pid, {:new_candidate, host_cand}}
      assert_receive {:ex_ice, _pid, {:new_candidate, srflx_cand}}

      assert host_cand =~ "typ host"
      assert srflx_cand =~ "typ srflx"
    end

    test "works with STUN enabled" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlled,
          transport_module: Transport.Mock,
          if_discovery_module: IfDiscovery.MockSingle,
          ice_servers: [%{urls: "stun:192.168.0.3:19302"}],
          host_to_srflx_ip_mapper: fn _ip -> @ipv4 end
        )
        |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
        |> ICEAgent.gather_candidates()

      [%Candidate.Srflx{base: %{address: @ipv4, port: srflx_port}}] = srflx_candidates(ice_agent)

      [socket] = ice_agent.sockets

      # assert no transactions are started until handle_ta_timeout is called
      assert nil == Transport.Mock.recv(socket)

      # assert ice agent started gathering transaction by sending a binding request
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert packet = Transport.Mock.recv(socket)
      assert {:ok, req} = ExSTUN.Message.decode(packet)
      assert req.type.class == :request
      assert req.type.method == :binding

      resp =
        Message.new(req.transaction_id, %Type{class: :success_response, method: :binding}, [
          %XORMappedAddress{address: @ipv4, port: srflx_port}
        ])
        |> Message.encode()

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @stun_ip, @stun_port, resp)

      # assert there isn't new srflx candidate
      assert [%Candidate.Srflx{}] = srflx_candidates(ice_agent)
    end

    defp srflx_candidates(ice_agent) do
      ice_agent.local_cands
      |> Map.values()
      |> Enum.filter(&(&1.base.type == :srflx))
    end
  end

  test "relay ice_transport_policy" do
    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        transport_module: Transport.Mock,
        if_discovery_module: IfDiscovery.MockSingle,
        ice_servers: [%{urls: "stun:192.168.0.3:19302"}],
        ice_transport_policy: :relay
      )
      |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
      |> ICEAgent.gather_candidates()

    assert %{} == ice_agent.local_cands
    assert %{} == ice_agent.gathering_transactions
    assert [_socket] = ice_agent.sockets
    assert ice_agent.gathering_state == :complete
  end

  test "candidate fails to send data when ice is connected" do
    # 1. make ice agent connected
    # 2. replace candidate with the mock one that always fails to send  data
    # 3. assert that after unsuccessful data sending, ice_agent doesn't move to the failed state
    # even when there is only one pair

    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        if_discovery_module: IfDiscovery.MockSingle,
        transport_module: Transport.Mock
      )
      |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    assert ice_agent.gathering_state == :complete

    # make ice_agent connected
    ice_agent = connect(ice_agent)

    # replace candidate with the mock one
    [local_cand] = Map.values(ice_agent.local_cands)
    mock_cand = %Candidate.Mock{base: local_cand.base}
    ice_agent = %{ice_agent | local_cands: %{mock_cand.base.id => mock_cand}}

    # try to send some data
    ice_agent = ICEAgent.send_data(ice_agent, "somedata")

    # assert that the local candidate hasn't been closed and that the agent hasn't moved to a failed state
    assert [%{base: %{closed?: false}}] = Map.values(ice_agent.local_cands)
    assert ice_agent.state == :connected

    # assert that the local candidate's state was updated after the packet was discarded
    assert [
             %{
               state: :succeeded,
               packets_discarded_on_send: 1,
               bytes_discarded_on_send: 8
             }
           ] = Map.values(ice_agent.checklist)
  end

  test "relay connection" do
    remote_cand_ip = @remote_cand.address
    remote_cand_port = @remote_cand.port

    ice_agent =
      ICEAgent.new(
        controlling_process: self(),
        role: :controlling,
        if_discovery_module: IfDiscovery.MockSingle,
        transport_module: Transport.Mock,
        ice_servers: [
          %{
            urls: "turn:#{@turn_ip_str}:#{@turn_port}?transport=udp",
            username: @turn_username,
            credential: @turn_password
          }
        ],
        ice_transport_policy: :relay
      )
      |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
      |> ICEAgent.gather_candidates()
      |> ICEAgent.add_remote_candidate(@remote_cand)

    [socket] = ice_agent.sockets

    # create relay candidate
    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    req = read_allocate_request(socket)
    resp = allocate_error_response(req.transaction_id)
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)
    req = read_allocate_request(socket)
    resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
    ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

    # assert there is a new relay candidate
    assert %ExICE.Priv.Candidate.Relay{} =
             ice_agent.local_cands
             |> Map.values()
             |> Enum.find(&(&1.base.type == :relay))

    # assert client sends create permission request
    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    assert packet = Transport.Mock.recv(socket)
    assert {:ok, req} = ExSTUN.Message.decode(packet)
    assert req.type.class == :request
    assert req.type.method == :create_permission

    # send success response
    resp =
      Message.new(
        req.transaction_id,
        %Type{class: :success_response, method: :create_permission},
        []
      )
      |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
      |> Message.encode()

    ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

    # assert client sends ice binding request and channel bind request
    assert packet = Transport.Mock.recv(socket)
    assert {:ok, req} = ExSTUN.Message.decode(packet)
    assert req.type.class == :indication
    assert req.type.method == :send

    {:ok, %Data{value: data}} = Message.get_attribute(req, Data)
    {:ok, req} = ExSTUN.Message.decode(data)
    assert req.type.class == :request
    assert req.type.method == :binding

    assert packet = Transport.Mock.recv(socket)
    assert {:ok, channel_req} = ExSTUN.Message.decode(packet)
    assert channel_req.type.class == :request
    assert channel_req.type.method == :channel_bind

    # send binding success response
    resp =
      Message.new(req.transaction_id, %Type{class: :success_response, method: :binding}, [
        %XORMappedAddress{address: @turn_relay_ip, port: @turn_relay_port}
      ])
      |> Message.with_integrity(ice_agent.remote_pwd)
      |> Message.with_fingerprint()
      |> Message.encode()

    resp =
      Message.new(%Type{class: :indication, method: :data}, [
        %Data{value: resp},
        %XORPeerAddress{address: remote_cand_ip, port: remote_cand_port}
      ])
      |> Message.encode()

    ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

    # assert there is one succeeded pair
    assert [%CandidatePair{state: :succeeded}] = Map.values(ice_agent.checklist)

    # try to send some data
    ice_agent = ICEAgent.send_data(ice_agent, "somedata")

    # assert data has been sent
    assert packet = Transport.Mock.recv(socket)
    assert {:ok, indication} = ExSTUN.Message.decode(packet)
    assert indication.type.class == :indication
    assert indication.type.method == :send

    {:ok, %Data{value: "somedata"}} = Message.get_attribute(indication, Data)

    # try to receive some data
    indication =
      Message.new(%Type{class: :indication, method: :data}, [
        %Data{value: "someremotedata"},
        %XORPeerAddress{address: remote_cand_ip, port: remote_cand_port}
      ])
      |> Message.encode()

    ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, indication)
    assert_receive {:ex_ice, _pid, {:data, "someremotedata"}}

    # send channel bind success response
    channel_resp =
      Message.new(
        channel_req.transaction_id,
        %Type{class: :success_response, method: :channel_bind},
        []
      )
      |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
      |> Message.encode()

    ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, channel_resp)

    # try to once again send some data, this time it should be sent over channel
    _ice_agent = ICEAgent.send_data(ice_agent, "somedata")
    assert packet = Transport.Mock.recv(socket)
    assert nil == Transport.Mock.recv(socket)
    assert ExTURN.channel_data?(packet)
    assert <<_channel_number::16, _len::16, "somedata">> = packet
  end

  describe "restart" do
    setup do
      ice_agent =
        [aggressive_nomination: true]
        |> new_ice_agent()
        |> ICEAgent.set_remote_credentials("remoteufrag", "remotepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)
        |> connect()
        |> ICEAgent.end_of_candidates()

      assert ice_agent.state == :completed

      %{ice_agent: ice_agent}
    end

    test "with new remote credentials in failed state", %{ice_agent: ice_agent} do
      ice_agent = fail(ice_agent)
      {local_ufrag, local_pwd} = ICEAgent.get_local_credentials(ice_agent)

      ice_agent = ICEAgent.set_remote_credentials(ice_agent, "newufrag", "newpwd")

      assert ice_agent.state == :checking
      assert ice_agent.gathering_state == :new
      assert_received {:ex_ice, _pid, {:connection_state_change, :checking}}
      assert_received {:ex_ice, _pid, {:gathering_state_change, :new}}

      {new_local_ufrag, new_local_pwd} = ICEAgent.get_local_credentials(ice_agent)
      assert new_local_ufrag != local_ufrag
      assert new_local_pwd != local_pwd
      assert ice_agent.remote_ufrag == "newufrag"
      assert ice_agent.remote_pwd == "newpwd"

      assert ice_agent.sockets == []
      assert ice_agent.local_cands == %{}
      assert ice_agent.remote_cands == %{}
      assert ice_agent.checklist == %{}
      assert ice_agent.keepalives == %{}
      assert ice_agent.selected_pair_id == nil
      refute ice_agent.disconnected?
    end

    test "connects again after restarting from failed state", %{ice_agent: ice_agent} do
      [old_local_cand] = Map.values(ice_agent.local_cands)

      ice_agent =
        ice_agent
        |> fail()
        |> ICEAgent.set_remote_credentials("newufrag", "newpwd")
        |> ICEAgent.gather_candidates()

      assert [socket] = ice_agent.sockets
      assert {:ok, _sockname} = Transport.Mock.sockname(socket)
      assert [local_cand] = Map.values(ice_agent.local_cands)
      assert local_cand.base.id != old_local_cand.base.id
      assert_received {:ex_ice, _pid, {:new_candidate, _cand}}

      remote_cand =
        ExICE.Candidate.new(:host, address: {192, 168, 0, 2}, port: 8445, priority: 123)

      ice_agent =
        ice_agent
        |> ICEAgent.add_remote_candidate(remote_cand)
        |> connect()

      assert_received {:ex_ice, _pid, {:connection_state_change, :connected}}

      ice_agent = ICEAgent.send_data(ice_agent, "somedata")
      assert Transport.Mock.recv(socket) == "somedata"
    end

    test "with the same remote credentials in failed state is ignored", %{ice_agent: ice_agent} do
      ice_agent = fail(ice_agent)

      assert ice_agent == ICEAgent.set_remote_credentials(ice_agent, "remoteufrag", "remotepwd")
    end

    test "with restart/1 in failed state", %{ice_agent: ice_agent} do
      ice_agent = ice_agent |> fail() |> ICEAgent.restart()

      assert ice_agent.state == :checking
      assert ice_agent.gathering_state == :new
      assert ice_agent.remote_ufrag == nil
      assert_received {:ex_ice, _pid, {:connection_state_change, :checking}}
    end

    test "cancels keepalive timers of the previous session", %{ice_agent: ice_agent} do
      [pair] = Map.values(ice_agent.checklist)
      assert is_integer(Process.read_timer(pair.keepalive_timer))

      ice_agent = ICEAgent.set_remote_credentials(ice_agent, "newufrag", "newpwd")

      assert Process.read_timer(pair.keepalive_timer) == false
      assert ice_agent == ICEAgent.handle_keepalive_timeout(ice_agent, pair.id)
    end

    defp fail(ice_agent) do
      ice_agent = back_date(ice_agent, [:last_seen, :last_consent], ice_agent.failed_timeout)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)

      assert ice_agent.state == :failed
      assert_received {:ex_ice, _pid, {:connection_state_change, :failed}}
      flush_ice_mailbox()
      ice_agent
    end
  end

  describe "restart with TURN allocation" do
    setup do
      ice_agent =
        [
          aggressive_nomination: true,
          ice_transport_policy: :relay,
          ice_servers: [
            %{
              urls: "turn:#{@turn_ip_str}:#{@turn_port}?transport=udp",
              username: @turn_username,
              credential: @turn_password
            }
          ]
        ]
        |> new_ice_agent()
        |> ICEAgent.set_remote_credentials("someufrag", "somepwd")
        |> ICEAgent.gather_candidates()
        |> ICEAgent.add_remote_candidate(@remote_cand)
        |> relay_connect()

      %{ice_agent: ice_agent}
    end

    test "releases the allocation and allocates a new one when disconnected", %{
      ice_agent: ice_agent
    } do
      [socket] = ice_agent.sockets

      ice_agent = back_date(ice_agent, :last_seen, ice_agent.disconnected_timeout)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)
      assert_received {:ex_ice, _pid, {:connection_state_change, :disconnected}}

      ice_agent = ICEAgent.set_remote_credentials(ice_agent, "newufrag", "newpwd")
      assert_received {:ex_ice, _pid, {:connection_state_change, :checking}}

      assert_refresh_lifetime_0(Transport.Mock.recv(socket))
      assert Transport.Mock.recv(socket) == nil

      assert_allocates_again(ice_agent)
    end

    test "doesn't release the allocation twice when failed", %{ice_agent: ice_agent} do
      [socket] = ice_agent.sockets

      ice_agent = ICEAgent.end_of_candidates(ice_agent)
      assert ice_agent.state == :completed

      ice_agent = back_date(ice_agent, [:last_seen, :last_consent], ice_agent.failed_timeout)
      ice_agent = ICEAgent.handle_pair_timeout(ice_agent)
      assert ice_agent.state == :failed

      # sockets are closed and allocations are released when moving to the failed state
      assert_refresh_lifetime_0(Transport.Mock.recv(socket))
      assert Transport.Mock.recv(socket) == nil

      ice_agent = ICEAgent.set_remote_credentials(ice_agent, "newufrag", "newpwd")
      assert ice_agent.state == :checking
      assert Transport.Mock.recv(socket) == nil

      assert_allocates_again(ice_agent)
    end

    defp relay_connect(ice_agent) do
      [socket] = ice_agent.sockets

      ice_agent = allocate(ice_agent, socket)

      # create permission
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert {:ok, req} = ExSTUN.Message.decode(Transport.Mock.recv(socket))
      assert req.type.method == :create_permission

      resp =
        Message.new(
          req.transaction_id,
          %Type{class: :success_response, method: req.type.method},
          []
        )
        |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
        |> Message.encode()

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)

      # conn check sent in a send indication, followed by a channel bind request
      assert {:ok, send_ind} = ExSTUN.Message.decode(Transport.Mock.recv(socket))
      {:ok, %Data{value: data}} = Message.get_attribute(send_ind, Data)
      {:ok, req} = ExSTUN.Message.decode(data)
      assert req.type.method == :binding
      assert {:ok, channel_req} = ExSTUN.Message.decode(Transport.Mock.recv(socket))
      assert channel_req.type.method == :channel_bind

      resp =
        Message.new(req.transaction_id, %Type{class: :success_response, method: :binding}, [
          %XORMappedAddress{address: @turn_relay_ip, port: @turn_relay_port}
        ])
        |> Message.with_integrity(ice_agent.remote_pwd)
        |> Message.with_fingerprint()
        |> Message.encode()

      data_ind =
        Message.new(%Type{class: :indication, method: :data}, [
          %Data{value: resp},
          %XORPeerAddress{address: @remote_cand.address, port: @remote_cand.port}
        ])
        |> Message.encode()

      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, data_ind)

      assert ice_agent.state == :connected
      assert ice_agent.selected_pair_id != nil
      flush_ice_mailbox()
      ice_agent
    end

    defp allocate(ice_agent, socket) do
      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      req = read_allocate_request(socket)
      resp = allocate_error_response(req.transaction_id)
      ice_agent = ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)
      req = read_allocate_request(socket)
      resp = allocate_success_response(req.transaction_id, ice_agent.transport_module, socket)
      ICEAgent.handle_udp(ice_agent, socket, @turn_ip, @turn_port, resp)
    end

    defp assert_allocates_again(ice_agent) do
      ice_agent = ICEAgent.gather_candidates(ice_agent)
      assert_received {:ex_ice, _pid, {:gathering_state_change, :gathering}}
      [socket] = ice_agent.sockets

      ice_agent = allocate(ice_agent, socket)
      assert_received {:ex_ice, _pid, {:new_candidate, cand}}
      assert cand =~ "typ relay"

      ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
      assert ice_agent.gathering_state == :complete
      assert_received {:ex_ice, _pid, {:gathering_state_change, :complete}}
    end

    defp assert_refresh_lifetime_0(packet) do
      assert {:ok, req} = Message.decode(packet)
      assert req.type == %Type{class: :request, method: :refresh}
      assert {:ok, %Lifetime{value: 0}} = Message.get_attribute(req, Lifetime)
    end
  end

  describe "generate_credentials/0" do
    test "generates credentials without padding" do
      ice_agent =
        ICEAgent.new(
          controlling_process: self(),
          role: :controlling,
          if_discovery_module: IfDiscovery.MockSingle,
          transport_module: Transport.Mock
        )

      refute String.contains?(ice_agent.local_ufrag, "=")
      refute String.contains?(ice_agent.local_pwd, "=")
      assert byte_size(ice_agent.local_ufrag) == 4
      assert byte_size(ice_agent.local_pwd) == 22
    end
  end

  defp connect(ice_agent) do
    [socket] = ice_agent.sockets
    [remote_cand] = Map.values(ice_agent.remote_cands)

    ice_agent = ICEAgent.handle_ta_timeout(ice_agent)
    req = read_binding_request(socket, ice_agent.remote_pwd)

    resp =
      binding_response(
        req.transaction_id,
        ice_agent.transport_module,
        socket,
        ice_agent.remote_pwd
      )

    ice_agent =
      ICEAgent.handle_udp(
        ice_agent,
        socket,
        remote_cand.address,
        remote_cand.port,
        resp
      )

    assert [%CandidatePair{state: :succeeded}] = Map.values(ice_agent.checklist)
    assert ice_agent.state == :connected
    ice_agent
  end

  defp binding_indication() do
    Message.new(%Type{class: :indication, method: :binding}) |> Message.encode()
  end

  defp binding_request(role, tiebreaker, local_ufrag, remote_ufrag, remote_pwd, opts \\ []) do
    ice_attrs =
      if role == :controlled do
        [%ICEControlling{tiebreaker: tiebreaker + 1}, %UseCandidate{}]
      else
        [%ICEControlled{tiebreaker: tiebreaker - 1}]
      end

    attrs =
      [
        %Username{value: "#{remote_ufrag}:#{local_ufrag}"},
        %Priority{priority: opts[:priority] || 1234}
      ] ++ ice_attrs

    request =
      Message.new(%Type{class: :request, method: :binding}, attrs)
      |> Message.with_integrity(remote_pwd)
      |> Message.with_fingerprint()

    Message.encode(request)
  end

  defp binding_response(t_id, transport_module, socket, remote_pwd) do
    {:ok, {sock_ip, sock_port}} = transport_module.sockname(socket)

    Message.new(t_id, %Type{class: :success_response, method: :binding}, [
      %XORMappedAddress{address: sock_ip, port: sock_port}
    ])
    |> Message.with_integrity(remote_pwd)
    |> Message.with_fingerprint()
    |> Message.encode()
  end

  defp allocate_error_response(t_id) do
    Message.new(t_id, %Type{class: :error_response, method: :allocate}, [
      %Realm{value: @turn_realm},
      %Nonce{value: @turn_nonce},
      %ErrorCode{code: 401}
    ])
    |> Message.encode()
  end

  defp allocate_success_response(t_id, transport_module, socket) do
    {:ok, {sock_ip, sock_port}} = transport_module.sockname(socket)

    Message.new(t_id, %Type{class: :success_response, method: :allocate}, [
      %XORRelayedAddress{address: @turn_relay_ip, port: @turn_relay_port},
      %Lifetime{value: 600},
      %XORMappedAddress{address: sock_ip, port: sock_port}
    ])
    |> Message.with_integrity(Message.lt_key(@turn_username, @turn_password, @turn_realm))
    |> Message.encode()
  end

  defp read_allocate_request(socket) do
    assert packet = Transport.Mock.recv(socket)
    assert {:ok, req} = ExSTUN.Message.decode(packet)
    assert req.type.class == :request
    assert req.type.method == :allocate
    req
  end
end
