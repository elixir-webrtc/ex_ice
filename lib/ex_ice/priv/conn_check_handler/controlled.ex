# credo:disable-for-this-file Credo.Check.Refactor.CyclomaticComplexity
defmodule ExICE.Priv.ConnCheckHandler.Controlled do
  @moduledoc false
  @behaviour ExICE.Priv.ConnCheckHandler

  require Logger

  alias ExICE.Priv.{CandidatePair, Checklist, ICEAgent}
  alias ExICE.Priv.Attribute.UseCandidate

  @impl true
  def handle_conn_check_request(ice_agent, pair, msg, nil) do
    # TODO use triggered check queue
    case Checklist.find_pair(ice_agent.checklist, pair) do
      nil when ice_agent.state == :failed ->
        Logger.warning("""
        Received conn check request for non-existing pair in unexpected state: #{ice_agent.state}. Ignoring\
        """)

        ice_agent

      nil when ice_agent.state == :completed ->
        add_pair_in_completed(ice_agent, %{pair | requests_received: 1}, msg)

      nil when ice_agent.state in [:new, :checking, :connected] ->
        Logger.debug("Adding new candidate pair: #{inspect(pair)}")
        pair = %{pair | requests_received: 1}
        checklist = Map.put(ice_agent.checklist, pair.id, pair)
        ice_agent = %{ice_agent | checklist: checklist}
        ICEAgent.send_binding_success_response(ice_agent, pair, msg)

      %CandidatePair{} = checklist_pair ->
        cond do
          ice_agent.state == :failed ->
            r_pair = resolve_pair(ice_agent, checklist_pair)

            r_pair = %{
              r_pair
              | last_seen: pair.last_seen,
                requests_received: r_pair.requests_received + 1
            }

            put_in(ice_agent.checklist[r_pair.id], r_pair)

          checklist_pair.state == :failed and ice_agent.state == :completed ->
            r_pair = resolve_pair(ice_agent, checklist_pair)

            r_pair = %{
              r_pair
              | last_seen: pair.last_seen,
                requests_received: r_pair.requests_received + 1
            }

            put_in(ice_agent.checklist[r_pair.id], r_pair)

          checklist_pair.state == :failed ->
            r_pair = resolve_pair(ice_agent, checklist_pair)

            r_pair = %{
              r_pair
              | state: :waiting,
                last_seen: pair.last_seen,
                requests_received: r_pair.requests_received + 1
            }

            ice_agent = put_in(ice_agent.checklist[r_pair.id], r_pair)
            ICEAgent.send_binding_success_response(ice_agent, r_pair, msg)

          true ->
            r_pair = resolve_pair(ice_agent, checklist_pair)

            r_pair = %{
              r_pair
              | last_seen: pair.last_seen,
                requests_received: r_pair.requests_received + 1
            }

            ice_agent = put_in(ice_agent.checklist[r_pair.id], r_pair)

            ice_agent
            |> ICEAgent.send_binding_success_response(r_pair, msg)
            |> maybe_send_triggered_check(r_pair)
        end
    end
  end

  @impl true
  def handle_conn_check_request(ice_agent, pair, msg, %UseCandidate{}) do
    # TODO use triggered check queue
    case Checklist.find_pair(ice_agent.checklist, pair) do
      nil when ice_agent.state == :failed ->
        Logger.warning("""
        Received conn check request for non-existing pair in unexpected state: #{ice_agent.state}. Ignoring\
        """)

        ice_agent

      nil when ice_agent.state == :completed ->
        add_pair_in_completed(ice_agent, %{pair | nominate?: true, requests_received: 1}, msg)

      nil when ice_agent.state in [:new, :checking, :connected] ->
        Logger.debug("""
        Adding new candidate pair that will be nominated after \
        successful conn check: #{inspect(pair.id)}\
        """)

        pair = %{pair | nominate?: true, requests_received: 1}
        checklist = Map.put(ice_agent.checklist, pair.id, pair)

        ice_agent = %{ice_agent | checklist: checklist}
        ICEAgent.send_binding_success_response(ice_agent, pair, msg)

      %CandidatePair{state: :succeeded} = checklist_pair when ice_agent.state != :failed ->
        discovered_pair = Map.fetch!(ice_agent.checklist, checklist_pair.discovered_pair_id)

        discovered_pair = %{
          discovered_pair
          | last_seen: pair.last_seen,
            requests_received: discovered_pair.requests_received + 1
        }

        ice_agent = put_in(ice_agent.checklist[discovered_pair.id], discovered_pair)

        if ice_agent.selected_pair_id != discovered_pair.id do
          Logger.debug("Nomination request on pair: #{discovered_pair.id}.")
          update_nominated_flag(ice_agent, discovered_pair.id, true)
        else
          ice_agent
        end
        |> ICEAgent.send_binding_success_response(discovered_pair, msg)

      %CandidatePair{state: :failed} = checklist_pair
      when ice_agent.state not in [:completed, :failed] ->
        r_pair = resolve_pair(ice_agent, checklist_pair)

        Logger.debug("""
        Nomination request on failed pair. Re-scheduling pair for conn-check.
        We will nominate pair once conn check passes.
        Pair: #{inspect(pair.id)}
        """)

        r_pair = %{
          r_pair
          | nominate?: true,
            last_seen: pair.last_seen,
            state: :waiting,
            requests_received: r_pair.requests_received + 1
        }

        ice_agent = put_in(ice_agent.checklist[r_pair.id], r_pair)
        ICEAgent.send_binding_success_response(ice_agent, r_pair, msg)

      %CandidatePair{} = checklist_pair when ice_agent.state not in [:completed, :failed] ->
        Logger.debug("""
        Nomination request on pair that hasn't been verified yet.
        We will nominate pair once conn check passes.
        Pair: #{inspect(checklist_pair.id)}
        """)

        checklist_pair = %{
          checklist_pair
          | nominate?: true,
            last_seen: pair.last_seen,
            requests_received: checklist_pair.requests_received + 1
        }

        ice_agent = put_in(ice_agent.checklist[checklist_pair.id], checklist_pair)
        ICEAgent.send_binding_success_response(ice_agent, checklist_pair, msg)

      %CandidatePair{state: state} = checklist_pair
      when ice_agent.state == :completed and state in [:waiting, :in_progress] ->
        Logger.debug("""
        Nomination request on pair that hasn't been verified yet in state completed.
        Sending triggered check. We will nominate pair once conn check passes.
        Pair: #{inspect(checklist_pair.id)}
        """)

        checklist_pair = %{
          checklist_pair
          | nominate?: true,
            last_seen: pair.last_seen,
            requests_received: checklist_pair.requests_received + 1
        }

        ice_agent = put_in(ice_agent.checklist[checklist_pair.id], checklist_pair)

        ice_agent
        |> ICEAgent.send_binding_success_response(checklist_pair, msg)
        |> ICEAgent.send_triggered_check(checklist_pair.id)

      %CandidatePair{} = checklist_pair ->
        r_pair = resolve_pair(ice_agent, checklist_pair)

        r_pair = %{
          r_pair
          | last_seen: pair.last_seen,
            requests_received: r_pair.requests_received + 1
        }

        put_in(ice_agent.checklist[r_pair.id], r_pair)
    end
  end

  @impl true
  def update_nominated_flag(ice_agent, _pair_id, false), do: ice_agent

  @impl true
  def update_nominated_flag(ice_agent, pair_id, true) do
    Logger.debug("Nomination succeeded, pair: #{pair_id}")

    pair = Map.fetch!(ice_agent.checklist, pair_id)
    pair = %{pair | nominate?: false, nominated?: true}

    checklist = Map.put(ice_agent.checklist, pair.id, pair)
    ice_agent = %{ice_agent | checklist: checklist}

    cond do
      ice_agent.selected_pair_id == nil ->
        Logger.debug("Selecting pair: #{pair_id}")

        %{
          ice_agent
          | selected_pair_id: pair.id,
            selected_candidate_pair_changes: ice_agent.selected_candidate_pair_changes + 1
        }

      pair.id != ice_agent.selected_pair_id ->
        selected_pair = Map.fetch!(ice_agent.checklist, ice_agent.selected_pair_id)

        if pair.priority >= selected_pair.priority do
          Logger.debug("""
          Selecting new pair with higher priority. \
          New pair: #{pair_id}, old pair: #{ice_agent.selected_pair_id}.\
          """)

          %{
            ice_agent
            | selected_pair_id: pair.id,
              selected_candidate_pair_changes: ice_agent.selected_candidate_pair_changes + 1
          }
        else
          Logger.debug("Not selecting a new pair as it has lower priority.")
          ice_agent
        end

      true ->
        Logger.debug("Not selecting a new pair as it has the same id")
        ice_agent
    end
  end

  # RFC 8445, sec. 7.3.1.4: a binding request on a pair that is not in the checklist
  # creates a new pair and triggers a conn check on it, also in the completed state.
  # This happens e.g. when the remote side's NAT changes its mapping in the middle of a session:
  # the remote side keeps sending binding requests (consent freshness, RFC 7675) and data
  # on what it considers the same pair, but they now arrive from a new transport address.
  # We have to respond, so the remote side doesn't lose consent, and verify the new pair,
  # so we can switch to it once it's nominated.
  defp add_pair_in_completed(ice_agent, pair, msg) do
    Logger.debug("""
    Received conn check request for non-existing pair in state completed. \
    Adding new candidate pair and sending triggered check. Pair: #{inspect(pair.id)}\
    """)

    ice_agent = put_in(ice_agent.checklist[pair.id], pair)

    ice_agent
    |> ICEAgent.send_binding_success_response(pair, msg)
    |> ICEAgent.send_triggered_check(pair.id)
  end

  defp maybe_send_triggered_check(%{state: :completed} = ice_agent, %{state: state} = pair)
       when state in [:waiting, :in_progress] do
    ICEAgent.send_triggered_check(ice_agent, pair.id)
  end

  defp maybe_send_triggered_check(ice_agent, _pair), do: ice_agent

  defp resolve_pair(ice_agent, pair) do
    (pair.discovered_pair_id && Map.fetch!(ice_agent.checklist, pair.discovered_pair_id)) || pair
  end
end
