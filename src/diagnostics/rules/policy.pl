%% SPDX-License-Identifier: MIT
%%
%% What a Pod's recent NetworkPolicy drops mean. Lisp groups the drops a node
%% reported for one Pod and states the NetworkPolicies of its namespace as they
%% are now; these rules decide whether those policies admit each kind of
%% traffic, and so whether a drop is the policy doing its job, a node that had
%% not caught up with a new Pod, or a dataplane that disagrees with its policy.

%% The Pod asked about is self; a peer is pod(Namespace, Name) or address(Text).
%% A namespace's labels are those of namespace(Name).
:- dynamic pod_finished/1.               % pod_finished(Phase)
:- dynamic own_namespace/1.
:- dynamic label_of/3.                   % label_of(Who, Key, Value)
:- dynamic named_port/4.                 % named_port(Who, Name, Protocol, Number)
:- dynamic in_block/2.                   % in_block(Peer, Block): its address is in the block's CIDR and none of its exceptions

%% One kind of drop: G names it.
:- dynamic drop/5.                       % drop(G, Direction, Peer, Port, Protocol); Port is none for ICMP
:- dynamic recorded/2.                   % recorded(G, Policies): the policies the node named, maybe []
:- dynamic drop_count/3.                 % drop_count(G, Packets, Connections)
:- dynamic drop_last/3.                  % drop_last(G, Time, SecondsAgo): the latest drop
:- dynamic drop_first/2.                 % drop_first(G, Time)
:- dynamic drop_span/2.                  % drop_span(G, Seconds): from the first drop to the last
:- dynamic peer_started/2.               % peer_started(G, Seconds): the peer Pod started Seconds before the first drop

%% The namespace's NetworkPolicies, read now. With policies_read absent the
%% list could not be read, and nothing is said of what the policies admit.
:- dynamic policies_read/0.
:- dynamic policy/2.                     % policy(Name, Directions): the directions it isolates, "ingress" and "egress"
:- dynamic policy_selects/2.                    % policy_selects(Policy, Selector)
:- dynamic label_selector/1, invalid/1.        % a selector, and one the API would refuse, which matches nothing
:- dynamic requirement/2.                % requirement(Selector, has(K,V) | in(K,Vs) | not_in(K,Vs) | exists(K) | absent(K))
:- dynamic policy_rule/3.                % policy_rule(Policy, Direction, Rule)
:- dynamic rule_any_peer/1, rule_any_port/1.
:- dynamic rule_peer/2.                  % rule_peer(Rule, pods(PodSelector, NamespaceSelector) | block(Block)); any or own for an absent selector
:- dynamic rule_port/4.                  % rule_port(Rule, Protocol, From, To); From is named(Name) for a named port

%% selector_matches(+Selector, +Who): an empty selector matches everything; any stands
%% for an absent one.
selector_matches(any, _) :- !.
selector_matches(Selector, Who) :-
    label_selector(Selector),
    \+ invalid(Selector),
    forall(requirement(Selector, Requirement), requirement_met(Requirement, Who)).

requirement_met(has(Key, Value), Who) :- label_of(Who, Key, Value).
requirement_met(in(Key, Values), Who) :- label_of(Who, Key, Value), memberchk(Value, Values).
requirement_met(not_in(Key, Values), Who) :- \+ ( label_of(Who, Key, Value), memberchk(Value, Values) ).
requirement_met(exists(Key), Who) :- label_of(Who, Key, _).
requirement_met(absent(Key), Who) :- \+ label_of(Who, Key, _).

%% isolates(?Policy, ?Direction): Policy selects the Pod and isolates it that way.
isolates(Policy, Direction) :-
    policy(Policy, Directions),
    member(Direction, Directions),
    policy_selects(Policy, Selector),
    selector_matches(Selector, self).

%% admits(?Policy, +G): one of Policy's rules lets G's traffic through. Traffic
%% passes when any policy that isolates the Pod admits it.
admits(Policy, G) :-
    drop(G, Direction, Peer, Port, Protocol),
    isolates(Policy, Direction),
    policy_rule(Policy, Direction, Rule),
    peer_allowed(Rule, Peer),
    destination(Direction, Peer, Destination),
    port_allowed(Rule, Destination, Port, Protocol).

destination("ingress", _, self).
destination("egress", Peer, Peer).

peer_allowed(Rule, _) :- rule_any_peer(Rule), !.
peer_allowed(Rule, pod(Namespace, Name)) :-
    rule_peer(Rule, pods(PodSelector, NamespaceSelector)),
    namespace_allowed(NamespaceSelector, Namespace),
    selector_matches(PodSelector, pod(Namespace, Name)).
peer_allowed(Rule, Peer) :-
    rule_peer(Rule, block(Block)),
    in_block(Peer, Block).

%% A rule without a namespaceSelector means the policy's own namespace.
namespace_allowed(own, Namespace) :- !, own_namespace(Namespace).
namespace_allowed(Selector, Namespace) :- selector_matches(Selector, namespace(Namespace)).

port_allowed(Rule, _, _, _) :- rule_any_port(Rule), !.
port_allowed(Rule, _, Port, Protocol) :-
    number(Port),
    rule_port(Rule, Protocol, From, To),
    number(From),
    Port >= From, Port =< To.
port_allowed(Rule, Destination, Port, Protocol) :-
    number(Port),
    rule_port(Rule, Protocol, named(Name), _),
    named_port(Destination, Name, Protocol, Port).

%% allowed_now(+G, -Because): the policies as they are now let G through:
%% admitted_by(Policies), or not_isolated when no policy isolates the Pod that way.
allowed_now(G, Because) :-
    policies_read,
    drop(G, Direction, _, _, _),
    (   \+ isolates(_, Direction)
    ->  Because = not_isolated
    ;   findall(Policy, admits(Policy, G), Found),
        sort(Found, Policies),
        Policies \== [],
        Because = admitted_by(Policies)
    ).

%% isolating(+G, -Policies): who isolates the Pod for G: what the node
%% recorded, else what does now.
isolating(G, Policies) :- recorded(G, Policies), Policies \== [], !.
isolating(G, Policies) :-
    policies_read,
    drop(G, Direction, _, _, _),
    findall(Policy, isolates(Policy, Direction), Found),
    sort(Found, Policies).

%% A neighbour's link-local discovery chatter, which an isolated Pod drops by design.
discovery(G) :-
    drop(G, _, address(Address), Port, Protocol),
    string_lower(Address, Lower),
    sub_string(Lower, 0, _, _, "fe80:"),
    ( Protocol == "ICMPv6" -> true ; Protocol == "UDP", discovery_port(Port, _) ).

discovery_port(5353, "mDNS").
discovery_port(3702, "WS-Discovery").
discovery_port(5355, "LLMNR").
discovery_port(1900, "SSDP").

%% A node learns of a new Pod's address a little after it starts; until then
%% the Pod is no one a policy names (podster-auf).
new_peer_window(30).
%% Drops that stopped this long ago are history.
quiet_after(600).

%% drop_verdict(?G, ?Code): what G's drops are. Every group has exactly one.
drop_verdict(G, Code) :-
    drop(G, _, _, _, _),
    \+ discovery(G),
    once(verdict_of(G, Code)).

%% The policies the node named are all gone: what dropped it has since been deleted.
verdict_of(G, "network-policy-drops-policy-gone") :-
    policies_read,
    recorded(G, Recorded), Recorded \== [],
    \+ ( member(Policy, Recorded), policy(Policy, _) ).
verdict_of(G, "network-policy-drops-new-peer") :-
    allowed_now(G, _),
    peer_started(G, Seconds),
    new_peer_window(Window),
    Seconds =< Window.
verdict_of(G, "network-policy-drops-stopped") :-
    allowed_now(G, _),
    drop_last(G, _, Ago),
    quiet_after(Quiet),
    Ago >= Quiet.
verdict_of(G, "network-policy-drops-contradict") :-
    allowed_now(G, _).
verdict_of(_, "network-policy-drops").

%% pod_drops(?Code, ?Details): the notes that stand for several kinds of drop.
%% A finished Pod's drops are one note, and so is discovery chatter; each other
%% kind of drop is a finding of its own, by drop_verdict/2 and drop_text/4.
pod_drops("network-policy-drops-finished", [Phase, Packets, Peers]) :-
    pod_finished(Phase),
    findall(N, drop_count(_, N, _), Counts), Counts \== [],
    sum_list(Counts, Packets),
    distinct_peers(_, Peers).
pod_drops("network-policy-drops-discovery", [Packets, Kinds, Neighbours]) :-
    \+ pod_finished(_),
    findall(G, discovery(G), Found), sort(Found, Groups), Groups \== [],
    findall(N, ( member(G, Groups), drop_count(G, N, _) ), Counts),
    sum_list(Counts, Packets),
    findall(Kind, ( member(G, Groups), discovery_kind(G, Kind) ), AllKinds),
    list_to_set(AllKinds, Kinds),
    findall(P, ( member(G, Groups), drop(G, _, P, _, _) ), AllPeers),
    sort(AllPeers, Distinct), length(Distinct, Neighbours).

discovery_kind(G, Kind) :- drop(G, _, _, Port, "UDP"), discovery_port(Port, Kind), !.
discovery_kind(G, Protocol) :- drop(G, _, _, _, Protocol).

distinct_peers(_, Count) :-
    findall(P, drop(_, _, P, _, _), All), sort(All, Distinct), length(Distinct, Count).

%% verdict_policies(+Code, +G, -Policies): the policies a finding names.
verdict_policies("network-policy-drops", G, Policies) :- !,
    ( isolating(G, Policies) -> true ; Policies = [] ).
verdict_policies("network-policy-drops-policy-gone", G, Policies) :- !,
    recorded(G, Policies).
verdict_policies(_, G, Policies) :-
    allowed_now(G, Because),
    ( Because = admitted_by(Policies) -> true ; Policies = [] ).

%% traffic(+G, -Text): "1 connection (4 packets) from cave/cave-0 over TCP on
%% port 5432 (PostgreSQL)". A TCP connection retries its first packet, so one
%% connection is several drops.
traffic(G, Text) :-
    drop(G, Direction, Peer, Port, Protocol),
    drop_count(G, Packets, Connections),
    drop_amount(Protocol, Packets, Connections, Amount),
    ( Direction == "ingress" -> Way = "from" ; Way = "to" ),
    peer_text(Peer, Who),
    port_text(Port, Protocol, Where),
    format(string(Text), "~w ~w ~w over ~w~w", [Amount, Way, Who, Protocol, Where]).

drop_amount("TCP", Packets, Connections, Text) :-
    Connections > 0, !,
    plural(Connections, "connection", Counted),
    (   Packets > Connections
    ->  format(string(Text), "~w (~w packets)", [Counted, Packets])
    ;   Text = Counted
    ).
drop_amount(_, Packets, _, Text) :- plural(Packets, "packet", Text).

plural(1, Word, Text) :- !, format(string(Text), "1 ~w", [Word]).
plural(N, Word, Text) :- format(string(Text), "~w ~ws", [N, Word]).

peer_text(pod(Namespace, Name), Text) :- !, format(string(Text), "~w/~w", [Namespace, Name]).
peer_text(address(Address), Address).

port_text(none, _, "") :- !.
port_text(Port, "TCP", Text) :-
    database_port(Port, Database), !,
    format(string(Text), " on port ~w (~w)", [Port, Database]).
port_text(Port, _, Text) :- format(string(Text), " on port ~w", [Port]).

%% A program that can't reach its database fails, so these drops come first.
database_port(5432, "PostgreSQL").
database_port(3306, "MySQL").
database_port(6379, "Redis").
database_port(27017, "MongoDB").
database_port(9042, "Cassandra").
database_port(1433, "SQL Server").
database_port(1521, "Oracle").
database_port(2379, "etcd").
database_port(5984, "CouchDB").
database_port(9200, "Elasticsearch").

weighty(G) :- drop(G, _, _, Port, "TCP"), database_port(Port, _).

%% window(+G, -Text): when the drops were, as timestamps the report turns into ages.
window(G, Text) :-
    drop_first(G, First), drop_span(G, Span), Span > 0, Span < 60, !,
    format(string(Text), "at ~w, over ~w s", [First, Span]).
window(G, Text) :-
    drop_first(G, First), drop_last(G, Last, _), First \== Last, !,
    format(string(Text), "between ~w and ~w", [First, Last]).
window(G, Text) :-
    drop_last(G, Last, _), !,
    format(string(Text), "at ~w", [Last]).
window(_, "recently").

%% started_text(+G, -Text): how soon after the peer started the drops began.
started_text(G, Text) :-
    peer_started(G, Seconds),
    drop(G, _, Peer, _, _),
    peer_text(Peer, Who),
    format(string(Text), "~w s after ~w started", [Seconds, Who]).

%% drop_explanation(?Code, ?Severity, ?Summary, ?Step): Lisp format strings.
%% Summary takes the Pod's name and then the details; for one kind of drop
%% they are drop_text/4's. Step takes the step drop_text/4 gives, and for the
%% notes the Pod's namespace and name.
drop_explanation("network-policy-drops", "warning",
    "Pod ~A: NetworkPolicy dropped ~A ~A.~A",
    "If this traffic should pass, add a rule allowing it to one of these policies, or check that the peer's labels and namespace match an existing rule. ~A").
drop_explanation("network-policy-drops-contradict", "warning",
    "Pod ~A: the node dropped ~A ~A, yet ~A. The node enforced something other than the policies the API holds.",
    "If it goes on, the node's policy maps are stale, which is a fault in gr8s, not in the policies. ~A").
drop_explanation("network-policy-drops-new-peer", "past",
    "Pod ~A: the node dropped ~A ~A, ~A and before the node had learned its address; ~A.",
    "Nothing, unless it recurs: a program should retry a first connection that fails. ~A").
drop_explanation("network-policy-drops-stopped", "past",
    "Pod ~A: NetworkPolicy dropped ~A ~A, and ~A. The policies or the peer's labels have most likely changed since.",
    "Nothing, unless it recurs. ~A").
drop_explanation("network-policy-drops-policy-gone", "past",
    "Pod ~A: NetworkPolicy dropped ~A ~A, and ~A, which dropped it, no longer ~A.",
    "Nothing, unless it recurs. ~A").
drop_explanation("network-policy-drops-finished", "advisory",
    "Pod ~A has finished (~A), yet NetworkPolicy dropped ~D packet~:P at its address from ~D peer~:P: its network is still in place.",
    "Nothing for the Pod itself. Deleting it frees its address: kubectl -n ~A delete pod ~A.").
drop_explanation("network-policy-drops-discovery", "advisory",
    "Pod ~A: NetworkPolicy dropped ~D link-local discovery packet~:P (~{~A~^, ~}) from ~D neighbour~:P, as an isolated Pod does.",
    "Nothing, unless the Pod relies on link-local discovery. ~A").

%% drop_text(+Code, +G, -Arguments, -Step): what fills a finding's summary after the
%% Pod's name, and its step.
drop_text("network-policy-drops", G, [Traffic, Window, Tail], Step) :-
    traffic(G, Traffic), window(G, Window),
    (   isolating(G, Policies), Policies \== []
    ->  policy_names(Policies, Names),
        (   policies_read
        ->  verb(Policies, "allows", "allow", Verb),
            format(string(Tail), " It is isolated by ~w, which ~w none of this.", [Names, Verb])
        ;   format(string(Tail), " It is isolated by ~w.", [Names])
        )
    ;   Tail = " The drops don't say which policies isolated it, and those of its namespace could not be read."
    ),
    observe_step(Step).
drop_text("network-policy-drops-contradict", G, [Traffic, Window, Now], Step) :-
    traffic(G, Traffic), window(G, Window), now_text(G, Now), observe_step(Step).
drop_text("network-policy-drops-new-peer", G, [Traffic, Window, Started, Now], Step) :-
    traffic(G, Traffic), window(G, Window), started_text(G, Started),
    now_text(G, Now), observe_step(Step).
drop_text("network-policy-drops-policy-gone", G, [Traffic, Window, Names, Verb], Step) :-
    traffic(G, Traffic), window(G, Window),
    recorded(G, Recorded), policy_names(Recorded, Names), verb(Recorded, "exists", "exist", Verb),
    observe_step(Step).
drop_text("network-policy-drops-stopped", G, [Traffic, Window, Now], Step) :-
    traffic(G, Traffic), window(G, Window), now_text(G, Now), observe_step(Step).

now_text(G, Text) :-
    allowed_now(G, Because),
    (   Because = admitted_by(Policies)
    ->  policy_names(Policies, Names), verb(Policies, "admits", "admit", Verb),
        format(string(Text), "~w ~w it now", [Names, Verb])
    ;   Text = "no NetworkPolicy isolates the Pod that way now"
    ).

policy_names([Only], Only) :- !.
policy_names(Policies, Text) :- atomic_list_concat(Policies, ', ', Atom), atom_string(Atom, Text).

verb([_], One, _, One) :- !.
verb(_, _, Many, Many).

:- dynamic observe_command/1.            % observe_command(Text): how to watch this Pod's drops
observe_step(Step) :-
    observe_command(Command), !,
    format(string(Step), "~w shows the drops as they happen.", [Command]).
observe_step("").
