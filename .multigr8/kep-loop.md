# KEP loop: document, prioritize, implement, toward Kubernetes v1.37

Start it with:

```
/loop Do one iteration of the KEP loop in .multigr8/kep-loop.md, then schedule the next.
```

Each iteration does **one unit of work**, then ends: one release documented, or the
work list built, or one work item implemented and merged. Read
[lessons.md](lessons.md) and [docs/kep-coverage.md](../docs/kep-coverage.md) first.
They hold the state. Don't rely on memory of earlier iterations.

The maintainer has authorized committing, pushing and merging into `atgreen/gr8s`
without asking. Every change still goes through a pull request, squash-merged.
A pull request that changes code waits for green CI. One that changes only
documentation (`docs/`, `.multigr8/`, `scripts/kep-coverage/`) merges at once: CI
builds and tests the Lisp, which it doesn't touch. Never push to `main` directly,
and never force-push a branch someone else is working on.

## Phase 1: document (while releases remain)

If `docs/kep-coverage.md` has a release not yet reviewed, and none of the stop rules
below has fired, document the next older release, following "Documenting a release"
in lessons.md:

- gates from that release's own source;
- one entry per GA KEP, with scope, status, evidence and what is missing;
- smaller differences noticed;
- one pull request, merged at once (documentation only).

Hand KEP reading to read-only agents if it helps. They must not build; check their
main claims against the code yourself before writing them down.

Stop documenting, and say why in the document, when:

- the review reaches v1.13 (there are no KEPs before v1.14); or
- two releases in a row have nothing partial or missing in scope; or
- what is left in scope is only what gr8s replaces on purpose.

## Phase 2: prioritize (once, then on each change)

When documentation has stopped and `docs/kep-coverage.md` has no **Work list**
section, build one and merge it on its own. Keep it current afterwards: tick items
off, and add gaps that turn up.

Every partial or missing entry from every release goes in, judged against **v1.37
behaviour**:

- Implement what a v1.37 cluster does, not what the KEP first proposed. If a later
  KEP replaced it, or upstream removed or redesigned it (an API version, a gate
  removed without going GA, a field dropped), implement the v1.37 form or nothing.
  Check against the v1.37.2 source and API, not the old README.
- Leave out what gr8s replaces on purpose ([gaps](../docs/k3s-gap-inventory.md),
  [security deviations](../docs/security-deviations.md)). Where a difference looks
  deliberate but isn't written down, add "record as deliberate" as an item, not an
  implementation.

Rank by:

1. **Security:** authorization, isolation and validation gaps a tenant could use.
   For example, ClusterTrustBundle `attest`, `podInfoOnMount`, Job status
   validation, MutatingAdmissionPolicy reinvocation, user namespace ID ranges.
2. **Silent misbehaviour:** fields accepted and stored with no effect, and state
   that is wrong.
3. **Common workloads:** what Helm charts, operators and kubectl users hit.
4. **Completeness:** metrics, status fields, rare options.

Within a tier, prefer small, self-contained items. Give each item an id (W1, W2,
...), the KEP, a one-line goal, the files involved and a size (S, M or L). Split
L items before starting them.

## Phase 3: implement (one item per iteration)

Take the highest-ranked open item:

1. Branch from current `main` (`git fetch`; `make deps` if `ocicl.csv` changed).
2. Read the KEP README and the v1.37.2 upstream code for the exact behaviour:
   validation messages, defaults, status, edge cases. Match upstream wording where
   clients or tests compare it.
3. Implement it, with FiveAM tests named for the behaviour. Put new upstream-parity
   tests in the suite of the area they cover, or in `tests/upstream-parity-test.lisp`.
4. Build and run the test files you touched locally, one build at a time (see
   lessons.md). Fix every new warning.
5. Update `docs/kep-coverage.md`: move the entry to Implemented with evidence, or
   say what is still missing. Update the Work list and the CHANGELOG.
6. Open the pull request with the REST API, wait for CI, read the logs of any
   failure and fix it, then squash-merge. The pull request's body ends with the
   Claude Code line.
7. Add anything a later iteration should know to lessons.md, in the same pull
   request.

If an item is blocked (it needs the maintainer, or a host feature the sandbox
lacks, such as root, SELinux or openssl), mark it blocked in the Work list with the
reason, and take the next.

## Pacing and stopping

- After each iteration, schedule the next soon (about 60 to 300 seconds) if there
  is work left. While waiting on CI, wake about when the run should finish
  (CI takes about 20 minutes), not more often.
- End the loop and report to the maintainer when the Work list has nothing open
  but blocked or maintainer-decision items. Also end it after three iterations in
  a row that couldn't merge anything.
- Each report says what merged (PR numbers), what's next, and anything that needs
  the maintainer.
