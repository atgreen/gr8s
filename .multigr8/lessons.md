# Lessons for agents working on gr8s

## Standing goal: document KEP coverage, release by release

gr8s targets Kubernetes v1.37. [docs/kep-coverage.md](../docs/kep-coverage.md)
records, for each release, the KEPs that went GA there and whether gr8s
implements them, with evidence. The goal for now is the documentation only:
extend it to older releases. Don't fix the gaps it finds; record them.

Each session, document the next older release not yet reviewed: v1.36, then
v1.35, and so on.

1. Use the scripts in `scripts/kep-coverage/` (the commands are in the document's
   Method section). Run `feature_gates.py --release 1.36` (and so on) on
   that release's own source (sparse-clone tag `v1.36.0` and so on): upstream
   removes a gate a few releases after it goes GA, so the v1.37 source no longer
   knows gates that went GA before about v1.34. File a KEP under the release its
   feature gates went GA in, not by its `kep.yaml` milestones, which record plans.
   Only GA counts. A KEP with no gate counts by its `stable` milestone.
   Upstream adds a second GA entry when it locks a gate to its default; the
   script dates a gate by when it reached GA, so check odd results against the
   gate's entries. A KEP whose gates went GA in different releases goes under the last.
2. For each KEP, read its README and record:
   - scope (in scope, not applicable, or replaced on purpose);
   - status (implemented, partial or missing);
   - evidence: the code (file and function), a test, and a live probe or
     conformance case where there is one.

   Say exactly what is missing for anything partial. Verify by reading the code;
   never infer from `kubectl explain`, which shows upstream's schema whatever gr8s does.
3. Add the release's section and its summary row, newest first. Note KEPs that
   were planned for GA in that release but didn't ship, and differences you
   notice in passing.
4. Open a pull request for the release: documentation only, CI green.

Keep going while it makes sense, and stop when:

- the review reaches v1.13 (there are no KEPs before v1.14; conformance covers
  that era); or
- two releases in a row are all implemented or not applicable, so older ones are
  unlikely to find anything; or
- the in-scope KEPs left are ones gr8s replaces on purpose.

Then say so in `docs/kep-coverage.md` and ask the maintainer what next.

## Working in the multigr8 sandbox

- The sandbox has 1 CPU and a 1 GiB memory limit. SBCL needs
  `--dynamic-space-size 800` to build, and only one build fits at a time: run
  builds and test runs one after another, never in parallel. Agents writing code
  in parallel worktrees must not compile; integrate and build their branches one
  at a time.
- The full suite takes about 2.5 hours here; CI runs it in about 20 minutes. Run
  the test files for the code you changed locally, and let CI run the rest:
  `(fiveam:run 'gr8s/tests::name)` per test, or a list of test files.
- `openssl` isn't installed, so certificate and CSR tests fail locally. They pass
  in CI.
- After `main` moves, run `make deps`: a newer locked dependency (cl-raft, say)
  stops the build otherwise.
- `gh pr create` fails here (GraphQL 403). Use the REST API:
  `gh api repos/atgreen/gr8s/pulls -f title=... -f head=... -f base=main -F body=@file`.
  CI logs: `gh api --allow-escape-sequences repos/atgreen/gr8s/actions/jobs/ID/logs`
  (retry if the download times out).
- The gh token only reaches gr8s's own repositories. Read upstream with
  `git clone --depth 1` (sparse for `kubernetes/kubernetes`).

## Test pitfalls met so far

- `register-node` leaves a node not ready until its first heartbeat. With node
  lifecycle taints, a not-ready node is tainted unreachable, and a cluster with
  every node down counts as disrupted, so nothing is evicted. Mark fixture nodes
  ready (`:ready-p t`).
- A `pod` record keeps its name, namespace, uid and node name in slots, not only
  in its object. Fill them in fixtures (`make-pod :name ... :namespace ...`).
- With repeated keyword arguments the first one wins: put the caller's arguments
  before defaults in `(apply #'make-... (append fields defaults))`.
- Tests that hard-code an allocated address or port break when allocation
  changes. Grep `tests/` for the old value across every file, not just the
  allocator's own tests.
- A `defvar` in a file compiled after the one that binds it is bound lexically.
  Declare it special at the binding, and treat "using the lexical binding" style
  warnings as bugs.
- Upstream's scheduler messages end in a double period after a preemption
  reason (`... for incoming pod..`). That is upstream's wording, not a typo.
