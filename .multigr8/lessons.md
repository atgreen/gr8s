# Lessons for agents working on gr8s

## Standing goal: the KEP loop

gr8s targets Kubernetes v1.37. [docs/kep-coverage.md](../docs/kep-coverage.md)
records, for each release, the KEPs that went GA there and whether gr8s
implements them, with evidence. [kep-loop.md](kep-loop.md) is the standing goal:
document the remaining releases, rank the gaps into a work list, then implement
them one pull request at a time. Run it with `/loop` as that file says.

## Standing goal: cloud node provisioning

[cloud-provisioning-loop.md](cloud-provisioning-loop.md) works the work list in
[docs/design-cloud-node-provisioning.md](../docs/design-cloud-node-provisioning.md):
workers that cloud machines provide and remove on demand, through Cluster API.
Node certificates have no revocation check yet, and join tokens don't expire
(work items C1, C2): don't rely on either until those merge.

## Documenting a release

Document the next older release not yet reviewed.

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
4. Open one pull request for the release, documentation only, and merge it
   without waiting for CI. The stop rules are in [kep-loop.md](kep-loop.md).
5. Gates matched to no KEP: `kep.yaml` names gates by their string value, and the
   script maps upstream's Go identifiers to it. A gate still unmatched has no KEP,
   or a KEP that misspells it. Find it by searching the KEP READMEs and note it.
6. Before v1.33, gate specs are partly in `pkg/features/versioned_kube_features.go`
   and partly unversioned. Sparse-check out `pkg/features/*.go`, pass every file,
   and pass `--previous` with the output for the release before. A suspiciously
   small gate count means a file or format was missed.
7. Kubelet CPU and topology manager options share a gate. Their stage is in
   `pkg/kubelet/cm/{cpumanager,topologymanager}/policy_options.go`
   (`stableOptions`), so add those files to the sparse checkout.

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
  Merge: `gh api -X PUT repos/atgreen/gr8s/pulls/N/merge -f merge_method=squash -f sha=HEAD-SHA -f commit_title="... (#N)"`.
  CI state: `gh api "repos/atgreen/gr8s/actions/runs?head_sha=SHA" --jq '.workflow_runs[] | "\(.name) \(.status) \(.conclusion)"'`.
- CI runs on every pull request, stacked ones too. Squash-merging the bottom of a
  stack leaves the next branch carrying the old commits, so rebase the next branch with `git rebase --onto origin/main OLD-BASE`,
  force-push it, and retarget its pull request to `main`.
- Don't pass `--help` to the `scripts/kep-coverage` scripts: they take it as the
  output file name.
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

## Merging many pull requests

- CI runs one or two jobs at a time and takes about 20 minutes each, so a queue of
  code pull requests drains slowly. Keep at most a handful open.
- Every work-list pull request edits the same CHANGELOG lines and work-list rows,
  so each merge leaves the rest conflicting. Rebase with a three-way conflict style
  and resolve those two files mechanically: per conflicted line keep the side that
  changed it; for insertions at the same place keep both. Stop on any conflict in
  code.
- A pull request whose CI went green and whose rebase touched only those two files
  may merge without a second run: its code is what CI tested, and the run on `main`
  after the merge checks the combination. A rebase that changed code waits for CI.
- After a force-push, GitHub needs a few seconds before it reports the pull request
  mergeable; the merge API answers 405 until then.
- The local test runner lists only failed checks, so "Did 1 check" means one check
  failed, not that only one ran.
- A Lisp string can't spell a character with `\u00e9`: the backslash only escapes
  the next character. Build non-ASCII test strings with `code-char`.
- The suite watchdog stops the unit suite after an hour (`GR8S_TEST_TIMEOUT_SECONDS`,
  default 3600) and `make` reports exit code 2. A failure after about 64 minutes is
  usually a hung test, not a slow runner: the suite takes about 20 minutes even when
  runs share the machines. Find the hang in the log: it prints "gr8s test suite still
  running after 3600 seconds" and a backtrace of every thread, and the gap between
  the timestamps before it is the stuck test. In December 2026 five such failures
  were all `tls-requests-run-over-a-dialled-connection` waiting forever to join the
  admission test backend's accept thread. A failure in about 20 minutes is a real
  or flaky test; `main` has at least one flaky test.
- The job logs are served from `productionresultssa0.blob.core.windows.net`, which
  this sandbox can't reach; the check-run annotations give only the exit code. Judge
  a failure by its duration, and reproduce locally.
- GitHub starts no `pull_request` run while a pull request conflicts with `main`
  (`mergeable_state` dirty): rebase a pull request as soon as one before it merges,
  or it waits with no CI at all.


## Private core resources

- A private record kept as a core resource (like `pkiauthorities` or
  `nodecertificaterevocations`) must be registered in
  `*internal-stored-resource-types*`. Without it, writes and Raft replication still
  work, but the next restart fails with "Invalid stored resource kind". Test a
  reopen of the store, not just the write.
- Some tests stand in for HA with a hand-made `pod-store-consensus-commit-fn`
  whose `ecase` knows only the commands that code path used to make. A change that
  adds a core write to that path needs `:core-delta` added there
  (`gr8s.resources::install-core-state-delta`). Grep `tests/` for
  `consensus-commit-fn` next to the code you touched.
- The `gr8s.apiserver` package doesn't import every store accessor
  (`pod-store-lock`, `pod-store-nodes`): qualify them as `gr8s.store::`. An
  undefined function only shows as a compile note and then fails at run time,
  often in a background thread, so grep the build log for "undefined function"
  before trusting a test run.
- Stop a test run by its PID, not `pkill -f` on its script name: the pattern also
  matches the shell running the `pkill`.

## openssl for local tests
The sandbox lacks `openssl`, and Fedora mirrors are blocked, but image pulls from
registry.fedoraproject.org work. `fedora-toolbox:44` ships openssl matching the sandbox's
openssl-libs (3.5.9-1.fc44): run it as a non-root Pod in the namespace and
`kubectl cp POD:/usr/bin/openssl ~/.local/bin/openssl`. CSR and certificate tests then run
locally. Check `rpm -q openssl-libs` still matches before reusing the copied binary.

## Run `make check-undefined` before pushing
CI's suite step starts with `make check-undefined`, which fails the job in about three minutes on
any undefined function or variable (a STYLE-WARNING, so a grep for "caught WARNING" misses it).
A cross-package call left unqualified is the usual cause, and inside `ignore-errors` it fails
silently at run time too. Run it locally before every code push.
- Before saying an API path isn't served, find its route the way the dispatcher
  does. Node and other status subresources are routed early in `http.lisp` by
  predicates such as `node-status-route` (in `policy-http.lisp`), so grepping for
  the URL string finds only discovery. Request the path in a test first.
- Don't feed a test's subprocess from a Lisp string stream
  (`uiop:run-program ... :input (make-string-input-stream ...)`): alone it passed,
  but in CI's full suite it hung until the one-hour watchdog. Write a file and pass
  its path, as the suite's other subprocesses are fed.
- An in-process write to a custom resource's status, when its CRD has a status
  subresource, needs `gr8s.resources::*crd-status-write*` bound to T around
  `update-core-resource`, as the HTTP status route does; otherwise the stored
  status is kept and the write silently changes nothing.

## Match test results anywhere in the line
Some tests write binary bytes to the shared output, which can glue the runner's `DONE N failed:`
line onto the end of a garbled one, so `grep '^DONE'` misses it and a passing run looks cut short.
Filter with `grep -a -o -E "(DONE [0-9]+ failed:.*|Running [0-9]+ tests|FAIL [A-Z0-9-]+)"`.

## Rebase the other open PRs after each merge
Every PR adds to the top of the CHANGELOG, so each merge leaves the other open PRs
conflicting, and a conflicting PR gets no CI run. Merge with `~/scratch/merge-pr-wt.sh`
(rebases in a spare worktree), then rebase the remaining open PRs straight away.
- Pods in the project namespace have no outbound network access, though the
  cluster pulls their images. The sandbox reaches `github.com` but is refused
  `release-assets.githubusercontent.com`, where release downloads redirect, so a
  released gr8s binary can't be fetched here at all.
- CI job logs can't be read from here, but check-run annotations can
  (`gh api repos/atgreen/gr8s/check-runs/JOB/annotations`). A new CI job that must
  be debugged from here should report its findings as `::error::` workflow commands.

## Keep local test runs to a few heavy files
One process running many HTTP-heavy test files (admission webhooks, core resource HTTP, ...)
gets killed for memory (exit 137) partway, which looks like a run with no result line.
Run three or four such files per process, or each alone, and check the exit status.

## Add CHANGELOG entries under [Unreleased], never by the first "### Fixed"
After a release, `## [Unreleased]` starts empty, so inserting below the first `### Fixed`
in the file puts the entry into the version just released (this happened to KEP-3619's
entry after v1.37.2-gr8s.25). Use `python3 -I ~/scratch/changelog-add.py Fixed ENTRY-FILE`,
which edits only the Unreleased section and creates the subsection when it's missing.
A release can also be cut while a PR waits for CI; rebasing it onto the release can carry its
entry into the released section with no conflict. `merge-pr-wt.sh` and `rebase-pr.sh` now save
the PR's entry before rebasing (`changelog-entry.py`) and move it back under [Unreleased]
afterwards (`changelog-place.py`). This happened to KEP-2799's entry after v1.37.2-gr8s.26.

## make check-undefined misses unqualified generic functions
Calling `list-core-resources` (a generic function in gr8s.resources) unqualified from
gr8s.controllers passed `make check-undefined` but failed at run time with "#:LIST-CORE-RESOURCES
is undefined". Qualify cross-package calls by habit, and run the tests that exercise the new path.

## New validation: run every test that writes the resource
When a change adds validation to a resource, run every test file that writes it
(`grep -ln RESOURCE tests/`), not just the area's suite: #939's status validation broke
`csr-api-test.lisp`, whose status write had no terminal condition.

## Branch names can collide with old remote branches
Check `git ls-remote --heads origin NAME` before creating a branch. #942 reused the name of
a stale remote branch: the push was refused, the pull request opened on the old branch, and
its merge carried only a CHANGELOG move. Stop on a refused push rather than going on to merge.

## CHANGELOG entries are list items
Start each entry file with `- `; the helper adds the text as given.

## Check the gap list against the code before starting an item
G4 and G5 were already done (#792, #895) though their rows said otherwise. Before an item,
grep for its feature and look at `git log -S`; a stale row needs only a docs fix.

## Specials defined in later files bind lexically
`*apply-schema*` is defined in `server-side-apply.lisp`, which loads after `crd-http.lisp`,
`csr-http.lisp` and `crd-status.lisp`, so a `let` of it there is lexical and silently does
nothing (SBCL says only "using the lexical binding" in a style warning). Call a function from
the defining file instead (`apply-subresource-configuration`), and read the style warnings of
the files you touch.
