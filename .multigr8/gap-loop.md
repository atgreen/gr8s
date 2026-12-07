# Gap loop: close the remaining partial and missing KEPs up to v1.37

Start it with:

```
/loop Do one iteration of the gap loop in .multigr8/gap-loop.md, then schedule the next.
```

Each iteration does **one unit of work** and ends: the first iteration cleans up the
document and builds the gap list; each later one closes one gap with a merged pull request.
Read [lessons.md](lessons.md), [kep-loop.md](kep-loop.md) and
[docs/kep-coverage.md](../docs/kep-coverage.md) first: they hold the state and the house
rules. Don't rely on memory of earlier iterations.

The maintainer has authorized committing, pushing and merging into `atgreen/gr8s`. Every
change still goes through a pull request, squash-merged.

## Iteration 1: clean up, then list the gaps

In one documentation-only pull request, merged at once:

1. **Stale rows.** In each release's Partial and Missing tables, find entries whose gap has
   since closed ("Done since this review", "Nothing found since ..."). Check the claim
   against the code and its test. If it holds, move the row to Implemented with its evidence.
   Fix the summary table's counts for each release you touch.
2. **The gap list.** Under the Work list, add a section **Gap list (after the work list)**
   with one item per real remaining gap, ids G1, G2, ..., each with the KEP, a one-line goal
   from the entry's "what is missing", the files, and a size (S, M, L). Rank by the work
   list's tiers: security first (authorization, validation, isolation), then silent
   misbehaviour, then common workloads, then observability and completeness. Mark at once
   as blocked, with the reason, anything that needs root, AppArmor, SELinux, real
   multi-NUMA or other hardware (SCTP NAT, Pod cgroups, AppArmor, SELinux relabeling,
   dual-stack host work), or a maintainer decision (KMS per-write keys, W25).

## Later iterations: close one gap

Take the highest-ranked open G item. Split an L item into smaller items before starting it.

1. Branch from current `main` (`git fetch`; `make deps` if `ocicl.csv` changed).
2. Read the KEP and the **v1.37.2 upstream source** for the exact behaviour: validation
   messages, defaults, status, edge cases. Fetch it from raw.githubusercontent.com. Match
   upstream wording where clients compare it. Don't work from memory.
3. Implement it, with FiveAM tests named for the behaviour, in the suite of the area.
4. Test with synthetic fixtures, as the kubelet's own tests do: a fake sysfs, an injected
   topology, a fake gRPC server on a Unix socket, replaced CRI calls. Don't build VMs, nested
   guests or other environments to test in. If a gap truly needs a host the sandbox lacks,
   mark it blocked and take the next.
5. Run the test files you touched, one build at a time; the session has 1 GiB, and the full
   suite doesn't fit. Run `make check-undefined`. Fix every new warning.
6. Update `docs/kep-coverage.md` (the entry's evidence and what is still missing, and the G
   item's status), and the CHANGELOG.
7. Open the pull request with the REST API, then squash-merge it once local tests pass. Don't
   wait for CI. Watch `main`'s CI in the background. If a merge breaks it, read the failing
   job's log and fix it in the next pull request before anything else.
8. Add anything a later iteration should know to lessons.md, in the same pull request.

## Never

- Dispatch `.github/workflows/release.yml`: even a manual run pushes `gr8s-net:latest`.
- Push to `main` directly, or force-push a branch someone else is working on.
- Ask for access outside the session's namespace or its egress policy to work around
  the sandbox. Stop and ask the maintainer instead.

## Pacing and stopping

- After each iteration, schedule the next soon (60 to 300 seconds).
- End the loop when the gap list has nothing open but blocked or maintainer-decision items.
  Also end it after three iterations in a row that couldn't merge anything, or when
  `main`'s CI stays red after two fix attempts.
- Each report says what merged (PR numbers), what's next, and anything that needs the
  maintainer.
