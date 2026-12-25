# Triage policy

The scanner reports everything it can evidence. This policy decides what goes into a pull
request, what waits, and what must never be automated.

## Severity

Start from the advisory: CVSS v3 base score when the vector is published
(`≥9.0` critical, `≥7.0` high, `≥4.0` medium, else low), otherwise the advisory's own label.
Then apply context, and record the adjustment in the PR:

| Context | Adjustment | Reason |
| --- | --- | --- |
| Dev-only dependency | down one band | not shipped, but still a build/CI risk |
| Transitive dependency | keep | reachable through a parent we do not control directly |
| Vulnerable function never called | down one band, note it | reachability matters more than the score |
| Network-facing, unauthenticated path | up one band | classic exploit shape |
| Secret with live-looking provider token | critical | rotation is time-sensitive |
| Requires admin already | down one band | it is a hardening item |
| No fixed release published | keep, mark `needs-human` | patch or replace is a design decision |

Never invent a score. If the advisory has none and the vector is v4 (unscored by this tool), say
"unrated" and explain the impact in words.

## Reachability

- `confirmed`: the agent traced a path from an untrusted input to the vulnerable call.
- `likely`: the package/route is used in a request path but the specific function was not traced.
- `unknown`: dependency applies, usage not established.
- `unlikely`: dev-only, dead code, or gated behind a disabled feature.

Only `confirmed` and `likely` justify an aggressive change. Everything else is reported.

## What may be automated

| Situation | Action |
| --- | --- |
| Exact pin (`==`, `=`, bare version) to a published fix, same major | **Automated bump** |
| Range whose floor needs raising (`>=1.2`, `^1.2.3`), same major | **Automated bump**, operator preserved |
| Lockfile-only fix for a transitive package | `needs-human`: run the package manager, review the lock diff |
| Major version jump | `needs-human`: changelog first, then a dedicated PR |
| No fixed release | `needs-human`: patch, fork, or remove |
| Known pattern hit with a traced path | agent-authored patch + test, `record_fix.py` |
| Pattern hit without a traced path | reported, not fixed |
| Committed credential | **never** automated: rotation is outside the repo. Remove the literal and add a loader only if the user asked |
| Auth, crypto, session, payment, migration logic | `needs-human` by default; only fix with an explicit instruction and a test |
| CI permissions or workflow hardening | one small unit per workflow, `needs-human` unless explicitly requested |

## Batching

- One PR per repository per run.
- At most **12 fix units**; at most **3 findings per file**. Beyond that, split.
- Group advisories that share one package into one unit at the highest published fix, so the
  branch never ends up downgrading a package.
- Never mix a version bump with a refactor. A reviewer must be able to revert one without the other.

## Ordering in the PR

1. Critical, then high, then medium.
2. Automated before hand-authored (so the mechanical part is easy to skim).
3. Secrets first in the narrative, even though their fix is not in the diff, because rotation is
   the urgent action.

## When to stop early

Stop and report instead of opening a PR when:

- The scan found a credential that belongs to a production system. Rotation first; a code PR can wait.
- The default branch is protected and you cannot create a branch.
- The test command fails on the base branch. You cannot attribute a failure to your change.
- More than half the findings are `unknown` reachability. That means the scan cannot see enough of
  the codebase to be useful; say so and ask for the real entrypoints.
- The fix would require a schema migration, a protocol change, or a coordinated deploy.

## Definition of a good outcome

Not "fewer findings". The outcome is: a reviewer can accept or reject each change in minutes,
because the PR states the evidence, the smallest safe change, the blast radius, and how to verify it.
