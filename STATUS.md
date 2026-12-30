# Status: stable

**Stage:** stable
**Maintenance horizon:** actively maintained through 2027-12-31, status reviewed quarterly
**Maintainer wanted:** no

## Stage rationale

`@opena2a/aicomply 1.0.0` (released 2026-05-28) closes the three v0.x README gaps - adversarial-mutation handling (NFKC + zero-width + targeted whitespace + bounded Base64/URL decode), a measured-accuracy baseline on a synthetic corpus, checked in CI, and a socket IPC client in aicomply's own protocol (it sends `content` and reads `verdict`; the NanoMind-Guard daemon reads `text`), tested against a mock socket. Semver applies from 1.0.0; breaking changes require a major bump and migration note. 2.3.0 departs from that: it is a minor with breaking changes, which [SECURITY.md](./SECURITY.md#supported-versions) records as the exception; its [release notes](./docs/releases/2.3.0.md) are the migration note. 2.3.1 departs from semver as well: it is a patch that changes three declarations of the API surface, where a patch is to change none. SECURITY.md records it in the same place, and [its release notes](./docs/releases/2.3.1.md) list the three.

The semantic Guard layer is wired and the NanoMind model has shipped (`nanomind-security-classifier` tme-v0.5.0, served by `@nanomind/daemon` over HTTP on `127.0.0.1:47200`). However, the current model over-flags benign text (measured 2026-06-25: roughly 70% benign false positives at the 0.8 block threshold, many at near-1.0 confidence), so the Guard remains a **preview** and is not recommended for production gating. The regex layer is the stable production surface and carries the measured accuracy in [SECURITY.md](./SECURITY.md); `comply()` runs regex-only whenever no daemon is reachable, which is the default. Promoting the Guard out of preview is gated on a model recalibration that fixes the benign false-positive rate.

**Measured accuracy.** The numbers below are written from the record of a bench run by `node bench/docs.mjs --write`; [docs/accuracy.md](./docs/accuracy.md) has them per class.

<!-- bench:summary:start -->
On the synthetic corpus, the rules layer caught 1600 of 1600 positive cases and flagged 2 of 1600 hard negatives and 0 of 800 benign texts, in the TypeScript and the Python runtime alike.
Measured with pack 1.3.0, the pack this version ships; the record of the run is [`bench/baseline.json`](https://github.com/opena2a-org/aicomply/blob/main/bench/baseline.json).
No cases, so no count: `DOB`.
The semantic layer was not run, and every case is synthetic text: none of this is a rate on real input.
<!-- bench:summary:end -->

## Agent identity (HackMyAgent AIM-001)

aicomply deliberately carries no agent identity declaration: no `agent-card.json`, `agent.json` or `aim.json` at the repository root, and no `.well-known/agent-card.json`, `.well-known/agent.json` or `.well-known/aim.json`. `npx hackmyagent secure --ci .` reports this as AIM-001 "No agent identity declaration" (MEDIUM, on `package.json`). It is reported on `package.json` because HackMyAgent raises it for a package whose `package.json` has an `agentCard` or `a2a` field, or an entry in `keywords` that contains `agent` or `a2a`; aicomply has neither field, so here the trigger is the keyword `ai-agent`. The finding is an accepted decision, not an open item.

An identity declaration lets other agents, registries and trust frameworks verify an agent. aicomply is not an agent:

- It is a classifier library and a CLI. `comply()` runs in-process inside the calling agent or service, and `aicomply scan` exits after one pass. Neither runs as a standing agent, accepts agent-to-agent requests or acts on anyone's behalf.
- It signs nothing and presents no identity of its own. It verifies Guard result signatures (Ed25519 + ML-DSA-44, see [SECURITY.md](./SECURITY.md)) and reads Registry intelligence endpoints as a client.
- Its results belong to the agent that called it. That agent's own identity declaration covers what it does with aicomply's output; a declaration for the library would describe an agent that does not exist.

The integrity signal for the library itself is the npm provenance attestation (`npm audit signatures`). Revisit this decision if aicomply ever runs as a standalone agent or service that other agents address directly.

## Stage definitions

- **stable**: production-ready, semver honored, breaking changes documented, security patches triaged within 24 hours.
- **beta**: feature-complete or near, breaking changes possible with notice, actively developed.
- **experimental**: early stage, breaking changes expected, use at your own risk.
- **reference-only**: spec or reference implementation, not intended for production use.

## Status changes

| Date | Stage | Reason |
|---|---|---|
| 2026-05-24 | beta   | initial STATUS.md. v0.1.0 first release; v2 readiness gate open. |
| 2026-05-28 | stable | v1.0.0 ships: adversarial normalization, measured accuracy baseline, Guard IPC wired. Semver applies. |
| 2026-06-18 | stable | v2.1.0: adds an `aicomply` CLI (`scan` over files/stdin, `--json`/`--quiet`, masked output, CI exit codes) as a zero-integration try-path. Library API unchanged. npm keywords added for discovery. |
| 2026-06-25 | stable | Guard reclassified as **preview**: the shipped model tme-v0.5.0 over-flags benign text (~70% FP at 0.8). Regex remains the stable production surface. README/CLI corrected (removed a no-longer-reproducing validation block), Python daemon-enable hint fixed (daemon is npm-only, not PyPI). |
| 2026-12-30 | stable | Maintenance horizon moved from 2026-12-31 to 2027-12-31: 2.3.16 was released a day before the old one ended. Now actively maintained through 2027-12-31; the stage is unchanged. |
