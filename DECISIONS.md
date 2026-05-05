# DECISIONS.md

Append-only architectural decision log. Each entry: date, decision, alternatives, reasoning.

---

## 2026-05-03 — Hatchling as build backend

**Decision:** Use `hatchling` over `setuptools` or `flit`.

**Alternatives:** setuptools (ubiquitous but verbose), flit (simple but limited).

**Reasoning:** hatchling is the default for uv-managed projects, minimal config, and integrates cleanly with the `[tool.hatch.build.targets.wheel] packages = ["src/agentrecon"]` src-layout convention.

---

## 2026-05-03 — `dependency-groups` (PEP 735) instead of `[project.optional-dependencies]`

**Decision:** Dev dependencies live in `[dependency-groups]` not `[project.optional-dependencies].dev`.

**Alternatives:** `optional-dependencies` (older pattern).

**Reasoning:** `uv` natively supports PEP 735 dependency groups. `uv sync --group dev` is cleaner than `uv pip install -e ".[dev]"`. Dev tools aren't part of the package's public interface.

---

## 2026-05-03 — Discovery modules are plain async functions, not classes

**Decision:** Each discovery module exports a single `async def discover_*(...)` function rather than a class with a `discover()` method.

**Alternatives:** Adapter-style classes mirroring `BaseAdapter` (consistent pattern but heavier).

**Reasoning:** Discovery modules don't hold state between calls. A plain function is simpler to test (no instantiation) and simpler to reason about (pure input/output). The adapter class pattern is appropriate for the source adapters (HTTP, n8n, MCP) which do need config state.

---

## 2026-05-03 — `verify=False` in httpx client

**Decision:** SSL certificate verification is disabled by default for the HTTP recon client.

**Alternatives:** Verify by default (safer but breaks self-signed targets), configurable (adds complexity).

**Reasoning:** Pentest targets frequently use self-signed or internally-signed certificates. A recon tool that silently fails to connect to half its targets due to cert errors is useless in an engagement. This is a deliberate pentester ergonomics choice, not a security oversight. The tool is not transmitting sensitive data to the target; it's receiving data from it.

---

## 2026-05-03 — Risk rules evaluate the graph, never the network

**Decision:** All `RiskRule.evaluate()` implementations are pure functions over `AttackSurfaceGraph`. They receive no HTTP client, no config, no async context.

**Alternatives:** Rules that can make probe requests (more signal, blurs mapping/attacking boundary).

**Reasoning:** This is the architectural guarantee of the mapping/attacking discipline. Rules that can make network calls could inadvertently cross into attack territory. The strict interface (`graph -> list[Finding]`) makes it impossible: a rule has no mechanism to probe the network. Evidence quality is limited to what discovery found, but that's the correct tradeoff.
