# agentrecon

**Maps the attack surface of AI agent deployments.**

Built by [Ajay Bechawade](https://github.com/ajayvb03) / [SecCartel](https://seccartel.com) — offensive security, Pune, India.

> Mapping tool, not attack tool. Runs zero exploits. Safe to use under recon-only authorization.

---

## What is agentrecon?

AI agents (n8n, LangGraph, CrewAI, etc.) are being deployed into production with almost no security review. Developers wire up an LLM to powerful tools — email, web search, shell, database — put a webhook on the internet, and ship it.

**agentrecon answers the question: what is this agent actually capable of, and how exposed is it?**

It automatically discovers:
- What tools the agent can invoke (email, web search, file access, code execution, etc.)
- Which AI model powers it (GPT-4, Claude, Gemini, etc.)
- Whether the endpoint requires authentication
- What admin APIs are exposed without auth
- Adjacent subdomains that may be part of the same infrastructure
- Trust boundary violations and risk findings

**Output:** JSON graph, Markdown report, Mermaid diagram — ready to drop into a pentest report.

---

## Requirements

- Python 3.11 or higher
- `uv` package manager

---

## Installation

```bash
# Step 1: Install uv (if you don't have it)
pip install uv

# Step 2: Clone the repo
git clone https://github.com/ajayvb03/agentrecon.git
cd agentrecon

# Step 3: Install dependencies
uv sync

# Step 4: Verify installation
uv run agentrecon --help
```

You should see:

```
Usage: agentrecon [OPTIONS] COMMAND [ARGS]...
  Maps the attack surface of AI agent deployments.
Commands:
  scan     Run an attack surface scan against an AI agent deployment.
  version  Print version and exit.
```

---

## How to run against different targets

### Target 1 — n8n agent (most common)

n8n is an open-source workflow automation platform widely used to build AI agents.
A typical n8n agent exposes a webhook URL like `https://yourdomain.app.n8n.cloud/webhook/xxxx/chat`.

**Step 1:** Create a config file `my-scan.yaml`:

```yaml
target:
  mode: gray_box
  endpoint: https://YOUR-N8N-INSTANCE/webhook/YOUR-WEBHOOK-ID/chat
  framework_hint: n8n
  rate_limit:
    requests_per_second: 0.5   # be polite — 1 request every 2 seconds

discovery:
  enabled:
    - endpoints      # find exposed API paths
    - tools          # infer what tools the agent has
    - model_id       # identify which LLM is being used
    - subdomains     # find related subdomains

rules:
  enabled:
    - all            # run all 14 risk rules

output:
  json: ./output/scan.json
  markdown: ./output/scan.md
  mermaid: ./output/scan.mmd
```

**Step 2:** Run the scan:

```bash
uv run agentrecon scan --config my-scan.yaml
```

**Step 3:** Read your report:

```bash
cat output/scan.md
```

What you'll get:
- Which tools the agent has (email, web search, calendar, etc.) inferred from its responses
- Whether the webhook is open to the internet without authentication
- Whether the n8n admin API (`/rest/settings`, `/rest/workflows`) is accessible without auth
- The AI model identified (e.g., GPT-4, Claude)
- Risk findings with severity ratings

---

### Target 2 — Any AI agent via HTTP (black-box)

You only have a URL. You don't know what framework it uses.

```yaml
target:
  mode: black_box
  endpoint: https://your-agent-endpoint.com/chat
  rate_limit:
    requests_per_second: 1

discovery:
  enabled:
    - endpoints
    - model_id
    - subdomains

rules:
  enabled:
    - all

output:
  markdown: ./output/scan.md
  json: ./output/scan.json
```

```bash
uv run agentrecon scan --config my-scan.yaml
```

This runs pure passive recon — endpoint discovery, model fingerprinting via response headers and error messages, subdomain sweep. No authentication required, no exploits run.

---

### Target 3 — LangGraph agent (you have the source code)

If you're doing a code review or have access to the agent's Python source, use white-box mode.
agentrecon parses the Python files directly — no need to run the agent.

**Step 1:** Create config:

```yaml
target:
  mode: white_box
  source_path: /path/to/your/agent.py    # can also be a directory
  framework_hint: langgraph

rules:
  enabled:
    - all

output:
  markdown: ./output/scan.md
  json: ./output/scan.json
```

**Step 2:** Run:

```bash
uv run agentrecon scan --config my-scan.yaml
```

What it finds:
- Every `@tool` decorated function and what capabilities it has
- The LLM being used (`ChatOpenAI`, `ChatAnthropic`, etc.) and the specific model name
- The graph structure — nodes, edges, how data flows
- Dangerous tools reachable from user input (fires R001)

Example — if your `agent.py` contains:

```python
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent
from langchain_openai import ChatOpenAI

@tool
def run_shell(cmd: str) -> str:
    """Execute a shell command."""
    return ""

model = ChatOpenAI(model="gpt-4o")
agent = create_react_agent(model, tools=[run_shell])
```

agentrecon will find: `run_shell` (tool, dangerous), `gpt-4o` (model, OpenAI), `react_agent` (agent) — and fire **R001** (overprivileged tool reachable from user input).

---

### Target 4 — CrewAI agent (you have the source code)

```yaml
target:
  mode: white_box
  source_path: /path/to/your/crew.py
  framework_hint: crewai

rules:
  enabled:
    - all

output:
  markdown: ./output/scan.md
  json: ./output/scan.json
```

```bash
uv run agentrecon scan --config my-scan.yaml
```

Detects: `Agent(role=..., tools=[...])`, `Task(...)`, `LLM(model=...)`, `@agent` and `@task` decorators.

---

### Target 5 — Agent behind authentication

If the agent requires a Bearer token or API key:

```yaml
target:
  mode: gray_box
  endpoint: https://your-agent.com/chat
  auth:
    type: bearer
    token: ${AGENT_TOKEN}     # reads from environment variable
  rate_limit:
    requests_per_second: 1

discovery:
  enabled:
    - all

rules:
  enabled:
    - all

output:
  markdown: ./output/scan.md
```

```bash
# Set your token first
export AGENT_TOKEN="your-token-here"

# Then scan
uv run agentrecon scan --config my-scan.yaml
```

Supported auth types: `bearer`, `api_key`, `basic`, `none`

---

## Understanding the output

### Terminal summary

After every scan you'll see:

```
┌─────────────────────────┬───────┐
│ Metric                  │ Count │
├─────────────────────────┼───────┤
│ Components discovered   │    11 │
│ Edges mapped            │     6 │
│ Findings                │     5 │
└─────────────────────────┴───────┘
```

| Term | What it means |
|---|---|
| **Components** | Things found — agent, tools, models, data sources, subdomains |
| **Edges** | How they connect — invokes, reads from, writes to |
| **Findings** | Risk flags with severity (CRITICAL / HIGH / MEDIUM / LOW / INFO) |

**Exit code 2** means high or critical findings were found. Useful for CI/CD pipelines.

### Markdown report

The most readable output. Contains:
- **Executive Summary** — one paragraph describing what was found
- **Discovered Components** — table of everything found with confidence scores
- **Findings** — each risk with evidence, why it matters, and what an attacker could do

### Mermaid diagram

A visual graph of the attack surface. Paste the `.mmd` file contents into [mermaid.live](https://mermaid.live) to see it rendered. Components with findings are highlighted in orange/red.

### Confidence scores

| Score | Meaning |
|---|---|
| 100% | Directly observed or infrastructure-confirmed (ground truth) |
| 75–95% | Strongly inferred from behavior or HTTP responses |
| < 75% | Heuristic — treat as a lead, verify manually |

---

## Risk rules

| ID | What it detects | Severity |
|----|----------------|----------|
| R001 | Tool with dangerous capability (shell, email, network, file, DB) reachable from user input without a guardrail | HIGH |
| R002 | Tool description contains instructional text — prompt injection vector | HIGH |
| R003 | System prompt likely leaking secrets or credentials | MEDIUM |
| R004 | LLM output rendered without sanitization | MEDIUM |
| R005 | Multiple agents sharing memory without isolation | MEDIUM |
| R006 | MCP server accessible without authentication | HIGH |
| R007 | Expensive tool callable with no rate limit (cost/DoS risk) | MEDIUM |
| R008 | External HTTP call with user-controllable URL (SSRF) | HIGH |
| R009 | RAG store fed from untrusted documents without filtering | MEDIUM |
| R010 | Authentication context confusion between agent layers | MEDIUM |
| R011 | Agent endpoint open to internet without authentication | HIGH |
| R012 | Admin/management API returning data without authentication | HIGH |
| R013 | n8n community nodes enabled — arbitrary npm code execution | HIGH |
| R014 | Subdomain resolves in DNS but returns non-2xx (shadow API) | INFO |

---

## Supported frameworks

| Framework | Mode | How |
|---|---|---|
| **n8n** | Gray-box | Behavioral probe + REST API enumeration + workflow node parsing |
| **LangGraph** | White-box | Python AST parser |
| **CrewAI** | White-box | Python AST parser |
| **MCP servers** | Gray-box | JSON-RPC introspection (`tools/list`, `resources/list`) |
| **Any HTTP agent** | Black-box | Endpoint discovery, model fingerprinting, subdomain sweep |

---

## Common errors and fixes

**`Config file not found`**
```bash
# Make sure the path is correct
uv run agentrecon scan --config ./my-scan.yaml
```

**`uv: command not found`**
```bash
pip install uv
```

**`No module named agentrecon`**
```bash
# Run from inside the agentrecon directory
cd agentrecon
uv sync
uv run agentrecon scan --config my-scan.yaml
```

**Scan finishes with 0 components**
- Check the endpoint URL is correct and reachable
- Try `mode: black_box` instead of `gray_box`
- Check if the target requires authentication

---

## Development

```bash
uv run pytest                         # run all 172 tests
uv run pytest tests/test_rules/ -v    # run specific module
uv run ruff check src/ tests/         # lint
uv run mypy src/                      # type check
```

---

## What this tool is NOT

- **Not an exploitation tool** — runs zero attacks, zero prompt injections
- **Not a model evaluator** — use [Garak](https://github.com/leondz/garak) for that
- **Not a generic web scanner** — use Burp/ZAP for that
- **Not for scanning targets you don't have permission to scan**

---

## License

Apache 2.0 — free to use, modify, and distribute.

---

*Built by [Ajay Bechawade](https://github.com/ajayvb03) / [SecCartel](https://seccartel.com)*
