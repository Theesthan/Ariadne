#!/usr/bin/env bash
# Ariadne (Option A) — one-time tool setup for Claude Code. Review, then run what you need.
# Nothing runs automatically.
echo "Ariadne setup — read the comments below and run steps manually."

# 1) 21st.dev Magic MCP — the /ui component generator (declared in .mcp.json).
#    Free key at https://21st.dev/magic:
#      export TWENTY_FIRST_API_KEY=sk_...
#      npx -y @21st-dev/cli@latest install claude --api-key "$TWENTY_FIRST_API_KEY"

# 2) Ollama — LOCAL LLM for narratives + copilot (no API key, OpenAI-compatible).
#      # install from https://ollama.com , then:
#      ollama pull llama3.1        # or: mistral / qwen2.5
#      ollama serve &              # exposes http://localhost:11434
#    (If absent, the narrative layer uses its templated fallback — the demo still works.)

# 3) GitHub MCP — pull a real bom.json / lockfile for a live demo:
#      claude mcp add github --scope project -- npx -y @modelcontextprotocol/server-github
#      # set GITHUB_PERSONAL_ACCESS_TOKEN first

# 4) Claude Code plugins:
#      /plugin install engineering
#      /plugin install design
#      /plugin install pdf-viewer

# 5) Backend deps (Python 3.11+, after backend/ is scaffolded):
#      cd backend && python -m venv .venv && . .venv/bin/activate
#      pip install fastapi "uvicorn[standard]" pydantic pydantic-ai networkx packaging \
#         scikit-learn sentence-transformers chromadb python-multipart httpx
#      # Ollama is reached via its OpenAI-compatible API — no SDK lock-in.

# 6) Frontend deps (Next.js 15 / React 19, after frontend/ is scaffolded):
#      cd frontend && npm i ai @ai-sdk/react @ai-sdk/openai \
#         sigma graphology react-force-graph-2d framer-motion \
#         @tanstack/react-query @tanstack/react-table recharts lucide-react
#      # shadcn/ui + Tailwind v4 via: npx shadcn@latest init

# 7) Offline signal snapshots (place in backend/data/):
#      epss_snapshot.csv   (FIRST EPSS export: cve,epss,percentile)
#      kev_snapshot.json   (CISA KEV catalog export)
#    These make risk scoring multi-signal (CVSS4 + EPSS + KEV) without live calls.
