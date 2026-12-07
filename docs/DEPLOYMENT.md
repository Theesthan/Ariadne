# Deploying Ariadne

Target: one Vercel project serving the Next.js console and the FastAPI engine as a Python
serverless function, with zero API keys and zero running cost.

---

## 1. What actually gets deployed

| Piece | Where it runs | Notes |
|---|---|---|
| Next.js 16 console | Vercel, static plus server-rendered routes | `frontend/` |
| FastAPI engine | Vercel Python function at `api/index.py` | the same ASGI app as local, no second implementation |
| Deterministic analysis | At function cold start | about 0.6 s over the committed fixture dataset, no network |
| Published run snapshot | Committed in `backend/data/published/` | immutable, addressed by a SHA-256 of its input manifest |
| Copilot and narratives | Not deployed | `ARIADNE_AI_MODE=paused`, a designed UI state |
| SBOM upload and re-analysis | Disabled | `ARIADNE_READONLY=1`, returns an explicit refusal |

The browser always calls `/api/*` on its own origin. On Vercel the rewrite in `vercel.json` sends
that to the Python function; locally `next.config.ts` proxies it to uvicorn. One client code path,
both environments.

---

## 2. Vercel project settings

Import `github.com/Theesthan/Ariadne` and set:

| Setting | Value |
|---|---|
| Framework preset | Next.js |
| Root directory | `./` (the repository root, **not** `frontend/`) |
| Build command | leave blank, `vercel.json` supplies it |
| Install command | leave blank, `vercel.json` supplies it |
| Node version | 20 or later |
| Python version | 3.12 |

Root directory matters: the Python function lives at `api/index.py` and the engine at `backend/`,
so a root of `frontend/` would deploy the console without an engine behind it.

`vercel.json` already carries the build command, the output directory, the function runtime, the
`/api/*` rewrite, the security headers, and the environment defaults. Nothing needs to be typed
into the dashboard beyond the table above.

### Environment variables

None are required. The defaults in `vercel.json` are the deployed posture:

| Variable | Default | Effect |
|---|---|---|
| `ARIADNE_AI_MODE` | `paused` | `agent`, `grounded`, `paused` or `auto`. Unknown values fall back to `auto` |
| `ARIADNE_READONLY` | `1` | Refuses upload and re-analysis |
| `ARIADNE_DEPLOYMENT` | `vercel` | Shown in `/api/health` |
| `NEXT_PUBLIC_API` | unset | Set only to point the console at a different engine |

To turn the copilot back on later, set `ARIADNE_AI_MODE=grounded`. That serves deterministic
retrieval over the snapshot with no model, no key and no cost. Graded numbers do not change: no AI
mode has the authority to produce one, which is asserted by `test_ai_modes.py`.

---

## 3. Deploying from the CLI

```bash
npm i -g vercel
vercel link
vercel --prod
```

`.vercelignore` keeps the bundle small: fixtures and the engine go up, the 8 MB EPSS feed, the KEV
snapshot, test data, docs, reports and the demo video stay behind. Omitting those feeds is safe
because the fixture dataset already carries EPSS and KEV values, and
`test_deployment_parity.py` asserts that their absence cannot move a graded number.

---

## 4. Running locally

Two processes. The console proxies `/api/*` to the engine, so open only the console.

```bash
# engine
cd backend
python -m uvicorn app.main:app --port 8000

# console
cd frontend
npm install
npm run dev          # http://localhost:3000
```

To preview exactly what Vercel serves, including the paused AI state:

```bash
cd backend
ARIADNE_AI_MODE=paused ARIADNE_READONLY=1 python -m uvicorn app.main:app --port 8000
```

On Windows PowerShell, set the variables first:

```powershell
$env:ARIADNE_AI_MODE = "paused"; $env:ARIADNE_READONLY = "1"
python -m uvicorn app.main:app --port 8000
```

---

## 5. Publishing a run snapshot

A published run is the unit of provenance: its ID is a SHA-256 over the full input manifest
(dataset digests, feed digests, config, analyzer version, runtime), so two runs with the same ID
are the same run by construction.

```bash
python scripts/publish_snapshot.py            # analyse and publish
python scripts/publish_snapshot.py --check    # verify the committed snapshot still reproduces
```

`--check` exits non-zero when the snapshot no longer reproduces from its inputs, which makes it a
pre-push check (there is no CI). Published runs are never rewritten: a new analysis writes a new run file and the
index pointer moves only after that file is safely on disk.

---

## 6. Verifying a deployment

```bash
curl https://<your-deployment>/api/health
curl https://<your-deployment>/api/apps
curl "https://<your-deployment>/api/reachability?app_id=fx-aliasing&cve_id=CVE-2020-1747"
```

`/api/health` should report `"model": "paused"` and a posture object with
`"graded_numbers": "deterministic"`. The reachability call should return `REACHABLE` with a path
whose nodes carry `app/api.py` and a line number.

---

## 7. Known deployment limits

- The deployed instance is read only. Upload and re-analysis run locally, by design, because
  accepting arbitrary archives into a public function is the integrity risk the threat model
  names.
- The copilot is paused. The deterministic navigation intents still work, since intent matching is
  not a model.
- Cold start runs the analysis once per container. The first request after an idle period pays
  roughly 0.6 s plus Python startup; subsequent requests read an in-memory run.
- Only the bound fixture source snapshots have code reachability. Portfolio applications report
  `UNKNOWN` with the reason `no_source_snapshot_bound`, which is the honest answer rather than a
  silent `NOT_OBSERVED`.
