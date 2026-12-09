# DachsHound crawler

Drives the DachsHound browser with Playwright, rewrites every Wasm module a page
instantiates with Wasabi so that the analysis hooks propagate taint through each
instruction (Section 5.2), and stores every taint flow that involves Wasm as a finding.
The T1/T2 rules (Section 5.3) run over the stored findings.

## Running

With Docker (see the top-level `README.md`), every command below runs as
`docker compose run --rm crawler <command>`. The entrypoint starts the instrumentation
server and the findings bridge and creates the tables.

| Command | |
|---|---|
| `just vp <url>` | Visit and analyze one page |
| `just top20 [jobs]` | Visit the pages of the 20 websites of Table 4 (`lists/top20.tsv`) |
| `just verify [jobs]` | Self-test, `top20`, `rules`, then a report per website (`analysis/verify.js`, `results/verify.tsv`) |
| `just seed wasm_targets.csv` | Queue the 58,337 seed pages of the paper (Appendix B) |
| `just crawl [workers]` | Crawl all queued pages, following up to two links per page, with N workers |
| `just rules` | Feature records of all findings, then the T1/T2 rules (`results/`) |
| `just selftest` | Visit a local page and check that its JS-Wasm-JS flow is recorded |
| `just flow <uuid> [--json]` | Print a finding with its complete flow, from source to sink (`analysis/showflow.js`) |

A page stays open for 90 s, or 240 s once it instantiates a module
(`DHOUND_PROBE_SECONDS`, `DHOUND_FULL_SECONDS`). `DHOUND_POINTER_TAINT=1` also taints a
value loaded or stored through a tainted address (off in the crawl).

Without Docker: Node.js 24, `npm ci` here and in `mongo_server/`, MariaDB with a user
`crawler`/`crawler` (`DB_HOST`, `DB_PORT`), MongoDB (`MONGO_HOST`, `MONGO_PORT`), the browser
from `foxhound/` (`FOXHOUND_PATH`), then start `node instrServer.js` and
`node mongo_server/app.js` before using the commands above.

## Layout

| Path | |
|---|---|
| `main.js`, `config.js`, `core/` | Crawl loop: page queue in MariaDB, browser start, visits, link extraction |
| `modules/dhound.js`, `modules/dhound/` | DachsHound: page setup, dwell, Wasm capture, findings, network payloads |
| `modules/dhound/snippets/` | Injected into every page and worker: Wasabi runtime and instrumenter (`03`, `04`), the taint hooks (`05-hooks.js`), the worker bridge |
| `snippets/` | Taint at the boundary that needs page-side wrappers (`TextEncoder`/`TextDecoder`, typed arrays, workers), the browser profile and consent stubs |
| `instrServer.js`, `instrWorker.js` | Instrumentation server: stores each module in `wasm_store/` and returns it rewritten by Wasabi |
| `mongo_server/` | Findings bridge: stores findings in MongoDB (`dhound-findings.findings`) |
| `analysis/` | `features.js` (one feature record per finding, `flow.js`, `signatures.js`), `rules.py` (T1/T2 rules) and `verify.js` (report of `just verify`) |
| `foxhound/` | The DachsHound browser, built from the repository root (`../../README.md`) |
| `lists/` | Seed list of the paper, the pages of Table 4 and the flows recorded on them (`top20-flows.tsv`) |
| `selftest/` | Test page with a small Wasm module (`xor.wat`) |
| `Dockerfile`, `docker-entrypoint.sh`, `crawl-workers.sh` | Container image and worker launcher |
