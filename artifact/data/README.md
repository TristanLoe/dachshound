# Data

Two archives with TaintFlows recorded during the web crawl of Section 7.1 (113,799 pages of
58,333 websites seeded from `crawler/lists/wasm_targets.csv`, 2026-07-13 to 2026-08-16).

## T1/T2 sink findings (`t1t2SinkFindings.tar.xz`)

The 1,399 findings on 337 websites in which a Wasm-involved data flow reaches a sink on the
page, that is, a sink of the T1 or T2 rule (Section 7.3.2). They include the 62 findings in which
the rules of Section 5.3 identify T1 or T2 behavior (Section 7.4): 41 fingerprinting
obfuscation (T1) findings on 11 websites and 21 Wasm-based code generation (T2) findings on
7 websites.

| File | Contents |
|---|---|
| `findings.jsonl` | The findings as exported from MongoDB (Extended JSON, one per line): page (`pid`, `loc`), sink (`sink`), the value at the sink (`str`), its sources (`sources`), and the TaintFlow (`taint.flow`, operations from the sink back to the sources, with their arguments) |
| `flow_store/` | Complete TaintFlows of the 167 findings larger than MongoDB's document limit. Such findings keep the first 200 operations (`taint.flow_preview`) and the file name (`taint.flow_overflow_sha`) |
| `crawl.sql` | The rows of the 545 pages of these findings from the MariaDB tables `pages` (URL, depth, status, time) and `wasm_files` (which module, by SHA-256, the page instantiated, and from which URL) |
| `index.json` | Rule match (`T1`, `T2` or `-`), website, page, sink and finding id (`uuid`) of each finding |

`just load` loads the archive into the Docker setup of this artifact and replaces the
findings and pages recorded before. Applying the rules then reproduces the sink classes of
Table 1, Table 2 and the clause counts of Figure 6 (findings and, in parentheses, websites):

```bash
docker compose run --rm crawler just load
docker compose run --rm crawler just rules
```

```
Table 1, sink classes of the 1,399 T1/T2-sink findings:
  Network                   733  52.39%
  CSS style                 302  21.59%
  Persistent storage        184  13.15%
  Document markup            93   6.65%
  Resource load              65   4.65%
  Code generation            21   1.50%
...
T1/T2 sinks       1399 findings,  545 pages,  337 websites
T1 rule             41 findings,   28 pages,   11 websites
  with >=3 sensitive sources                     34 findings,  21 pages
  with >=1 sensitive source                      43 findings,  30 pages
  only third-party destinations or storage       36 findings,  23 pages
  without the opacity clause                     48 findings,  35 pages
T2 rule             21 findings,   10 pages,    7 websites
  without code-evaluating runtimes               14 findings,   7 pages
  only network or page-data provenance           13 findings,   6 pages
  adding script- and frame-loading sinks         31 findings,  20 pages
T1 clauses: >=1 sensitive source 359 (60), >=2 sensitive sources 128 (43), (i) computed in Wasm 48 (15), (ii) opaque value 41 (11), (iii) transmitted or persisted 41 (11)
T2 clauses: (i) executes the string 21 (7), (ii) carries Wasm taint 21 (7)
```

In the paper, the source classes of Table 1 and the `corpus` line are computed over all
79,195 findings of the crawl. Here, they cover only the 1,399 included findings.
`results/rules.json` (in the crawler's `results` volume) also holds the source-sink matrix of
Figure 5 (`pageside.cells`) and the matches per website.
`docker compose run --rm crawler cat results/rules.json` prints it.

Any finding prints with `docker compose run --rm crawler just flow <uuid>`, for example the
fingerprint on gansudaily.com.cn (Section 7.2.1, `770ac412-bf90-4e32-bacd-b634f2183727`) or the
Yuma SDK on amnutrition.fr (Section 7.2.2, `5b1d4da7-4719-4e8d-930b-5ad99bfbcc9f`).

## Example flows (`threatExampleFlows.tar.gz`)

One complete TaintFlow for each of the 20 representative domains of Table 4 (Section 7.6),
in the table's order, including the flows of both case studies: row 1 is the Yuma SDK on
amnutrition.fr (Section 7.2.2), row 2 the fingerprint on gansudaily.com.cn (Section 7.2.1).
`index.json` lists the website, page, sink and finding id of each file. `just verify` compares
the flows it records today against these.
