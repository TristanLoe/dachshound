# DachsHound

Artifact of the paper

> Tristan Löding, Oussama Draissi, Flavio Toffalini, and Lucas Davi.
> **DachsHound: Holistic Taint Tracking for the Detection of WebAssembly Abuse.**
> Proceedings on Privacy Enhancing Technologies (PoPETs), 2027(2).

DachsHound is a browser engine whose taint tracking follows data from JavaScript sources,
across the JS-Wasm boundary and through individual Wasm instructions, to JavaScript sinks,
with one taint representation shared by both languages. The browser is the repository around
this directory. This directory holds the crawler with the Wasm instrumentation and the T1/T2
threat rules, and the TaintFlows of the paper. All commands below run from here.

| Path | Contents | Paper |
|---|---|---|
| `..` | DachsHound browser source (Foxhound fork, Firefox 121.0). `../README.md` describes the changes and the build | Sections 5, 6 |
| `wasabi/` | Wasabi 0.3.0 with DachsHound's analysis hooks, compiled into the crawler's instrumenter | Section 5.2 |
| `crawler/` | Crawler, Wasm instrumentation hooks, T1/T2 rules (`crawler/analysis/`), browser build (`crawler/foxhound/`), Docker image | Sections 5.2, 5.3, 7.1 |
| `data/` | The 1,399 T1/T2 sink findings of the crawl and one flow for each of the 20 websites of Table 4 | Sections 7.2 to 7.4, 7.6, Tables 1, 2, 4, Figures 5, 6 |

## Running DachsHound on live websites

Requirements: x86-64 Linux with Docker Engine and Docker Compose v2. The image pins all
versions (`crawler/Dockerfile`), and the databases run as the MariaDB and MongoDB containers
of `docker-compose.yml`.

```bash
./verify.sh
```

`verify.sh` builds the image and runs DachsHound on the 20 websites of Table 4 (about
40 minutes). It first visits a local page that writes the user agent into Wasm memory, XORs
every byte with 0x01 in Wasm and sends the result, and checks the recorded finding: the value
at the sink must be the user agent XORed byte by byte, and its flow must run from
`navigator.userAgent` through the module's `i32.xor` instructions to `fetch`:

```
Source value: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0"
Sink value:   "Ln{hmm`.4/1!)Y00:!Tctout:!Mhoty!y97^75:!sw;025/1(!Fdbjn.31011010!Ghsdgny.025/1" (each byte XOR 0x01)
Full flow:    just flow <uuid>
OK: navigator.userAgent -> 78 wasm-i32.xor operations -> fetch.body (finding <uuid>)
```

It then visits the 25 pages of Table 4, instruments every Wasm module they instantiate,
applies the T1/T2 rules, and reports per website the modules, the findings, the flows from a
page source through Wasm to a JavaScript sink, the rule matches, and whether the flow
recorded for the paper (`data/threatExampleFlows.tar.gz`) was recorded again, with the same
sink and page sources. A run on 2026-12-03:

```
 #  Website              Pages Modules Findings Via Wasm  T1  T2  Recorded flow Sink of the recorded flow
 2  gansudaily.com.cn    1/1         1        1        1   1   0  reproduced    fetch.body
11  lumomusic.id         1/1         1        3        3   0   0  reproduced    XMLHttpRequest.setRequestHeader(value)
12  iris-biostore.co.uk  1/1         1        3        2   0   0  reproduced    fetch.body
13  naver.com            2/2         3        4        2   0   0  reproduced    iframe.src
17  coinw.digital        1/1         1        4        4   0   0  reproduced    img.src
19  coinw.com            1/1         1        4        4   0   0  reproduced    img.src
...
Websites instantiating Wasm: 10 of 20
Websites with flows via Wasm: 6 of 20
Recorded flow reproduced:     6 of 20 (other flows 0, no flow 11, not loaded 3)
```

Row 2 is the fingerprint of the first case study (Section 7.2.1), matched by the T1 rule
again. Some websites changed: three no longer load, and the Yuma widget of the second case study
(rows 1, 3 to 7 and 9) no longer loads, so these pages run no Wasm today.

Other pages, followed by the T1/T2 rules over all findings recorded so far:

```bash
./crawl.sh https://www.example.org/ [more URLs]
```

Every finding is stored with its complete flow in MongoDB (`dhound-findings.findings`), and
flows too large for one document in `flow_store/`. Visited pages are stored in MariaDB.
`just flow` prints a finding from its sources to its sink, with every operation, its arguments
and its code location. With `--json`, it prints the stored document:

```bash
docker compose run --rm crawler just flow <uuid>                         # after crawl.sh
docker compose -p dachshound-verify run --rm crawler just flow <uuid>    # after verify.sh
```

`crawler/README.md` describes the crawler, including a full crawl of the paper's seed list.

## T1/T2 sink findings

`data/t1t2SinkFindings.tar.xz` holds the 1,399 findings of the crawl that reach a sink of the
T1 or T2 rule, with their complete TaintFlows. Loading them and applying the rules reproduces
the sink classes of Table 1, Table 2, and Figures 5 and 6. `data/README.md` describes the
files and the expected output.

```bash
docker compose run --rm crawler just load
docker compose run --rm crawler just rules
```

## Licenses

| Component | License |
|---|---|
| The browser (`..`) and its build in `crawler/foxhound/` | GNU GPL v3.0 (Foxhound, `../LICENSE`). Files keep their own headers, mostly MPL 2.0 |
| `wasabi/`, and the Wasabi build embedded in `crawler/instrWorker.js` and `crawler/modules/dhound/snippets/03-dhound-source.js` | MIT (`wasabi/LICENSE`) |
