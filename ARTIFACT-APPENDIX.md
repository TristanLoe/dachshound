# Artifact Appendix

Paper title: **DachsHound: Holistic Taint Tracking for the Detection of WebAssembly Abuse**

Requested Badge(s):
  - [x] **Available**
  - [x] **Functional**
  - [ ] **Reproduced**

## Quick Start

Requires an x86-64 machine with Docker (Compose v2) and git, on Linux or on Windows (Docker
Desktop). Every command runs unchanged in bash, PowerShell or cmd (in cmd, leave out the `#`
comments):

```
git clone --depth 1 https://github.com/TristanLoe/dachshound.git
cd dachshound/artifact
# build the image with the included binary of DachsHound's browser and the crawler
docker compose build
# check that a JS-Wasm-JS flow is tracked on a local page
docker compose run --rm crawler just selftest
# Exp. 1: revisit the websites of Table 4 (needs Internet)
docker compose -p dachshound-verify run --rm crawler just verify
# Exp. 2: load the 1,399 T1/T2 sink findings
docker compose run --rm crawler just load
# Exp. 2: apply the T1/T2 rules to them
docker compose run --rm crawler just rules
# print the TaintFlow of the case study (Sec. 7.2.1)
docker compose run --rm crawler just flow 770ac412-bf90-4e32-bacd-b634f2183727
```

| Command | Purpose | Time | Expected output |
|---|---|---|---|
| `docker compose build` | [Set up](#set-up-the-environment) | 10 min | image `dachshound-crawler:1.0` built |
| `just selftest` | [Test](#testing-the-environment): a JS-Wasm-JS flow on a local page | 2 min | `OK: navigator.userAgent -> 78 wasm-i32.xor operations -> fetch.body` |
| `just verify` | [Experiment 1](#experiment-1-dachshound-on-the-websites-of-table-4): the 20 websites of Table 4 (Internet) | 40 min | self-test, then a report per website with at least one `reproduced` |
| `just load` | [Experiment 2](#experiment-2-threat-rules-on-the-t1t2-sink-findings): load the 1,399 T1/T2 sink findings | 5 min | `1399 findings` |
| `just rules` | Experiment 2: apply the T1/T2 rules | 5 min | `T1 rule 41 findings, 28 pages, 11 websites`, `T2 rule 21 findings, 10 pages, 7 websites` |
| `just flow <uuid>` | The TaintFlow of the case study of Section 7.2.1 | 1 min | every operation from the page sources through Wasm to `fetch.body` |

## Description

1. Tristan Löding, Oussama Draissi, Flavio Toffalini, and Lucas Davi. DachsHound: Holistic
   Taint Tracking for the Detection of WebAssembly Abuse. Proceedings on Privacy Enhancing
   Technologies (PoPETs), 2027(2).

2. DachsHound is a browser engine integrated dynamic taint analysis approach. It follows data from
JavaScript sources across the JS-Wasm boundary and through Wasm execution to JavaScript sinks on live
websites, using one taint representation shared by both languages.
The artifact consists of three parts:
   1. The modified browser (the repository root): a fork of Foxhound (Firefox 121.0) with the
      taint API and boundary functions (Sections 5 and 6), the core API in
      `js/src/wasm/WasmJS.cpp`. `artifact/crawler/foxhound/` ships a compiled build.
   2. The crawler harness (`artifact/crawler/`, `artifact/wasabi/`): the instrumentation hooks
      that call the taint API, the crawler of the web crawl (Section 7.1) and the T1/T2 threat
      rules (Section 5.3, Appendix A), packaged as a Docker setup with pinned versions.
   3. The data (`artifact/data/`): the 1,399 T1/T2 sink findings of the crawl with their
      complete TaintFlows, among them the 62 findings matched by the T1/T2 rules
      (Sections 7.3 and 7.4), and one TaintFlow for each of the 20 representative domains of
      Table 4, including both case studies of Section 7.2.

   All paths below are relative to `artifact/`.

### Security/Privacy Issues and Ethical Concerns

The crawler visits arbitrary websites with a browser built without the content process
sandbox (`--disable-sandbox`, `../taintfox_mozconfig_ubuntu`), with certificate errors
ignored, the content security policy bypassed and Safe Browsing disabled. Run it only inside
the provided containers, on a machine that holds no sensitive data. Experiment 1 visits the
25 public pages of Table 4, and the other commands visit only a local page. The findings in
`data/` contain values and code strings of third-party scripts, among them fingerprinting
code. The artifact reads them as data and never executes them.

As in the paper's ethical considerations, the data results from passive, client-side
measurements by an automated crawler visiting publicly accessible websites without human
profiles. It contains no personal data or real-world user traffic. Device attributes in the findings
are the values of the crawler's own browser. No human subjects were involved, so no
IRB review was required.

## Basic Requirements

### Hardware Requirements

An x86-64 machine with 4 cores, 16 GB of RAM and 20 GB of free disk space. No special hardware
is needed.

### Software Requirements

1. Linux on x86-64 (tested on Ubuntu 22.04.5 LTS) or Windows 11 with Docker Desktop (Linux
   containers). All commands run in containers, so the host needs only Docker and git.
   We discourage compiling the browser on Windows. The experiments use the included build.
2. Docker Engine with the Docker Compose v2 plugin (or Docker Desktop), and git.
3. `crawler/Dockerfile` builds the crawler image from `node:24.6.0-bookworm-slim`, pinned by
   digest, with Debian packages from snapshot.debian.org (2026-12-01) and just 1.40.0
   (checksum verified). `docker-compose.yml` adds MariaDB 11.2.6 and MongoDB 8.2.2, pinned by
   digest.
4. Node.js 24.6.0 and Python 3.11 in the image.
5. npm packages pinned by `crawler/package-lock.json` and `crawler/mongo_server/package-lock.json`,
   including Playwright 1.46.0.
6. No machine learning models.
7. The data (`data/t1t2SinkFindings.tar.xz`, 49 MB, and `data/threatExampleFlows.tar.gz`,
   15 MB) is part of the repository.

### Estimated Time and Storage Consumption

- Setup: 10 human-minutes, about 10 compute-minutes.
- Experiment 1: 5 human-minutes, about 40 compute-minutes, Internet access.
- Experiment 2: 5 human-minutes, about 10 compute-minutes.
- Disk: about 10 GB for the image, the databases and the results.

## Environment

### Accessibility

The artifact is available at https://github.com/TristanLoe/dachshound. The repository holds
the browser and, in `artifact/`, the crawler harness and the data.

### Set Up the Environment

```bash
git clone --depth 1 https://github.com/TristanLoe/dachshound.git
cd dachshound/artifact
docker compose build
```

### Testing the Environment

```bash
docker compose run --rm crawler just selftest
```

The self-test starts MariaDB, MongoDB, the instrumentation server and the findings bridge and
visits a local page (`crawler/selftest/index.html`) that writes `navigator.userAgent` into Wasm
memory, XORs every byte with 0x01 in Wasm (`crawler/selftest/xor.wat`), and sends the result
with `fetch`. It then checks the recorded finding: the value at the sink must be the user agent
XORed byte by byte, and its TaintFlow must start at `navigator.userAgent` and pass through the
module's `i32.xor` instructions. The user agent is the one of the crawler's browser profile
(`crawler/snippets/fingerprintStub.js`), not that of the test machine. The output ends with:

```
Source value: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0"
Sink value:   "Ln{hmm`.4/1!)Y00:!Tctout:!Mhoty!y97^75:!sw;025/1(!Fdbjn.31011010!Ghsdgny.025/1" (each byte XOR 0x01)
Full flow:    just flow <uuid>
OK: navigator.userAgent -> 78 wasm-i32.xor operations -> fetch.body (finding <uuid>)
```

Every finding is stored with its complete TaintFlow in MongoDB (database `dhound-findings`,
collection `findings`). TaintFlows too large for one document are stored in `flow_store/` and
referenced from it. `just flow` prints a finding from its sources to its sink, with every
operation, its arguments and its code location. With `--json`, it prints the stored document:

```bash
docker compose run --rm crawler just flow <uuid>
docker compose run --rm crawler just flow <uuid> --json
```

For the self-test, each byte of the user agent appears with the Wasm instructions that
processed it, their memory address and operand values:

```
      1  SOURCE Navigator.userAgent
      2  WASM_ENTRY("dstOffset=0", "len=78")   U8p.set at debugger eval code:112:26
      3  TypedArray.set.fromTextEncoder("dstOffset=0", "len=78")   U8p.set at debugger eval code:112:26
      4  wasm-load("addr=0", "width=1", "fn=0:xor", "instr=12", "op=i32.load8_u", "value=77")   load at debugger eval code:1163:48
      5  wasm-i32.xor("fn=0:xor", "instr=14", "lhs=77", "rhs=1", "result=76")   binary at debugger eval code:1138:60
      6  wasm-store("addr=0", "width=1", "fn=0:xor", "instr=15", "op=i32.store8", "value=76")   store at debugger eval code:1200:35
...
    469  WASM_EXIT("offset=0", "len=78", "decoded=Ln{hmm`.4/1!)Y00:!Tctout:!...")   OriginalTextDecoder.prototype.decode at debugger eval code:224:61
    470  textDecoder-decode("offset=0", "len=78", "decoded=Ln{hmm`.4/1!)Y00:!Tctout:!...")   OriginalTextDecoder.prototype.decode at debugger eval code:224:61
    471  fetch.body("http://127.0.0.1:8099/collect")   (anonymous) at http://127.0.0.1:8099/:13:10
```

`debugger eval code` is how Firefox names scripts injected by the crawler, here the
instrumentation hooks (`crawler/modules/dhound/snippets/`).

## Artifact Evaluation

### Main Results and Claims

#### Main Result 1: Taint tracking across the JS-Wasm boundary on live websites

DachsHound instruments the Wasm modules of production websites and records TaintFlows from
page sources through Wasm instructions to JavaScript sinks, which JavaScript-only taint
trackers miss (Sections 7.2 and 7.6, Table 4). For each of the 20 representative domains of
Table 4 the paper reports such a flow, among them the fingerprinting obfuscation on
gansudaily.com.cn (Section 7.2.1) and the Wasm-based code generation of the Yuma SDK
(Section 7.2.2). Experiment 1 runs DachsHound on these websites today.

#### Main Result 2: Fingerprinting obfuscation and Wasm-based code generation in the wild

Of the 79,195 findings of the crawl, 1,399 on 337 websites reach a T1/T2 sink (Section 7.3.2,
Table 1). The rules of Section 5.3 identify T1 or T2 behavior in 62 of them, on 17 websites:
the T1 rule (fingerprinting obfuscation) matches 41 findings on 11 websites, the T2 rule
(Wasm-based code generation) 21 findings on 7 websites (Section 7.4). Table 2 shows how the
matches change when a single clause is changed, and Figure 6 the effect of each clause.
Experiment 2 applies the rules to the 1,399 T1/T2 sink findings and reproduces these numbers.

### Experiments

#### Experiment 1: DachsHound on the websites of Table 4
- Time: 5 human-minutes + 40 compute-minutes
- Requires Internet access

Runs the self-test, visits the 25 pages of the 20 representative domains of Table 4 with the
crawl configuration of the paper, applies the T1/T2 rules to the new findings, and reports per
website. This supports Main Result 1. The experiment uses its own Compose project
(`-p dachshound-verify`), which keeps its findings separate from those of Experiment 2.

```
docker compose -p dachshound-verify run --rm crawler just verify
```

For each website the report gives the Wasm modules the pages instantiated, the findings, the
findings in which a value read from a page source passes through Wasm to a JavaScript sink,
the T1/T2 matches, and whether the TaintFlow recorded for the paper was recorded again (same
sink, all of its page sources, through Wasm). It ends with:

```
Websites instantiating Wasm: 10 of 20
Websites with flows via Wasm: 6 of 20
Recorded flow reproduced:     6 of 20 (other flows 0, no flow 11, not loaded 3)
```

These are the counts of a run on 2026-12-03. Websites change their code, so the counts vary.
The expected outcome is a passing self-test and at least one reproduced flow. On 2026-12-03,
three websites no longer loaded and the Yuma widget (rows 1, 3 to 7 and 9) no longer loaded on
its pages, while the fingerprint of gansudaily.com.cn was recorded and matched by the T1 rule
again. The TaintFlows recorded for the paper are in `data/threatExampleFlows.tar.gz`.

`results/verify.tsv` lists the finding (`uuid`) of each reproduced flow. The following
commands print this list and the TaintFlow of a finding:

```
docker compose -p dachshound-verify run --rm crawler cat results/verify.tsv
docker compose -p dachshound-verify run --rm crawler just flow <uuid>
```

`docker compose -p dachshound-verify down -v` removes the containers and volumes, for example
before running the experiment again.

#### Experiment 2: Threat rules on the T1/T2 sink findings
- Time: 5 human-minutes + 10 compute-minutes

Loads the 1,399 T1/T2 sink findings into the databases and the flow store, replacing any
findings recorded before, such as that of the self-test. It then computes one feature record
per finding from its TaintFlow and applies the T1/T2 rules (Section 5.3, Appendix A). This
supports Main Result 2.

```
docker compose run --rm crawler just load
docker compose run --rm crawler just rules
```

The output lists the sink classes of Table 1, the T1 and T2 matches with the variants of
Table 2, and the clause counts of Figure 6 (findings and, in parentheses, websites). It is
shown in full in `data/README.md`, and these lines must match it exactly:

```
T1/T2 sinks       1399 findings,  545 pages,  337 websites
T1 rule             41 findings,   28 pages,   11 websites
T2 rule             21 findings,   10 pages,    7 websites
T1 clauses: >=1 sensitive source 359 (60), >=2 sensitive sources 128 (43), (i) computed in Wasm 48 (15), (ii) opaque value 41 (11), (iii) transmitted or persisted 41 (11)
T2 clauses: (i) executes the string 21 (7), (ii) carries Wasm taint 21 (7)
```

`results/rules.json` further contains the matrix of Figure 5 (`pageside.cells`) and the
matches per website, and `docker compose run --rm crawler cat results/rules.json` prints it.
The archive `data/t1t2SinkFindings.tar.xz` includes `index.json`, which lists the rule match,
website, sink and `uuid` of every finding. `docker compose run --rm crawler just flow <uuid>`
prints the TaintFlow of a finding, for instance `770ac412-bf90-4e32-bacd-b634f2183727` for
the fingerprint of Section 7.2.1 or `5b1d4da7-4719-4e8d-930b-5ad99bfbcc9f` for the Yuma SDK
of Section 7.2.2.

## Limitations

- The crawl results cannot be reproduced, as the websites have changed since. The artifact contains the
  1,399 T1/T2 sink findings on which Sections 7.3.2 and 7.4 rest, not the complete crawl
  (79,195 findings and the captured Wasm modules). The source classes of Table 1 and the
  corpus statistics of Sections 7.3.1 and 7.3.3 and Figure 4 are therefore not reproduced.
  Experiment 1 visits the websites of Table 4 as they are today.
- The test suite and the JASMaint programs of Section 7.5 (Tables 3, 8 and 9) are not part of
  the artifact. The self-test checks a known JS-Wasm-JS flow, and `just vp <url>` runs
  DachsHound on any page, so further test pages can be checked the same way.
- Tables 4 and 5 compare DachsHound with other tools and browsers. These tools are not part
  of the artifact.
- Building the browser takes several hours, so the experiments use the included build.
  [Notes on Reusability](#notes-on-reusability) describes how to build the browser and use it
  instead.

## Notes on Reusability

- `docker compose run --rm crawler just vp <url>` analyzes any page, and `just rules` applies
  the T1/T2 rules to all findings recorded so far. `crawler/lists/` plus `just seed <list>` and
  `just crawl <workers>` crawl any list of websites (`crawler/README.md`).
- The rules read one feature record per finding (`crawler/analysis/features.js`), so further
  threat models can be expressed as additional rules over the same records
  (`crawler/analysis/rules.py`).
- The browser's taint API (`WebAssembly.Taint`, `../js/src/wasm/WasmJS.cpp`) and the
  instrumentation hooks (`crawler/modules/dhound/snippets/05-hooks.js`) do not depend on the
  crawler and can be driven by other Playwright or WebDriver harnesses.
- Tainted pointers (Section 5) are enabled by the startup flag `DHOUND_POINTER_TAINT=1`.
  DachsHound then folds the taint of an address consumed by a load or store into the value
  loaded or stored, which captures lookup tables indexed by tainted data.

  ```
  docker compose -p dachshound-pointer run --rm -e DHOUND_POINTER_TAINT=1 crawler just verify
  ```

- The browser can be rebuilt on Linux x86-64 from the repository root and used in place of
  the included build. `../README.md` describes the toolchain and known issues. The `tar`
  command packages the build in the layout the image expects, and `docker compose build`
  rebuilds the image with it:

  ```bash
  cp taintfox_mozconfig_ubuntu .mozconfig
  ./mach --no-interactive bootstrap --application-choice=browser
  ./mach build
  tar -cJhf artifact/crawler/foxhound/dachshound-browser-121.0-linux-x86_64.tar.xz -C obj-tf-release/dist --transform 's,^bin,foxhound,' bin
  cd artifact && docker compose build
  ```
