# Stage A — Repository & Architecture Audit (Read-Only)

> Scope: strictly read-only audit of the DPI repository to prepare for a future
> Windows 11 live-capture (Npcap) integration. **No source, build, or config
> files were modified. No implementation was performed.**
>
> Evidence labels used throughout:
> - **Verified** — directly confirmed by reading the implementation.
> - **Observed** — behavior visible in code but not independently executed.
> - **Inferred** — conclusion derived from multiple implementation details.
> - **Unverified** — requires runtime testing or a real Windows/Npcap environment.
>
> Severity: **Critical / High / Medium / Low** (defined in §20).

---

## 1. Executive Summary

- The repository is a **C++17 Deep Packet Inspection (DPI) engine** that reads a
  PCAP file, parses Ethernet/IPv4/TCP/UDP, extracts TLS SNI and HTTP Host,
  classifies applications, applies blocking rules, and writes a filtered PCAP.
  Everything is **offline and local**; there are **no API keys, secrets, or
  network dependencies** (Verified: no credential/token/secret usage in any
  `src/*.cpp` or `include/*.h`; the only `token` matches are `std::string`
  tokenizers in `src/main_dpi.cpp:66-72`).
- There are **five different entry points** in `src/`, but the build system
  compiles **only one** of them, and it is **not** a DPI engine — it is a packet
  *printer* (Verified: `CMakeLists.txt:9-19` lists `src/main.cpp`,
  `src/pcap_reader.cpp`, `src/packet_parser.cpp`).
- The two DPI engines the README describes — single-threaded
  (`src/main_working.cpp`) and multi-threaded (`src/dpi_mt.cpp`) — are
  **self-contained** (they re-implement queues, rules, and flow tables inline)
  and are **not referenced by the build** (Verified). A third, class-based engine
  (`src/dpi_engine.cpp` + `fast_path.cpp` + `load_balancer.cpp` +
  `connection_tracker.cpp` + `rule_manager.cpp`, driven by `src/main_dpi.cpp`)
  is also **not built**.
- The packet parser **assumes every packet starts with a 14-byte Ethernet
  header**, supports **IPv4 only**, and **ignores the PCAP link-layer type**
  (Verified: `src/packet_parser.cpp:28,62-82`; `src/pcap_reader.cpp:20` stores
  `network` but the parser never reads it). This is the single most important
  blocker for Npcap, whose data-link type varies by interface.
- **No tests exist** anywhere in the repo (Verified: no test files, no `tests/`
  directory). `generate_test_pcap.py` is a synthetic-traffic generator, not a
  test.
- The committed `dpi_engine` file is a **macOS Mach-O binary** (magic
  `CF FA ED FE`), not runnable on Windows and not produced by the build
  (Verified by byte inspection). Only the `include/*.h` headers are tracked in
  git; `src/`, `CMakeLists.txt`, and docs are untracked (Verified:
  `git ls-files`).

**Recommended Npcap approach (see §17/§19):** *Approach A — minimal
integration.* Add a live-capture source that copies each captured frame into the
existing `RawPacket`/`Packet` buffer and feeds the **existing** reader loop,
without creating a second DPI engine. Standardize on **one** engine before
adding live capture. Reject non-Ethernet link-layer types explicitly until the
parser is extended.

---

## 2. Repository Structure

Root: `D:\deep packet inspection\Packet_analyzer` (git repo root; the workspace
root `D:\` is not a repo).

```
Packet_analyzer/
├── CMakeLists.txt              # Build config (builds packet printer only)
├── README.md                   # Long conceptual doc (not source of truth)
├── WINDOWS_SETUP.md            # Build instructions (MinGW/MSVC/WSL)
├── generate_test_pcap.py       # Synthetic PCAP generator (data, not a test)
├── test_dpi.pcap               # Sample input capture (6994 bytes)
├── output.pcap                 # Sample output (6994 bytes, untracked)
├── dpi_engine                  # macOS Mach-O binary (orphan, wrong platform)
├── dpi_engine.exe              # Local build artifact (untracked)
├── include/                    # 11 headers (the only git-tracked files)
│   ├── types.h  pcap_reader.h  packet_parser.h  sni_extractor.h
│   ├── platform.h  connection_tracker.h  rule_manager.h
│   ├── thread_safe_queue.h  load_balancer.h  fast_path.h  dpi_engine.h
└── src/
    ├── main.cpp                # ✅ Built. Packet printer (NOT DPI)
    ├── main_simple.cpp         # SNI extraction test (not built)
    ├── main_dpi.cpp            # Drives class-based DPIEngine (not built)
    ├── main_working.cpp        # Single-threaded DPI (not built)
    ├── dpi_mt.cpp              # Multi-threaded DPI (not built)
    ├── dpi_engine.cpp          # Class-based orchestrator (not built)
    ├── fast_path.cpp           # FP worker (not built)
    ├── load_balancer.cpp       # LB worker (not built)
    ├── connection_tracker.cpp  # Flow table (not built)
    ├── rule_manager.cpp        # Full rule engine (not built)
    ├── pcap_reader.cpp         # ✅ Built. PCAP file reader
    ├── packet_parser.cpp       # ✅ Built. Eth/IPv4/TCP/UDP parser
    ├── sni_extractor.cpp       # SNI/HTTP/DNS/QUIC extraction (not built)
    └── types.cpp               # AppType/SNI mapping (not built)
```

### Per-file responsibility (packet-relevant files only)

| File | Responsibility | Important classes / functions | Depends on | Execution role |
|---|---|---|---|---|
| `src/pcap_reader.cpp` | Open PCAP, read 24-byte global header, iterate 16-byte packet headers + data | `PcapReader::open/readNextPacket/close`, `RawPacket` | `pcap_reader.h` | Packet **acquisition** (offline) |
| `src/packet_parser.cpp` | Parse Eth→IPv4→TCP/UDP into `ParsedPacket` | `PacketParser::parse/parseEthernet/parseIPv4/parseTCP/parseUDP` | `platform.h`, `pcap_reader.h` | **Parsing** |
| `src/sni_extractor.cpp` | TLS ClientHello SNI, HTTP Host, DNS query, QUIC heuristic | `SNIExtractor`, `HTTPHostExtractor`, `DNSExtractor`, `QUICSNIExtractor` | `sni_extractor.h` | **DPI / classification** |
| `src/types.cpp` | `appTypeToString`, `sniToAppType` (substring mapping) | `FiveTuple`, `AppType` | `types.h` | **Classification** |
| `src/main.cpp` ✅ | Read + pretty-print packets | `printPacketSummary` | reader, parser | Entry (built) |
| `src/main_working.cpp` | Single-threaded DPI + blocking + output | `BlockingRules`, `Flow`, `main` | reader, parser, sni, types | Entry (ST DPI, not built) |
| `src/dpi_mt.cpp` | Multi-threaded DPI (reader→LB→FP→output) | `TSQueue`, `Packet`, `Rules`, `Stats`, `FastPath`, `LoadBalancer`, `DPIEngine` | reader, parser, sni, types | Entry (MT DPI, not built) |
| `src/main_dpi.cpp` | CLI for class-based engine | `main` | `dpi_engine.h` | Entry (not built) |
| `src/dpi_engine.cpp` | Orchestrates threads, queues, output, reporting | `DPIEngine` | all component headers | Orchestration (not built) |
| `src/fast_path.cpp` | Per-FP DPI worker | `FastPathProcessor`, `FPManager` | tracker, rules, sni | Worker (not built) |
| `src/load_balancer.cpp` | Hash packets to FPs | `LoadBalancer`, `LBManager` | queue, types | Worker (not built) |
| `src/connection_tracker.cpp` | Flow table + global aggregation | `ConnectionTracker`, `GlobalConnectionTable` | types | Flow state (not built) |
| `src/rule_manager.cpp` | Full rule engine (IP/app/domain/port, persistence) | `RuleManager` | types | Rule evaluation (not built) |

### Duplicates / legacy / disconnected

- **Three parallel DPI implementations** exist: `main_working.cpp` (ST),
  `dpi_mt.cpp` (MT), and the class-based `dpi_engine.cpp` set. They do **not**
  share code; each re-implements rules, flow tables, and (for `dpi_mt`) the
  queue (Verified). This is the largest maintainability issue.
- **Two rule implementations**: the full `RuleManager` (mutex/shared_mutex,
  ports, wildcards, persistence) and the minimal inline `Rules`/
  `BlockingRules` in `dpi_mt.cpp:110-161` / `main_working.cpp:29-76`.
- **Two queue implementations**: `include/thread_safe_queue.h`
  (`ThreadSafeQueue`) and the inline `TSQueue` in `dpi_mt.cpp:31-78`.
- **Orphaned artifacts**: `dpi_engine` (macOS Mach-O), `dpi_engine.exe`,
  `output.pcap` — none produced/needed by the build.
- **Disconnected from build**: everything except `main.cpp`,
  `pcap_reader.cpp`, `packet_parser.cpp` is dead code from the build's
  perspective (Verified: `CMakeLists.txt:9-13`).

---

## 3. Actual Application Entry Points

| Entry file | Built? | What it actually does | Evidence |
|---|---|---|---|
| `src/main.cpp` | **Yes** | Packet **printer**: reads PCAP, prints per-packet summary, optional max-packet limit. No DPI, no blocking, no output file. | `CMakeLists.txt:9-19`; `main.cpp:89-147` (Verified) |
| `src/main_working.cpp` | No | Single-threaded DPI with blocking + filtered output PCAP. | `main_working.cpp:95-325` (Verified) |
| `src/dpi_mt.cpp` | No | Multi-threaded DPI (reader→LB→FP→output). | `dpi_mt.cpp:609-642` (Verified) |
| `src/main_dpi.cpp` | No | CLI wrapper over class-based `DPIEngine`. | `main_dpi.cpp:75-154` (Verified) |
| `src/main_simple.cpp` | No | Minimal SNI-extraction loop over a PCAP. | `main_simple.cpp:11-69` (Verified) |

**Discrepancy (Medium):** README §3/§10 document `main_working.cpp` and
`dpi_mt.cpp` as *the* two versions and give `g++`/`cl` commands for them, while
`CMakeLists.txt` builds `main.cpp` (the printer). Anyone using CMake gets a
packet printer, not a DPI engine. (Verified)

---

## 4. Single-Threaded Packet Lifecycle (`src/main_working.cpp`)

Entry: `main` (`main_working.cpp:95`). The pipeline is **inline in `main`**;
there is no separate class.

```mermaid
sequenceDiagram
    participant M as main()
    participant R as PcapReader
    participant P as PacketParser
    participant S as SNIExtractor/HTTPHostExtractor
    participant T as sniToAppType
    participant BR as BlockingRules
    participant O as ofstream(output)
    M->>BR: parse --block-* args (blockIP/App/Domain)
    M->>R: open(input)  [pcap_reader.cpp:15]
    R-->>M: global header (network, snaplen)
    M->>O: write global header
    loop each packet
        M->>R: readNextPacket(raw)  [copies bytes into raw.data vector]
        M->>P: parse(raw, parsed)  [packet_parser.cpp:17]
        alt parse fail or no IP/TCP/UDP
            M->>M: continue (skip)
        else valid
            M->>M: build directional FiveTuple (parseIP)
            M->>M: flows[tuple] (get-or-create Flow)
            opt dst_port==443 && has_tcp
                M->>S: extract(payload,len)  [sni_extractor.cpp:45]
                M->>T: sniToAppType(sni)  [types.cpp:60]
            end
            opt dst_port==80 && has_tcp
                M->>S: HTTPHostExtractor::extract(...)
            end
            M->>M: DNS/port fallback classification
            M->>BR: isBlocked(src_ip, app, sni)  [main_working.cpp:57]
            alt blocked
                M->>M: dropped++
            else forward
                M->>O: write pkt header + data
            end
        end
    end
    M->>M: print report (app_stats, unique SNIs)
```

Stage-by-stage (all **Verified** in `main_working.cpp`):

1. **Init / args** — `main:95-116`; `BlockingRules rules;` + `--block-*`.
2. **Open PCAP** — `reader.open(input_file)` `:125`.
3. **Read** — `reader.readNextPacket(raw)` `:154` (data copied into
   `raw.data` vector, `pcap_reader.cpp:96-97`).
4. **Parse** — `PacketParser::parse(raw, parsed)` `:157`.
5. **Five-tuple** — built `:161-176` from `parsed.*`; IPs re-parsed from
   string to `uint32` via local `parseIP` `:162-170`.
6. **Flow** — `flows[tuple]` `:179` (directional key, `std::unordered_map`).
7. **SNI** — `:187-209`, only if `dst_port==443 && has_tcp`; payload offset
   recomputed from `raw.data[14]` IHL and TCP data offset.
8. **HTTP Host** — `:212-232`, `dst_port==80`.
9. **DNS / port fallback** — `:234-244`.
10. **Rules** — `rules.isBlocked(...)` `:248`.
11. **Forward/drop + write** — `:260-273`.
12. **Stats/report** — `:279-322`.
13. **Cleanup** — `reader.close()`, `output.close()` `:276-277`.

**Error handling:** parse failures and non-IP packets are silently skipped
(`:157-158`). Output-open failure returns 1 (`:131-133`).
**Memory:** `raw.data` is an owning `std::vector`; `parsed.payload_data` is a
non-owning pointer into it, used immediately and never stored past the loop
iteration (Verified `packet_parser.h:87`).

**Missing vs. the 17-stage ideal:** no TCP stream reassembly, no flow expiry, no
reverse-direction merge, no DNS-name correlation (DNS classified by port only).

---

## 5. Multithreaded Packet Lifecycle (`src/dpi_mt.cpp`)

Entry: `main` (`dpi_mt.cpp:609`) → `DPIEngine::process` (`:393`). This file is
**fully self-contained** (own `TSQueue`, `Packet`, `Rules`, `Stats`, `FastPath`,
`LoadBalancer`, `DPIEngine`).

```mermaid
sequenceDiagram
    participant Main as main()
    participant Eng as DPIEngine
    participant Reader as Reader(loop in process)
    participant LB as LoadBalancer x N
    participant FP as FastPath x (N*M)
    participant Out as Output thread
    Main->>Eng: blockIP/App/Domain; process(in,out)
    Eng->>Eng: open in, open out, write global header
    Eng->>FP: start all FP threads
    Eng->>LB: start all LB threads
    Eng->>Out: start output thread
    loop each packet (reader, in process)
        Eng->>Eng: PacketParser::parse
        Eng->>Eng: build Packet (data = move(raw.data)); compute payload_offset
        Eng->>LB: lbs_[hash%num_lbs].queue().push(move(pkt))
    end
    par LB thread
        LB->>LB: pop(100); fp_idx = hash(tuple)%num_fps
        LB->>FP: fps_[fp_idx].queue().push(move(pkt))
    and FP thread
        FP->>FP: pop(100); flows_[tuple] get-or-create
        FP->>FP: classifyFlow (SNI/HTTP/DNS/port)
        FP->>FP: rules_->isBlocked(...)
        FP->>FP: stats_->recordApp(...)
        alt blocked
            FP->>FP: dropped++
        else forward
            FP->>Out: output_queue_.push(move(pkt))
        end
    end
    Eng->>Eng: sleep 500ms; stop LBs; stop FPs
    Eng->>Out: output_running=false; shutdown; join
    Eng->>Eng: printReport()
```

- **Workers:** `num_lbs` (default 2) LB threads × `fps_per_lb` (default 2) FP
  threads = 4 FPs (`dpi_mt.cpp:356-387`). Configurable via `--lbs/--fps`
  (`:626-627`).
- **Reader** runs **inside `process()` on the calling thread** (`:437-496`), not
  a separate thread (contrast with class engine which uses `reader_thread_`).
- **Packet acquisition:** `reader.readNextPacket(raw)` then `pkt.data =
  std::move(raw.data)` (`:447`) — ownership transferred into the queue item.
- **Queue:** `TSQueue<T>` bounded at `max_size` (default 10000), `std::mutex` +
  two `std::condition_variable`s + `std::atomic<bool> shutdown_`
  (`:31-78`). `push` **blocks** when full (`:36-42`); `pop(timeout)` returns
  `nullopt` on timeout/empty (`:44-55`); `shutdown()` wakes all waiters
  (`:57-62`).
- **Shutdown:** after the read loop, `sleep_for(500ms)` (`:502`) then `stop()`
  each LB/FP (which `shutdown()` their input queue and `join`), then output
  thread is told to finish and joined (`:505-510`).

### 5.1 Load Balancer analysis (`dpi_mt.cpp:306-349`, `selectFP` `:343`)

- **Fields used:** `FiveTupleHash` over src_ip, dst_ip, src_port, dst_port,
  protocol (`types.h:41-52`). Two-level hashing: reader picks LB by
  `hash % lbs_.size()` (`:494`), LB picks FP by `hash % num_fps_` (`:343`).
- **Same-flow affinity:** Packets with an **identical directional** 5-tuple
  always reach the same FP (deterministic hash). **Verified (Observed).**
- **Both directions:** The reverse direction has a **different** 5-tuple →
  **different hash → possibly different FP**. There is **no bidirectional
  canonicalization** (no use of `FiveTuple::reverse()` in the MT path).
  **Verified.** Impact: a connection's client→server and server→client packets
  can be processed by two FPs with **two independent `flows_` tables**, so
  classification/blocking state is not shared across directions. **High.**
- **Ordering:** preserved *per queue* (FIFO), but **not globally** across FPs;
  two packets of the same flow are ordered only because they share one FP.
  **Inferred.**
- **Collisions/unevenness:** possible; `hash % n` can skew (observed in the
  sample run: FP1/FP2 processed 0 packets). **Observed.**
- **Synchronization overhead:** each hop takes a queue mutex + CV; two queue
  transfers per packet (reader→LB, LB→FP) plus output. **Verified.**

### 5.2 Thread-Safe Queue analysis (`dpi_mt.cpp:31-78`)

- **Bounded?** Yes (`max_size`, default 10000).
- **Primitives:** `std::mutex`, `std::condition_variable not_empty_/not_full_`,
  `std::atomic<bool> shutdown_`.
- **push/pop thread-safe?** Yes, both lock the mutex.
- **Empty:** `pop` waits up to timeout then returns `nullopt`.
- **Full:** `push` **blocks** the producer until space or shutdown (no drop).
- **Shutdown wakeup:** `shutdown()` notifies both CVs; waiters re-check
  `shutdown_` and return. **No deadlock** in the queue itself.
- **Packet release:** items are `std::move`d; `Packet` owns a `std::vector`, so
  queued packets are freed when popped/destructed. **Verified.**

### 5.3 Race-condition / shared-state matrix (MT, `dpi_mt.cpp`)

| Resource | Shared between | Synchronization | Risk |
|---|---|---|---|
| `Rules` (ips/apps/domains) | all FP threads (read) + main (write) | `std::mutex` in `Rules` (`:157`) | Low (locked) |
| `Stats` atomics | all threads | `std::atomic` (`:167-172`) | Low |
| `Stats::app_counts`/`detected_snis` | all FP threads | `app_mutex` (`:175-185`) | Low (locked) |
| `FastPath::flows_` | **one FP thread only** | none (per-FP) | **High**: reverse-direction packets land on a *different* FP → same logical flow split, inconsistent state |
| `output_queue_` | FP producers + output thread | queue mutex | Low |
| `output` file stream | output thread only | single writer | Low |
| `FlowEntry` (per-FP) | one FP | none | OK under affinity assumption (directional only) |

> Note: a thread-safe queue does **not** make `flows_` thread-safe; `flows_` is
> safe only because it is per-FP, and that assumption is **weakened by the lack
> of bidirectional affinity** (above).

### 5.4 Ordering / deadlock / memory notes (MT)

- **Potential packet loss (Medium):** fixed `sleep_for(500ms)` (`:502`) is a
  heuristic drain; under load, packets still in LB/FP queues at stop time may be
  dropped because `stop()` shuts down input queues immediately.
- **No deadlock** observed in queue shutdown logic.
- **Unbounded `flows_` (High for live):** `FastPath::flows_` is **never
  evicted** in `dpi_mt.cpp` (no `cleanupStale`, no max size). For a long live
  capture this grows without bound. **Verified (absence).**

---

## 6. Packet Representation & Memory Ownership

### Structures

- **`RawPacket`** (`pcap_reader.h:33-36`): `PcapPacketHeader header` +
  `std::vector<uint8_t> data` — **owns** its bytes.
- **`ParsedPacket`** (`packet_parser.h:56-88`): decoded fields + `const uint8_t*
  payload_data` **non-owning** pointer into the `RawPacket`/raw buffer.
- **`PacketJob`** (`types.h:138-153`, class engine): `std::vector<uint8_t> data`
  **plus** `const uint8_t* payload_data` (non-owning, set in
  `dpi_engine.cpp:279`).
- **`Packet`** (`dpi_mt.cpp:83-92`, MT engine): `std::vector<uint8_t> data` +
  `payload_offset`/`payload_length` (no raw pointer — safer).

### Ownership flow

```mermaid
flowchart LR
    A[PCAP file] -->|read into vector| B[RawPacket.data\n(owns)]
    B -->|copy: job.data = raw.data\n(class engine)| C[PacketJob.data\n(owns)]
    B -->|move: pkt.data = move(raw.data)\n(MT engine)| D[Packet.data\n(owns)]
    B -.->|non-owning ptr| E[ParsedPacket.payload_data]
    C -->|queue move| F[FP/Output]
    D -->|queue move| F
```

- **Timestamps:** `ts_sec`/`ts_usec` copied by value everywhere
  (`dpi_engine.cpp:225-226`, `dpi_mt.cpp:444-445`).
- **incl/orig length:** recomputed as `data.size()` on output
  (`dpi_mt.cpp:423-424`, `dpi_engine.cpp:324-325`) — original captured length
  is **not preserved** (orig_len == incl_len).
- **Async retention:** workers own their `Packet`/`PacketJob` by value through
  the queues; no dangling references **except** the non-owning `payload_data`
  in `PacketJob` (see risk below).

### Suitability for Npcap

Npcap/`pcap_next_ex` returns a pointer valid **only until the next call**.
The current code already **copies** (class engine `job.data = raw.data`) or
**moves** (MT `pkt.data = std::move(raw.data)`) into an owning vector **before**
queuing — so the copy/integration point is the reader loop
(`dpi_engine.cpp:199-213` / `dpi_mt.cpp:442-495`). **No ownership rewrite is
required**; a live source must copy each frame into the same owning buffer at
that point. **Verified (Inferred for Npcap).**

**Risk — `PacketJob::payload_data` (Medium, Inferred):** it points into
`job.data`; `createPacketJob` sets it (`dpi_engine.cpp:279`) and the job is then
**moved** into the queue. A `std::vector` move preserves the buffer address, so
the pointer stays valid in practice, but this is **fragile** (any future
reallocation/copy of `data` would dangle). The MT `Packet` avoids this by using
offsets. **Recommend** using offsets in the class engine too (future, not now).

**Use-after-free / overread scenarios (Inferred):**
- UAF: only if `PacketJob::data` is mutated/reallocated after `payload_data` is
  set — not done today.
- Overread: parser bounds-checks lengths (good), but the QUIC heuristic
  underflows a pointer (see §20, Critical).

---

## 7. Packet Parser Analysis (`src/packet_parser.cpp`)

| Layer | Supported | Evidence | Notes |
|---|---|---|---|
| Link | **Ethernet II only** (14 bytes) | `:62-82` | **Assumes Ethernet always**; no VLAN (0x8100), no Linux SLL, no raw-IP. PCAP `network` field ignored. |
| Network | **IPv4 only** | `:84-127` | Version must be 4 (`:100`). **No IPv6.** No fragmentation handling (fragment offset field parsed into struct but never used). IHL validated (`:104-107`). |
| Transport | **TCP + UDP** | `:129-190` | TCP data-offset validated (`:159`); flags recorded. **No TCP reassembly, no retransmission/segmentation handling.** UDP fixed 8 bytes. |
| Malformed | Lengths checked before every read | `:67,89,105,134,159,174` | Truncated frames rejected (return false). Uses `reinterpret_cast` unaligned reads (UB but works on x86; **Low**). |

- **Ethernet assumption:** **Verified** — `parse()` always calls
  `parseEthernet` first and `parseIPv4` only for `ether_type==0x0800`. There is
  **no branch on link type**. **Critical for Npcap**: interfaces can present
  Ethernet, but also raw IP / SLL / radiotap (Wi-Fi) depending on adapter and
  driver.
- **Link types it cannot safely process:** anything whose frames are not
  Ethernet II (raw IP DLT 101/228/229, Linux SLL DLT 113, radiotap DLT 127,
  NULL/loopback DLT 0). These would be misparsed or rejected.

---

## 8. Flow Tracking & Connection Management

- **Identity:** directional `FiveTuple` (src/dst IP+port, proto)
  (`types.h:17-38`). `operator==` is directional; `reverse()` exists but is
  **only used** in `ConnectionTracker::getConnection`
  (`connection_tracker.cpp:48-52`), **not** in `getOrCreateConnection`
  (`:17-40`) and **not** in the ST/MT engines.
- **Reverse direction:** in the class tracker, `getConnection` can find a
  reverse flow, but `getOrCreateConnection` (the one actually called by
  `fast_path.cpp:81`) does **not** — so the reverse direction creates a
  **separate** `Connection`. ST/MT engines are directional-only. **Verified.**
- **TCP vs UDP:** both tracked by tuple; TCP adds SYN/SYN-ACK/FIN/RST state
  (`fast_path.cpp:246-277`) — **class engine only**; ST/MT do not track TCP
  state.
- **New/update:** `getOrCreateConnection` + `updateConnection`
  (`connection_tracker.cpp:17-69`).
- **Expiry / max size:** **class engine only** — `max_connections=100000`,
  `evictOldest` (LRU-ish by `last_seen`), `cleanupStale(300s)`
  (`connection_tracker.h:29,52`; `.cpp:97-162`). **ST and MT engines have no
  expiry and no max size** → unbounded growth (MT especially, **High** for live).
- **Concurrency:** per-FP tracker (no sharing) in class/MT; `GlobalConnectionTable`
  uses `shared_mutex` for registration/stats (`connection_tracker.cpp:172-216`)
  but iterates each tracker's internal map **without** that tracker's lock
  during `forEach` — safe only because reporting happens after joins
  (**Observed/Inferred**).
- **Reordering/distribution:** per-FP tables + directional hashing mean a flow
  split across FPs (reverse direction) is tracked as two flows (**High**).

---

## 9. HTTP Host & TLS SNI Analysis (`src/sni_extractor.cpp`)

- **Where:** extraction runs on a **single packet's** payload
  (`main_working.cpp:201`, `dpi_mt.cpp:266`, `fast_path.cpp:155`).
- **Reassembly:** **none.** No TCP stream reassembly anywhere (Verified: no
  reassembly code in any file).
- **Assumption:** the **entire** TLS ClientHello / HTTP request is in **one**
  packet. If segmented, SNI/Host is missed (**High** for visibility).
- **Bounds/safety:** TLS path has explicit length checks
  (`sni_extractor.cpp:67,72,77,82,87,97,107,110,116`) — good. HTTP path scans
  with `i+host_header_len < length` (`:168`) — bounded.
- **QUIC (Critical bug):** `QUICSNIExtractor::extract` loops `i` from 0 and
  calls `SNIExtractor::extract(payload + i - 5, ...)` (`:294`). When `i < 5`
  (e.g., `payload[0]==0x01`), `i - 5` **underflows** (size_t) → **out-of-bounds
  pointer** → potential crash/overread. **Verified by reading; Critical.**
  (Note: `QUICSNIExtractor` is not called by the ST/MT engines today, but it is
  compiled into `sni_extractor.cpp`.)
- **TLS 1.3:** SNI is still plaintext in ClientHello → extractable (the version
  check accepts up to 0x0304, `:32`). **Encrypted ClientHello (ECH)** would
  hide SNI → not handled. **HTTP/2** (binary framing) not handled; **HTTP/3 /
  QUIC** only via the buggy heuristic. **No universal domain visibility.**

---

## 10. Application Classification (`src/types.cpp`)

- **Storage:** `AppType` enum (`types.h:57-84`); mapping is a **hard-coded
  substring** function `sniToAppType` (`types.cpp:60-194`), lowercased, first
  match wins.
- **Basis:** SNI/Host string only (then port fallback in the engines). Not
  IP/port primary.
- **Precedence (actual order):** google/gstatic/… → youtube → facebook →
  instagram → whatsapp → twitter → netflix → amazon → microsoft → apple →
  telegram → tiktok → spotify → zoom → discord → github → cloudflare → default
  HTTPS (`types.cpp:70-193`).
- **Unknown:** returns `AppType::HTTPS` if a non-empty SNI is present but
  unmatched (`:193`); `UNKNOWN` if empty.
- **Persistence/cache:** per-flow (`Connection.app_type` / `FlowEntry.app_type`);
  MT marks `flow.classified` and stops re-inspecting (`dpi_mt.cpp:240,270`).
- **Thread safety:** classification writes are per-FP (no shared cache); the MT
  `detected_snis` map is mutex-protected.
- **ST vs MT identical logic:** both call the same `sniToAppType` (Verified),
  but ST recomputes payload offset inline while MT stores it — same mapping,
  different plumbing.
- **Real examples of over-broad substrings (Verified from code + observed run):**
  - `www.netflix.com` → **Twitter/X** because it contains `x.com`
    (`netfli**x.com**`) — `types.cpp:110`.
  - `www.microsoft.com` → **Twitter/X** because it contains `t.co`
    (`microsof**t.co**m`) — `types.cpp:111`.
  These are real misclassifications produced by the substring rules.

---

## 11. Rule Evaluation

Two implementations:

- **Full `RuleManager`** (`rule_manager.cpp`, class engine): IP/app/domain/port
  sets, `shared_mutex` per category, wildcard `*.example.com`
  (`domainMatchesPattern` `:132-150`), persistence
  (`saveRules/loadRules` `:242-320`), combined `shouldBlock` order
  **IP → port → app → domain** (`:209-236`).
- **Minimal `Rules`/`BlockingRules`** (ST/MT): IP set, app set, domain substring
  list; ST has **no lock** (`main_working.cpp:29-76`), MT has a `std::mutex`
  (`dpi_mt.cpp:110-161`).

- **When:** **after** classification (engines classify then call
  `isBlocked`/`shouldBlock`).
- **Runtime updates:** class engine supports it (locks); MT supports it (mutex);
  ST does not (single-thread, set before loop).
- **On match:** packet/flow marked blocked → **not written** to output PCAP
  (ST `:261-263`, MT `:253-257`, class `fast_path.cpp:240` → `DROP`).
- **Project constraint honored:** a match only affects the **output file** /
  counters; it performs **no real network blocking/forwarding**. For future live
  monitoring, a rule match must be treated as **log/label only**, not an actual
  firewall action. (Verified: no socket/forwarding code exists.)

---

## 12. Statistics & Metrics

| Metric | Definition | Update location | Thread safety | Availability |
|---|---|---|---|---|
| total_packets | packets read | `dpi_mt.cpp:487`, `dpi_engine.cpp:202` | atomic | MT, class |
| total_bytes | sum data.size | `:488`, `:203` | atomic | MT, class |
| tcp/udp_packets | per-proto count | `:489-490`, `:205-209` | atomic | MT, class |
| forwarded/dropped | per-packet | `:254-257`, `fast_path.cpp:71-75` | atomic | MT, class |
| app_counts | **per-packet** `recordApp` | `dpi_mt.cpp:250` | mutex | MT (inflated) |
| detected_snis | sni→app | `:183` | mutex | MT |
| per-FP processed | loop count | `:228` | atomic | MT |
| LB dispatched/received | per LB | `:58,66` | atomic | MT, class |
| active connections | flows_.size / tracker | `fast_path.cpp:284` | per-FP | class |

- **Note (Medium):** MT `recordApp` is called **per packet**
  (`dpi_mt.cpp:250`), not per flow, so `app_counts` and the APP BREAKDOWN
  percentages are **packet-weighted**, not connection-weighted (observed:
  HTTPS 50.6% = 39/77 packets).
- ST uses plain `uint64_t` counters (single-thread) + `app_stats` map.
- **Live-capture readiness:** atomics + per-FP counters are adequate for live
  metrics; the per-packet app inflation and lack of flow expiry should be
  addressed when adding live stats (future).

---

## 13. Build System & Dependencies

- **Build system:** CMake ≥ 3.16 (`CMakeLists.txt:1`), C++17 required
  (`:4-5`), `CMAKE_EXPORT_COMPILE_COMMANDS ON`.
- **Target:** `packet_analyzer` from `src/main.cpp` + `pcap_reader.cpp` +
  `packet_parser.cpp` only (`:9-19`). **No `Threads`/`pthread`, no
  `sni_extractor.cpp`/`types.cpp`/component files.**
- **Compiler:** portable; README documents MSVC `cl`, MinGW `g++`, WSL `g++`.
  The MT/ST engines need `-pthread` (MinGW/Linux) — **Verified** during local
  build (a `-pthread` build of `dpi_mt.cpp` succeeds; the CMake target does not
  use threads).
- **External libs:** **none** for the offline engine (Verified: only stdlib).
- **Platform:** source is portable, but **Windows compatibility is not
  guaranteed by inspection alone** (Unverified for the class engine; the ST/MT
  engines were Observed to build+run locally with MinGW GCC 16.2.0 **static**).
- **Npcap (future) would require:** Npcap **SDK** (headers `pcap.h`,
  `Packet32.h`), import lib `wpcap.lib`/`Packet.lib`, runtime `wpcap.dll` +
  `Packet.dll`, include/lib paths, and `#include <pcap.h>` in a new capture
  source. Not present today (Verified: no Npcap references anywhere).

---

## 14. Existing Test Coverage

- **Tests found:** **none** (Verified: no `tests/`, no `*test*` source, no test
  config in `CMakeLists.txt`). `generate_test_pcap.py` only **generates** a
  sample capture; it asserts nothing.
- **Executed verification during this audit:** a local **static** build of
  `dpi_mt.cpp` and `main_working.cpp` (MinGW GCC 16.2.0, `-static`) ran on
  `test_dpi.pcap` and produced a report (77 packets). This is a **smoke run**,
  not an automated test, and is **Observed**, not a regression suite.
- **Missing tests (all):** parsing, malformed/truncated packets, IPv6/VLAN,
  flow tracking, reverse-direction, HTTP Host, TLS SNI, segmentation, QUIC
  underflow, classification precedence, rule matching, queue overload/shutdown,
  flow affinity, concurrent stats, memory ownership.

---

## 15. Npcap Integration Feasibility

**Most suitable integration point (Verified):** the **reader loop**, where
frames enter the owning buffer:
- Class engine: `DPIEngine::readerThreadFunc` → `createPacketJob`
  (`dpi_engine.cpp:170-284`).
- MT engine: `DPIEngine::process` read loop (`dpi_mt.cpp:437-496`).
Both already **copy/move** frame bytes into an owning `std::vector` before
queuing, so a live source can produce the same `RawPacket`/`Packet` with a
`network`/DLT tag.

### Approach A — Minimal integration (recommended)
Add a `LiveCaptureSource` that, per `pcap_next_ex`, fills a `RawPacket`
(copy bytes + header) and runs the **existing** parse→dispatch loop. Reuse the
current engine unchanged otherwise.

### Approach B — Common packet-source abstraction
Introduce an interface `IPacketSource { bool next(RawPacket&); LinkType link(); }`
with `PcapFileSource` and `NpcapLiveSource`. Only justified if the project
commits to one engine and wants clean offline/live parity.

| Criterion | Approach A | Approach B |
|---|---|---|
| Code changes | Small (one new source + one `main`) | Larger (refactor reader, new iface) |
| Compatibility | High (offline path untouched) | Medium (touches reader) |
| Maintainability | Medium (duplication remains) | High |
| Memory ownership | Copy at source (safe) | Copy at source (safe) |
| Threading | Reuse existing | Reuse existing |
| Testability | Medium | High (mock source) |
| Risk to offline | **Low** | Medium |

**Recommendation:** **Approach A now**, and **separately** converge the three
engines onto the class-based one (or delete the dead ones) before/with Part 1.
**Reject** non-Ethernet DLTs explicitly (log + skip) until the parser handles
them (§7). **Do not** expand into reassembly/IPv6/firewall in Part 1.

---

## 16. Windows 11 Live-Capture Risks

- **Npcap install** required (separate download); **Unverified** on this host.
- **Admin/permissions:** capture generally needs an elevated/authorized adapter;
  Npcap "WinPcap API-compatible" mode and "restrict to administrators" settings
  affect access.
- **Adapter availability / identifiers:** interfaces are enumerated by
  Npcap (`pcap_findalldevs`); names are GUIDs, not friendly — selection UX
  needed.
- **Wi-Fi:** **promiscuous mode does not guarantee seeing all Wi-Fi traffic**
  (monitor mode differs; encrypted/other-client frames may be invisible).
- **Ethernet:** sees only frames delivered to the adapter (plus broadcast/
  multicast); switched networks hide other hosts' unicast.
- **Data-link types:** Ethernet (DLT 1) typical, but **raw IP / SLL / radiotap**
  possible → parser rejects/misparses (§7). **Critical.**
- **Drops / disconnects:** capture can drop under load (`pcap_stats`); interface
  reset yields errors/EOF — handle gracefully.
- **Visibility limits:** only traffic to/from the local adapter is observable;
  end-to-end traffic elsewhere on the LAN/Internet is not.

---

## 17. Actual Architecture Diagrams

### A. Single-threaded (as built path vs. documented engine)
```mermaid
flowchart LR
    F[PCAP file] --> R[PcapReader]
    R --> P[PacketParser Eth/IPv4/TCP/UDP]
    P --> C{valid IP?}
    C -- no --> X[skip]
    C -- yes --> FT[FiveTuple + flows map]
    FT --> SNI[443? SNIExtractor] 
    FT --> HTTP[80? HTTPHostExtractor]
    FT --> FALL[DNS/port fallback]
    SNI --> CL[sniToAppType]
    HTTP --> CL
    FALL --> CL
    CL --> RULE[BlockingRules.isBlocked]
    RULE -- blocked --> D[drop]
    RULE -- allow --> O[write output PCAP]
```
(Built target `main.cpp` is only `F→R→P→print`; the DPI flow above is
`main_working.cpp`, **not built**.)

### B. Multithreaded (`dpi_mt.cpp`)
```mermaid
flowchart LR
    F[PCAP] --> RD[Reader in process()]
    RD -->|hash%n| LB0[LB0]
    RD -->|hash%n| LB1[LB1]
    LB0 -->|hash%m| FP0[FP0]
    LB0 -->|hash%m| FP1[FP1]
    LB1 -->|hash%m| FP2[FP2]
    LB1 -->|hash%m| FP3[FP3]
    FP0 & FP1 & FP2 & FP3 --> OQ[output_queue]
    OQ --> OW[Output thread -> output PCAP]
    FP0 -. own flows .-> FT0[(flows_)]
    FP1 -. own flows .-> FT1[(flows_)]
    FP2 -. own flows .-> FT2[(flows_)]
    FP3 -. own flows .-> FT3[(flows_)]
```

### C. Packet ownership
```mermaid
flowchart LR
    D[file bytes] --> RV[RawPacket.data vector OWN]
    RV -->|class: copy| JV[PacketJob.data vector OWN + payload_data* non-own]
    RV -->|MT: move| MV[Packet.data vector OWN + offsets]
    JV --> Q[queue]
    MV --> Q
    Q --> W[worker/output -> write or free]
```

### D. Proposed future live-capture (not implemented)
```mermaid
flowchart LR
    subgraph EXISTING
      R2[existing parse/dispatch loop] --> ENG[existing DPI engine]
    end
    subgraph PROPOSED
      NIC[Npcap adapter] --> LS[LiveCaptureSource pcap_next_ex]
      LS -->|copy frame + DLT| R2
    end
    ENG --> OUT[existing output / live stats]
```

---

## 18. Identified Bugs & Technical Limitations

Severity key in §20 header. Each item: evidence → impact → action.

1. **QUIC SNI pointer underflow — Critical.** `sni_extractor.cpp:291-296`
   (`payload + i - 5`, `i` from 0). OOB read/crash. Action: guard `i>=5` (future).
2. **Parser ignores link-layer type; assumes Ethernet — Critical (for Npcap).**
   `packet_parser.cpp:28,62-82`; `pcap_reader.cpp:20` stores `network` unused.
   Action: branch on DLT; reject non-Ethernet for now.
3. **No IPv6 / no VLAN — High.** `packet_parser.cpp:33,100`. Action: add later;
   reject/skip for Part 1.
4. **No bidirectional flow affinity (MT) — High.** `dpi_mt.cpp:343,494`;
   reverse 5-tuple hashes elsewhere. Action: canonicalize tuple or accept
   split flows.
5. **Unbounded `flows_` in MT (and ST) — High (live).** no eviction in
   `dpi_mt.cpp` / `main_working.cpp`. Action: add expiry (future).
6. **No TCP reassembly → SNI/Host missed when segmented — High.**
   `sni_extractor.cpp` single-packet. Action: document limitation; future.
7. **MT shutdown uses fixed 500 ms sleep — Medium.** `dpi_mt.cpp:502`. Possible
   truncation. Action: proper drain protocol (future).
8. **Per-packet `recordApp` inflates app stats — Medium.** `dpi_mt.cpp:250`.
9. **Over-broad classification substrings (`x.com`, `t.co`) — Medium.**
   `types.cpp:110-111`. Misclassifies netflix/microsoft.
10. **`PacketJob::payload_data` fragile non-owning pointer — Medium.**
    `types.h:148`, `dpi_engine.cpp:279`. Use offsets (future).
11. **CMake builds the wrong target (printer, not DPI); no threads — Medium.**
    `CMakeLists.txt:9-19`. Action: fix build (future, with approval).
12. **`main_simple.cpp` reads `raw.data[14]`/`[payload_offset+12]` with weak
    size guards — Medium.** `main_simple.cpp:46-48`. OOB on tiny packets.
13. **Committed `dpi_engine` is macOS Mach-O; artifacts committed — Low.**
14. **Unaligned `reinterpret_cast` reads in parser — Low (UB, x86-ok).**
    `packet_parser.cpp:78,141-150`.
15. **orig_len not preserved (set = incl_len) — Low.** `dpi_mt.cpp:424`.
16. **Documentation vs. build mismatch — Low/Medium.** README documents
    `main_working`/`dpi_mt`; CMake builds `main.cpp`.

---

## 19. Recommended Minimal Changes (do NOT implement now)

1. Pick **one** engine (recommend the class-based `dpi_engine.cpp` set) and make
   the build target it; mark the others experimental or remove (needs approval).
2. Add a `LiveCaptureSource` (Approach A) that copies frames into the existing
   owning buffer and tags the **link type**.
3. Make the reader/parser **link-type aware**; **reject** non-Ethernet DLTs with
   a clear message for Part 1.
4. Fix the QUIC underflow and the classification substrings.
5. Add flow expiry + bounded queues behavior for live; replace the 500 ms sleep
   with a real drain.
6. Add a minimal test harness (parse, malformed, SNI, classification, rules).

---

## 20. Proposed Implementation Roadmap (Part 1 only)

Order preserved: **(1) live capture → (2) dashboard [future Part 2] →
(3) deployment [future Part 3].** Do not expand into reassembly/IPv6/firewall.

| Stage | Objective | Files expected to change | Dependencies | Acceptance criteria | Verification | Risks |
|---|---|---|---|---|---|---|
| S1 Standardize engine | One engine built | `CMakeLists.txt`, maybe delete dead mains | none | `packet_analyzer` runs DPI on `test_dpi.pcap` | smoke run | Low |
| S2 Link-type gate | Reject non-Ethernet DLT | new source + reader | S1 | non-Eth DLT logged+skipped | unit test | Low |
| S3 Npcap enumeration | List adapters | new `live_capture.cpp` | S1 | prints adapters | manual (Unverified) | Admin/driver |
| S4 Interface selection | Choose adapter | `live_capture.cpp`, CLI | S3 | selected adapter opens | manual | Index/GUID |
| S5 Live acquisition | `pcap_next_ex` loop | `live_capture.cpp` | S4 | packets captured | manual | Drops |
| S6 Copy into pipeline | Frame→owning buffer | `live_capture.cpp` | S5, S2 | same parse path | diff vs file | UAF if not copied |
| S7 Bounded queue behavior | No loss/deadlock | queue config | S1 | stress run | test | Medium |
| S8 Flow affinity | Bidirectional or documented | hashing | S1 | reverse flows consistent | test | Medium |
| S9 Capture lifecycle | open/close/stats | `live_capture.cpp` | S5 | clean shutdown | manual | Medium |
| S10 Live statistics | reuse counters | stats | S1 | live counts | manual | Low |
| S11 Offline regression | keep file mode working | tests | S1 | file mode unchanged | test | Low |
| S12 Live Windows test | real capture | docs | S3-S10 | captures live | manual (Unverified) | Wi-Fi limits |
| S13 Docs | update | `README.md` | all | accurate | review | Low |

---

## 21. Unresolved Questions & Dependencies

- Which engine is canonical? (Build currently ships the printer.)
- Is bidirectional flow affinity required, or is per-direction acceptable?
- Target adapters: Ethernet only, or Wi-Fi too (monitor-mode limits)?
- Acceptable to require Administrator for capture?
- Is preserving `orig_len` needed for the dashboard?
- Real Windows/Npcap runtime is **Unverified** here (no Npcap installed).

---

## 22. Final Instructions — Compliance Statement

1. **No source code or build configuration was modified.** (Verified: only this
   report file was created.)
2. **Files created/modified during the audit:**
   - Created: `STAGE_A_REPOSITORY_AUDIT.md` (this file).
   - `CODEBASE_ARCHITECTURE.md`: **not created** — not necessary; this report
     covers architecture.
   - No other files created, deleted, renamed, or moved.
3. **Actual existing architecture:** offline PCAP → parse (Ethernet/IPv4/
   TCP/UDP) → directional 5-tuple flow → SNI/Host classification → rule check →
   write filtered PCAP. Three parallel implementations exist; the build ships a
   packet printer, not the DPI engine.
4. **Most important integration risks:** (a) parser assumes Ethernet and ignores
   link type; (b) QUIC SNI pointer underflow; (c) no bidirectional flow affinity
   + unbounded flow tables; (d) no TCP reassembly; (e) build/entry-point
   mismatch.
5. **Recommended Npcap approach:** Approach A (minimal), after standardizing on
   one engine and adding link-type gating.
6. **Roadmap:** see §20 (S1–S13), Part 1 only.
7. **Could not be verified:** real Windows 11 + Npcap capture behavior, adapter
   enumeration, permissions, Wi-Fi visibility, and any runtime concurrency
   behavior (no automated tests exist). These are marked **Unverified**.

**STOP AFTER COMPLETING THE AUDIT.** No Stage B / implementation performed.