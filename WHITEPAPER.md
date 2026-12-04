# Jew++ (`jewppc`) Language Specification and ShekelChain Layer-1 Protocol Architecture

**Document Class:** Formal Protocol and Language Architecture Specification  
**Version:** 1.0.0  
**Status:** Normative Implementation Reference  

## Abstract

This specification defines (1) the **Jew++ (`jewppc`)** statically-typed systems programming language featuring UTF-8 bidirectional Hebrew syntax, ternary Kleene logic, static ownership and pool-reuse verification (`Kashrut` and `Tea-Bag` resource management), and C++20 native code generation; and (2) the **ShekelChain (`shekeld`)** Layer-1 distributed ledger protocol implemented directly in Jew++ (`.jpp`), incorporating Proof-of-Gematria work verification, Reverse Fee Auction settlement, deterministic UTXO accounting, mandatory 10% protocol Maaser allocation, automated dust consolidation, temporal Demurrage, Zero-Trust transaction quarantine, Shidduch peer scoring, interactive challenge-response RPC authentication, Minyan quorum finality, Shabbat temporal suspension, and hardware telemetry failover checkpoints.

Normative requirement keywords (`MUST`, `MUST NOT`, `SHALL`, `SHOULD`) are interpreted in accordance with IETF RFC 2119.

---

## 1. The Jew++ (`jewppc`) Language and Compilation Pipeline

### 1.1 Compiler Architecture

The `jewppc` toolchain executes a deterministic multi-stage compilation pipeline:

```text
  [.jpp UTF-8 Source Modules]
              |
              v
  UTF-8 / BiDi Scalar Lexer & Gematria Evaluator
              |
              v
  Recursive Descent Parser  -->  AST
              |
              v
  Static Semantic, Type, Kashrut & Tea-Bag Pool Analyzer
              |
              v
  C++20 Code Generator + Embedded <beit_knesset> Runtime
              |
              v
  Native Host Toolchain (MSVC cl.exe / g++ / clang++)  -->  Native Binary
```

### 1.2 Lexical Model and Core Primitives

1. **Bidirectional Source Normalization:** Right-to-Left (RTL) directional formatting scalars (`U+200E`, `U+200F`, `U+202A`..`U+202E`, `U+2066`..`U+2069`) MAY be inserted anywhere inside source files for editor display alignment. The lexer strips directional formatting marks during token assembly while preserving column coordinates.
2. **Keywords:** `פונקציה` (function), `משתנה` (mutable binding), `קבוע` (immutable binding), `החזר` (return), `אם` / `אחרת` (conditional), `כל_עוד` (while loop), `עבור` / `בתוך` (range/collection iteration), `מבנה` (struct), `מנה` (tagged union), `התאם` (exhaustive pattern match), `כלול` (module inclusion), `נדר` (runtime invariant), `מניין` / `משימה` (structured fork-join concurrency).
3. **Scalar and Aggregate Types:**
   - `מספר`: Signed 64-bit two's-complement integer (`int64_t`).
   - `שקל`: Unsigned 64-bit fixed-point currency unit denominated in **Agorot** (`uint64_t`, where `1 SHK = 100 AGR`). Runtime arithmetic (`+`, `-`, `*`, `/`, `%`) enforces checked overflow and underflow guards (`ERR_SHEKEL_ARITHMETIC_UNDERFLOW`, `ERR_SHEKEL_ARITHMETIC_OVERFLOW`).
   - `שבר`: IEEE-754 double-precision floating-point scalar (`double`).
   - `מחרוזת`: UTF-8 string (`std::string`).
   - `בתים`: Contiguous byte sequence (`std::vector<uint8_t>`).
   - `בוליאני`: Three-valued Kleene logic (`TriBool`: `אמת` = true, `שקר` = false, `אולי` = indeterminate).
4. **Gematria Literals:** Single-quoted Hebrew numeral literals (e.g., `'חי'` = `18`, `'תריג'` = `613`) evaluate statically to integer values using canonical Hebrew standard and final-form (*sofit*) letter mappings and are first-class operands in arithmetic and bitwise (`&`, `|`, `^`, `<<`, `>>`, `~`) expressions.

### 1.3 Kashrut Memory Safety Analysis (`ERR_KASHRUT_VIOLATION`)

All heap resources allocated via `כשר(val)` (`KosherBox<T>`) or `כשר[T; N]` (`KosherBuffer<T>`) are governed by linear flow-sensitive ownership rules enforced prior to C++20 emission:

- Every live `כשר` allocation MUST be explicitly released via `לנקות var` along every control-flow path prior to scope exit, `החזר`, `שבור`, or `המשך`.
- Reading or writing an uninitialized binding, releasing an already cleaned binding (double clean), or dereferencing/indexing after `לנקות` emits `ERR_KASHRUT_VIOLATION`.
- Managed `כשר` references and raw foreign pointers (`טרף_מצביע<T>`) MUST NOT coexist in the same expression or statement unless explicitly confined within an isolated `הכשר { ... }` boundary block.

### 1.4 Tea-Bag Object Pool (`MAX_REUSE_CYCLES = 5`, `ERR_WASTEFUL_ALLOCATION_DISALLOWED`)

To prevent heap fragmentation and information leakage across repeated buffer lifecycles:

1. Freed `כשר` allocations are scrubbed byte-for-byte with volatile `secure_zero_memory` prior to pool insertion.
2. Buffers are bucketed by element type and power-of-two size class (`min 4`).
3. If a `כשר` allocation requests a size class that currently holds an unretired pooled slab in the analyzer's local reuse stack, compilation aborts with `ERR_WASTEFUL_ALLOCATION_DISALLOWED`. Callers MUST acquire the pooled slab via `מחזר_כשר`.
4. After `MAX_REUSE_CYCLES = 5` lifecycle uses (initial allocation + 4 reuses), `לנקות` retires the slab directly to the host OS allocator (`::operator delete`).

### 1.5 Standard Library (`<בית_כנסת>`)

The embedded C++20 header `stdlib/beit_knesset.hpp` implements pure zero-external-dependency bindings for RFC 8032 `Ed25519`, full `BLAKE3`, `SHA-256`, `Base58Check` (`SHK1...`), big-endian length-prefixed binary codecs, cross-platform non-blocking TCP sockets (`net_listen`, `net_accept`, `net_connect`, `net_select`, `net_send_frame`, `net_recv_frame`), UTC Shabbat epoch computation, `שבת(ms)` synchronized thread suspension, typed channels, atomic disk writes, and host CPU load/thermal telemetry (`sys_cpu_load_tenths`, `sys_cpu_temp_tenths`).

---

## 2. ShekelChain Layer-1 Consensus (`קונצנזוס.jpp`)

### 2.1 Proof-of-Gematria Work Invariant

For candidate block header `H` and 64-bit `nonce`:

$$D = \mathrm{BLAKE3}(\mathrm{EncodeBinary}(H \parallel \mathrm{nonce}))$$

A block header satisfies Proof-of-Gematria under difficulty target $k$ leading zero bits if and only if:

1. $\mathrm{LeadingZeroBits}(D) \ge k$, AND
2. $\left(\sum_{i=0}^{31} D_i\right) \bmod 18 = 0 \quad (\text{Chai Invariant}, \text{'חי'} = 18)$.

### 2.2 Reverse Fee Auction (Mempool Negotiation)

Each standard `TRANSFER` transaction enters the mempool signed with three fee parameters (all in `AGR`):

- `initial_fee_bid`: Initial fee offer broadcast by the sender.
- `min_fee`: Signed minimum acceptable fee floor (`min_fee <= initial_fee_bid`).
- `chutzpah_ceiling`: Maximum fee tolerated (`initial_fee_bid <= chutzpah_ceiling`).

Competing validators broadcast signed `CounterOffer` frames lowering the proposed fee toward `min_fee`. Candidate block assembly MUST settle each `TRANSFER` transaction strictly below its initial offer:

- **Un-discounted Rejection:** If any `TRANSFER` transaction settles with `settled_fee == initial_fee_bid`, block validation MUST reject with `ERR_TRAGIC_FULL_PRICE_TX`.
- **Bounds Enforcement:** Settlements violating `settled_fee > chutzpah_ceiling` fail with `ERR_CHUTZPAH_CEILING_EXCEEDED`; settlements below `min_fee` fail with `ERR_FEE_BELOW_MIN`.
- **Fork-Choice Objective:** Valid competing blocks are ranked descending by:

$$\mathrm{Score}(B) = \left\lfloor \frac{\mathrm{tx\_count}(B) \times 1000}{\max(1, \mathrm{mean\_settled\_fee}(B))} \right\rfloor$$

with lexicographic `block_hash` tie-breaking.

---

## 3. Monetary Economics, Dust Consolidation & Demurrage (`כלכלה.jpp`)

### 3.1 Mandatory 10% Maaser Allocation

Let $F_{\text{total}} = \sum \mathrm{settled\_fee} + \sum \mathrm{demurrage}$. Every valid block with $F_{\text{total}} > 0$ MUST contain a `MAASER` system output crediting `TZEDAKAH_RESERVE_ADDRESS` (`SHK1TzedakahPoo1111111111111111111111`) with:

$$M_{\text{req}} = \left\lceil \frac{F_{\text{total}}}{10} \right\rceil$$

Any block omitting this output or under-allocating by even `1 AGR` fails consensus validation with `ERR_CONSENSUS_MAASER_DEFICIT`.

### 3.2 Zero-Balance Tzedakah Subsidy

Accounts holding `0 AGR` spendable balance may submit a `SUBSIDY` transaction claiming `5 AGR` from `TZEDAKAH_RESERVE_ADDRESS` with `settled_fee = 0`, rate-limited to at most once every `50` blocks per recipient address.

### 3.3 Automated Dust Consolidation (`DustCollector`, `איחוד_אבק`)

The `DustCollector` scans the active UTXO map for spendable outputs valued in the inclusive interval $[1, 3]\ \mathrm{AGR}$ belonging to a single owner (minimum 2 inputs). It produces a fee-exempt (`settled_fee = 0`), single-output transaction (`tx_type = "איחוד_אבק"`) satisfying:

$$\sum_{j} \mathrm{amount}(\mathrm{input}_j) = \mathrm{amount}(\mathrm{output}_0), \qquad |\mathrm{outputs}| = 1$$

with no change output permitted.

### 3.4 Monetary Velocity Demurrage

For an unspent UTXO created at height $h_0$ and spent at height $h$:

- Let $\mathrm{age} = h - h_0$.
- For $\mathrm{age} \le 1000$ blocks, Demurrage decay is `0 AGR`.
- For $\mathrm{age} > 1000$ blocks, let $p = \lfloor (\mathrm{age} - 1000) / 100 \rfloor$. The UTXO forfeits $1\%$ per $100$-block period:

$$\mathrm{decay} = \min\left(\mathrm{amount}, \left\lfloor \frac{\mathrm{amount} \times p}{100} \right\rfloor\right)$$

Decayed value enters $F_{\text{total}}$, of which $10\%$ goes to `TZEDAKAH_RESERVE_ADDRESS` and $90\%$ accrues to the block validator.

---

## 4. Zero-Trust Quarantine & Provenance Verification (`אבטחה.jpp`)

Incoming transactions pass through an admission gate before entering the active mining mempool:

1. **Free-Lunch Detection (`SUSPICIOUS_FREE_LUNCH`):** Transactions with `initial_fee_bid == 0`, `tx_type == "SUBSIDY"`, or output-to-fee ratio exceeding `1000:1` (excluding `COINBASE`, `MAASER`, and `איחוד_אבק`) are flagged with `SUSPICIOUS_FREE_LUNCH`.
2. **Genesis Lineage Audit:** All referenced input UTXOs MUST trace unambiguously to `GENESIS` or `GENESIS_DERIVED` provenance (`ERR_PROVENANCE_BREAK` otherwise).
3. **Auxiliary Anti-Spam PoW:** Every user transaction MUST carry an `antispam_nonce` such that `BLAKE3("ANTISPAM|" || tx_id || "|" || nonce)` meets the anti-spam target bit threshold (`4` leading zero bits).
4. **3-Block Maturation:** Flagged transactions reside in `quarantine` until `current_height - admitted_height >= 3`, at which point `קדם_הסגר_בלוק` promotes verified entries into the active `mempool`.

---

## 5. Peer-to-Peer Wire Protocol & Authenticated RPC (`רשת.jpp`, `p2p.jpp`)

All TCP frames use big-endian 4-byte length-prefixed headers (`max 16 MiB`) encapsulating field-count/length binary vectors (`pack_binary`/`unpack_binary`), supporting both numeric IPv4 addresses and DNS hostnames via `getaddrinfo`:

1. **Three-Round Handshake & Network Isolation:**
   - `HANDSHAKE_INIT` (10 fields including `network_id`) -> `HANDSHAKE_COUNTER` (9 fields intersecting bounds for `max_packet_bytes`, `ping_timeout_ms`, `bandwidth_quota`) -> `HANDSHAKE_CONFIRM` / `HANDSHAKE_ACCEPTED`.
   - Peers advertising mismatched `network_id` values or divergent Genesis blocks are rejected with `ERR_NETWORK_MISMATCH`.
2. **Multi-Peer Gossip, Auto-Reconnect & Fork Reorganization:**
   - Connected nodes exchange reachable peer endpoints via `PEER_LIST`, automatically attempt reconnection to dropped peers on a periodic timer, synchronize missing height intervals via `PEER_SYNC_REQ`, and perform full Genesis-verified chain replacement (`PEER_CHAIN_REQ` / `PEER_CHAIN_RESP`, `החלף_קצה_מזלג`, `החלף_שרשרת_אם_ארוכה_יותר`) favoring longer chains or higher `(tx_count * 1000) / mean_settled_fee` unfinalized tips.
3. **Shidduch Peering ROI Scoring (`ERR_INSUFFICIENT_DOWRY_METRICS`):** Both peers compute a `[0, 100]` weighted composite score across uptime (`35` pts), round-trip latency (`25` pts), bandwidth quota (`20` pts), and validator stake (`20` pts). Peers scoring strictly below `MIN_DOWRY_THRESHOLD = 60` are rejected with `ERR_INSUFFICIENT_DOWRY_METRICS`.
4. **Interactive `WHY_DO_YOU_ASK` RPC Authentication:**
   - Client transmits `RPC_BALANCE_REQ`, `RPC_UTXOS_REQ`, `RPC_HISTORY_REQ`, or `RPC_STATUS_REQ`.
   - Server issues a fresh BLAKE3 challenge frame: `["WHY_DO_YOU_ASK", ChallengeNonce, RequestTag]`.
   - Client signs `"PROVE|" || ChallengeNonce || "|" || RequestTag` via Ed25519 and replies with `["RPC_CHALLENGE_PROOF", ChallengeNonce, PubKey, Sig]`.
   - Server verifies the Ed25519 signature (`ERR_INVALID_CHALLENGE_PROOF` on failure) before releasing ledger state or newest-first address transaction history.
5. **UPnP IGD Port Mapping & Encrypted Wallet Persistence:**
   - Nodes launched with `--upnp` perform SSDP discovery (`239.255.255.250:1900`) and SOAP `AddPortMapping` / `GetExternalIPAddress` negotiation against compatible IGD routers.
   - Persistent `SHEKEL_WALLET_V2` key files derive independent encryption and MAC keys from user passphrases via a 65,536-iteration keyed BLAKE3 chain with 128-bit CSPRNG salt and constant-time MAC verification.

---

## 6. Finality, Shabbat Governance & Hardware Telemetry (`ניטור.jpp`)

1. **Minyan Quorum Finality:** Each validator signs an Ed25519 `MinyanVote` over `"MINYAN|" || block_hash || "|" || height`. A tentative block transitions to `FINALIZED` upon collecting distinct valid signatures from at least `--minyan-size` validators (`10` production default; configurable to `2` for local dual-node clusters), emitting `WAITING_FOR_MINYAN (c/n)` -> `MINYAN_READY (c/n)`.
2. **Shabbat Temporal Lock:** `--shabbat-mode` accepts `strict` (Friday 18:00 UTC through Saturday 18:00 UTC), `fast` (30-second lock triggered every 70th block), or `off`. While locked, mempool writes and block production reject with `ERR_TEMPORAL_SHABBAT_LOCK_ACTIVE`; authenticated read-only balance, history, and status RPC queries remain operational.
3. **Hypochondria Telemetry, Live HTTP Monitor & Tzava'ah Checkpoint:** Periodic probes evaluate host CPU temperature and CPU utilization in tenths (`371 = 37.1°C / 37.1%`). Exceeding `371` emits `STATE_CRITICAL_HYPOCHONDRIA_WARNING`, generates an Ed25519-signed `Tzava'ah Snapshot` frame (`PEER_TZAVAAH`) for peer broadcast, and writes an atomic recovery snapshot to `<data-dir>/tzavaah_emergency.bak`. Nodes expose a local HTTP/1.1 read-only monitoring dashboard (`--web-port`, default `port + 2000`) serving live chain, peer, block, mempool, and hashrate telemetry via `GET /api/status`.
