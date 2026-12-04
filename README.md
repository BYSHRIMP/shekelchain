# Jew++ (`jewppc`) & ShekelChain (`shekeld`)

Production reference implementation of the **Jew++ (`jewppc`)** systems programming compiler and the **ShekelChain (`shekeld`)** Layer-1 cryptocurrency node written directly in Jew++ (`.jpp`).

See [WHITEPAPER.md](./WHITEPAPER.md) for the full normative protocol specification.

## Repository Layout

```text
jewpp-shekelchain/
├── Cargo.toml                         # Rust toolchain manifest for `jewppc`
├── WHITEPAPER.md                      # Formal RFC/ISO protocol and language specification
├── README.md                          # Build, CLI, cluster, and verification guide
├── compiler/src/
│   ├── main.rs                        # `jewppc` CLI driver, module loader, C++20 build backend & tests
│   ├── lexer.rs                       # UTF-8/BiDi lexer, Gematria evaluator, bitwise tokens
│   ├── parser.rs                      # Recursive descent parser
│   ├── ast.rs                         # AST nodes (Bytes, Bitwise, ReuseKosher, Hechsher)
│   ├── kashrut_pool_analyzer.rs       # Type checker, Kashrut safety & Tea-Bag pool reuse analyzer
│   ├── codegen.rs                     # C++20 code generator
│   └── diagnostics.rs                 # Formal span diagnostics and error codes
├── stdlib/
│   └── beit_knesset.hpp               # C++20 stdlib (BLAKE3, SHA-256, Ed25519, Base58Check, TCP, STUN, HTTP, Pool)
├── gui/
│   └── index.html                     # Pluggable external Web Wallet & Node UI (`--web-dir`)
└── shekelchain_jpp/
    ├── main.jpp                       # `shekeld` CLI and daemon entrypoint
    ├── crypto.jpp                     # Protocol structs, binary codecs, Gematria hash, Ed25519, Merkle root
    ├── אבטחה.jpp                      # Zero-Trust Quarantine, Genesis lineage & anti-spam PoW
    ├── כלכלה.jpp                      # 10% Maaser, 5 AGR subsidy, DustCollector (איחוד_אבק), Demurrage
    ├── ledger.jpp                     # Genesis allocation, UTXO engine, atomic disk persistence
    ├── קונצנזוס.jpp                   # Proof-of-Gematria mining, Reverse Fee Auction, block scoring
    ├── ניטור.jpp                      # Minyan finality, Shabbat lock, 37.1 Hypochondria Monitor & Tzava'ah
    ├── consensus.jpp                  # Consensus & fork-choice orchestrator
    ├── רשת.jpp                        # 3-round handshake, Shidduch peering ROI, WHY_DO_YOU_ASK RPC
    ├── p2p.jpp                        # Multiplexed TCP node daemon & concurrent Minyan tasks
    └── tests/
        └── integration_tests.jpp      # End-to-end protocol verification suite written in pure Jew++
```

## Prerequisites

- **Rust Toolchain:** `cargo` and `rustc` (`edition = "2021"`, zero external crate dependencies).
- **C++20 Compiler:** MSVC Build Tools / Visual Studio (`vswhere.exe` auto-detected on Windows) or `g++` / `clang++` supporting `-std=c++20`.

## Build Instructions

### 1. Build and Test the `jewppc` Compiler

```powershell
cargo test
cargo build --release
```

This produces `target/release/jewppc.exe` (or `target/release/jewppc` on Unix).

### 2. Compile the Native `shekeld` Node Binary

```powershell
.\target\release\jewppc.exe build shekelchain_jpp\main.jpp -o target\release\shekeld.exe
```

To type-check and verify Kashrut/Tea-Bag pool invariants without linking:

```powershell
.\target\release\jewppc.exe check shekelchain_jpp\main.jpp
```

### 3. Run the Pure Jew++ Protocol Integration Test Suite

```powershell
.\target\release\jewppc.exe run shekelchain_jpp\tests\integration_tests.jpp
```

To exercise live environment-injected Hypochondria telemetry thresholds:

```powershell
$env:SHEKELD_SIM_TEMP_TENTHS = "372"
.\target\release\jewppc.exe run shekelchain_jpp\tests\integration_tests.jpp
```

## Standalone Distribution & Quick Start (Windows / Cross-Platform)

On Windows, `jewppc` links generated binaries statically (`/MT`), so [shekeld.exe](file:///c:/Users/xnl/Documents/jewpp-shekelchain/target/release/shekeld.exe) runs standalone on another 64-bit Windows system without requiring external C++ runtime DLLs.

### Guided Interactive Console (Recommended for End Users)

Launch `shekeld.exe` with no arguments (or run `ShekelChain.bat`) to open the guided interactive menu:

```powershell
.\ShekelChain.bat
```

The console automatically creates and loads `shekel_wallet.key`, discovers public peers and relays via `seeds.txt` / `--seed-url` / DNS seeds / persistent `<data_dir>/peers.cache` (and serves live peer lists at `GET /api/seeds`), stores ledger data via append-only `blocks.log` + periodic `state_snapshot.bin` checkpoints, supports mining directly to encrypted/plaintext wallet files (`--wallet` / `--password`), CGNAT traversal via RFC 5389 STUN (`--stun`) and built-in TCP relay tunneling (`shekeld relay` + `--relay`), a token-authenticated localhost Web Wallet API (`/api/balance`, `/api/history`, `/api/send`, `/api/subsidy`, `/api/dust`), and a pluggable external Web GUI under `gui/index.html` (`--web-dir`).

## Operating a Remote or Local 2-Node ShekelChain Cluster

Start Node 1 (validator mining directly to an encrypted wallet file `--wallet`, with optional UPnP/STUN discovery and external Web GUI):

```powershell
.\target\release\shekeld.exe node --bind 0.0.0.0 --public-host <YOUR_IP_OR_HOSTNAME> --upnp --stun --port 6130 --web-port 8130 --web-dir .\gui --network friends_testnet --minyan-size 2 --shabbat-mode fast --difficulty 6 --data-dir .\cluster_n1 --wallet .\validator.key --password <WALLET_PASSWORD>
```

### Connecting Two Nodes Behind CGNAT Without Tailscale

Run a lightweight TCP rendezvous relay on any host with a reachable port:

```powershell
.\target\release\shekeld.exe relay --bind 0.0.0.0 --port 6135
```

Connect peers behind symmetric NAT/CGNAT to the relay without manual router port forwarding:

```powershell
.\target\release\shekeld.exe node --port 6130 --relay <RELAY_HOST>:6135 --stun --network friends_testnet --minyan-size 2 --shabbat-mode fast --wallet .\node_a.key --password <PASS>
.\target\release\shekeld.exe node --port 6131 --relay <RELAY_HOST>:6135 --stun --network friends_testnet --minyan-size 2 --shabbat-mode fast --wallet .\node_b.key --password <PASS>
```

Start Node 2 on another machine using the single-token invite code (supports IPv4 addresses and DNS hostnames):

```powershell
.\target\release\shekeld.exe join SHEKEL-INVITE/<HOST>/6130/friends_testnet/2/6/fast --port 6131 --web-port 8131
```

Create or encrypt a persistent wallet file on the client machine:

```powershell
.\target\release\shekeld.exe wallet init --file .\friend_wallet.key --password <WALLET_PASSWORD>
.\target\release\shekeld.exe wallet encrypt --file .\plain_wallet.key --password <WALLET_PASSWORD>
```

Send `5.25 SHK` (`525 AGR`) using `--shk` decimals (default fee bounds `initial=20`, `min=5`, `chutzpah=30`):

```powershell
.\target\release\shekeld.exe send --node <HOST>:6130 --from-seed genesis_validator --to <RECIPIENT_SHK1_ADDR> --shk 5.25
```

Spend back from a password-encrypted wallet file (or raw `--from-seed-hex`):

```powershell
.\target\release\shekeld.exe send --node <HOST>:6131 --from-wallet .\friend_wallet.key --password <WALLET_PASSWORD> --to <TARGET_SHK1_ADDR> --shk 1.50
```

Query authenticated balance or transaction history (address queries work on encrypted wallet files without entering the decryption password):

```powershell
.\target\release\shekeld.exe balance --node <HOST>:6131 --wallet .\friend_wallet.key
.\target\release\shekeld.exe history --node <HOST>:6131 --wallet .\friend_wallet.key --limit 20
```

Claim a `5 AGR` zero-balance subsidy or consolidate `1..3 AGR` dust UTXOs:

```powershell
.\target\release\shekeld.exe subsidy --node <HOST>:6131 --from-wallet .\friend_wallet.key
.\target\release\shekeld.exe dust --node <HOST>:6131 --from-wallet .\friend_wallet.key
```

Inspect cluster state and finalized block count:

```powershell
.\target\release\shekeld.exe status --node <HOST>:6131
```
