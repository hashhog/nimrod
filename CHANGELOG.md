# Changelog

## [Unreleased]

### Consensus and script

- Match Bitcoin Core's witness-first `DecodeTx` order and `CheckTxScriptsSanity`.
- Tombstone UTXO-set coins spent earlier in the same block during block validation, and
  prevent block disconnect from resurrecting outputs created and spent in the same block.
- Add parallel script verification with Bitcoin Core `-par` semantics (`--par=N`).
- Cache BIP-143 and BIP-341 whole-transaction sighash data once per transaction, use an
  O(1) condition stack for nested `OP_IF`/tapscript branches, and align `CONST_SCRIPTCODE`,
  `FindAndDelete`, witness v1 branch ordering, and native P2A standardness with Core.
- Match Core's `invalidateblock`, `reconsiderblock`, and `preciousblock` chain-activation
  rules, remember consensus-invalid P2P blocks, and treat local I/O or UTXO-read faults
  as system errors rather than consensus-invalid verdicts.
- Set the regtest difficulty retarget interval to 144 blocks (matching Core).

### Storage and pruning

- Store block bodies once in flat `blk*.dat` files under
  `<datadir>/<network>/chainstate/blocks/` (keeping RocksDB fallback reads for older
  datadirs), byte-bound IBD checkpoints, and skip redundant clean-shutdown rewrites.
- Allow `--dbcache` to lower the coins cache down to Core's 4 MiB floor.
- Abort block application without committing the tip if writing the block body fails, and
  verify framed header hashes at `dataPos` before reporting a block body present.
- Enforce `blk*.dat` record size (`>= 80` bytes) and remaining-file bounds during
  `--import-blocks`.
- Serialize chainstate and mempool access across RPC, REST, rescan, audit, and sync
  threads with a chain lock, and backfill retained-range body holes from peers with
  accurate `pruned` and `pruneheight` reporting.

### P2P and sync

- Enable inbound P2P listening on `0.0.0.0` and `::` with half-open socket eviction,
  per-process random eviction netgroup seeds, and `--externalip`/`--discover` self-address
  advertisement.
- Align P2P handshake, `addr` relay, `getaddr` sampling/caching, and `getdata`
  announced-only transaction serving with Core; draw `addrman` `nKey` from the OS CSPRNG
  and key bans by canonical IPv6 addresses.
- Bound out-of-order `receivedBlocks` by total serialized bytes, free per-peer PRESYNC
  and unconnecting-headers state on disconnect, and require tip-extending headers to
  clear `minimumChainWork` before skipping PRESYNC.

### Mempool and mining

- Track mempool memory with Core's `DynamicMemoryUsage` model, trim to `--maxmempool`
  by lowest-feerate cluster chunk after expiring old entries, and report cluster fields
  on verbose mempool RPCs.
- Keep the mempool synchronized across block connect, disconnect, and reorg; orphan
  relayed child-before-parent transactions; and expand RBF conflicts via `spentBy`.
- Charge and report exact sigop cost in `getblocktemplate`, keep in-mempool parents ahead
  of children, and derive `mintime` from median time past.

### RPC, REST, and metrics

- Add the regtest-only `setmocktime` RPC (hidden from `help`, matching Core) and expand
  named-parameter support to 25 methods.
- Align `getblockchaininfo`, `getchaintips`, `gettxoutsetinfo`, `submitblock`, and pruned
  `getblock` (`-1`) error codes with Core; run `gettxoutsetinfo` and `dumptxoutset` off
  the chain lock.
- Count only authenticated in-flight requests against the 64-request RPC cap and route the
  `stop` RPC through clean main-loop shutdown.
- Bind the Prometheus metrics endpoint to `127.0.0.1` by default with idle client
  timeouts and a 16-connection cap.

### Wallet and PayJoin

- Credit wallet outputs on block connect and add `--fallbackfee=BTC/kvB` (default `0`).
- Keep imported private descriptors sealed (`listdescriptors` returns the public form),
  check the old passphrase in `walletpassphrasechange` while unlocked, and fail fast once
  a locked wallet exhausts its keypool (returning an unsigned PSBT from `send`).
- Sign owned inputs in `walletprocesspsbt` over the wallet's own prevout, validate PSBT
  sighash types, and refuse mismatched `non_witness_utxo` entries at decode time.
- Require an `https` scheme or `.onion` host before POSTing BIP-78 PayJoin PSBTs.

### Verification and documentation

- Add a self-checkable `proof/` bundle attesting from-genesis mainnet validation to
  height 958,794 along with Core vector and RPC checks.
- Rewrite `README.md` and add `docs/` (`building.md`, `running.md`, `rpc.md`,
  `status.md`, `architecture.md`).

## v1.0.2 — 2026-09-16

Changes since `v1.0.0`:

- fix: tip-extending `headers` on a chain at height H>0 skip PRESYNC. `22a60b8`
  classified them with cached `headerChain.totalWork` (not `getBlockProof`);
  a <2000 batch was then dropped as incomplete low-work with no log, so
  mainnet header sync timed out on every peer at 967057. Locator head is
  the active tip; inbound headers are logged before filtering.
- fix: `getMedianTimePastFromChain` is again the BIP113 median of the last
  min(11, n) timestamps (`59fee59`). `22a60b8` routed every lookup through
  `getHeaderByHeight`, which returns none when `hashes`/`byHash` are empty,
  so an 11-header window of times 100..1100 returned 0 instead of 600.
  Hash-index lookup is used only when `hashes` covers the height (snapshot
  holes); otherwise `headers[h]` is read directly.
- fix: `params.nim` campaign parser typo `'andentry'` -> `'and entry'` (`d828ff2`).
- fix: graft campaign `base_tail_headers` so snapshot-boot header-sync starts at the base (`22a60b8`).
- fix: RPC probe parity for error codes, PSBT object outputs, and missing RPCs (`b3b428c`).
- fix: stop tracking `tools/phaseb_verifyscript_shim` compiled ELF (`82e48b3`); rebuild with `nimble build_shim`.
- fix: activate `loadtxoutset` onto the live chainstate (`7029b72`).
- test: run all tests in `tests/test_all.nim` (`2e819ea`) and triage the 50 aggregate
  failures it made visible (`263b1af`), including rejecting HTTP `GET` on JSON-RPC with
  405 and requiring an `HTTP/` token on request lines.
- feat: announce when assumevalid is disabled (`a3317e8`).
- feat: `HASHHOG_UNSAFE_SNAPSHOT_HEIGHT` to accept an un-anchored UTXO snapshot (`533c963`).
- docs: note that cited private paths are not in this repository (`3f89f2e`).
