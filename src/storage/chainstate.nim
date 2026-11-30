## Chainstate management
## UTXO set manager with block connect/disconnect, in-memory cache, and reorg support
## Uses RocksDB column families for data separation
## Undo data stored in flat files (rev*.dat) for efficient reorg handling

import std/[options, tables, os, algorithm, strutils, sets, atomics, locks]
import ./db
import ./undo
import ./blockstore as bstore
import ../primitives/[types, serialize]
import ../crypto/hashing
import ../crypto/muhash
import ../consensus/params
import ../consensus/assumevalid
import ../util/fatal
import ../util/shutdown
import ./chain_lock
import chronicles

export chain_lock

export db.ColumnFamily
export undo.BlockUndo, undo.TxUndo, undo.SpentOutput, undo.FlatFilePos

# Re-export the RocksDB shared block-cache budget so RPC callers (getchainstates'
# coins_db_cache_bytes) can report the genuine on-disk coins-DB cache size without
# importing storage/db directly. openChainDb -> openDatabase uses defaultDbConfig,
# whose blockCacheSize IS this constant (src/storage/db.nim:18,229), so this is the
# real cache budget the chainstate's coins data is served from.
export db.BlockCacheSize

const
  CoinsTipCacheBytes* = 450 * 1024 * 1024
    ## Configured in-memory coins (UTXO) cache byte budget — the documented
    ## dbcache split for the coins-tip cache (mirrors src/storage/utxo_cache.nim
    ## DefaultDbCacheSize = 450 MiB). NOTE: the live `ChainState` coins cache
    ## actually flushes by ENTRY COUNT (`maxCacheSize`, default
    ## DefaultMaxCacheSize=50000), not bytes, so no byte budget is tracked on the
    ## hot path. This constant is the genuine configured byte budget reported as
    ## Core's m_coinstip_cache_size_bytes (getchainstates' coins_tip_cache_bytes).
  UnretainedGapThreshold* = 1024'i32
    ## Kept as the auditRetainedBodies default so call sites compile.
    ## Do not use it to infer the retained floor: a hole wider than this
    ## (live mainnet 966302..967347, 1,046 blocks) was treated as the
    ## unretained prefix, so the audit logged "contiguous" for every
    ## chainstate. Floor is discoverFirstBody / an explicit pruneHeight.


# ---------------------------------------------------------------------------
# Test-only interleaving points (compiled out unless -d:nimrodRaceHooks).
# A test installs `raceHook` to park one thread at a named point inside a
# chainstate mutation so another thread's work can be interleaved there
# deterministically (tests/test_chain_lock_race.nim). Production builds do
# not define the symbol, so `racePoint` expands to nothing.
when defined(nimrodRaceHooks):
  var raceHook*: proc(point: string, hash: BlockHash) {.nimcall, gcsafe, raises: [].}
  template racePoint(point: string, hash: BlockHash) =
    {.cast(gcsafe).}:
      if raceHook != nil: raceHook(point, hash)
else:
  template racePoint(point: string, hash: BlockHash) = discard

proc noteUtxoWalkCoin*(txid: TxId) {.inline, gcsafe, raises: [].} =
  ## Long UTXO walks (gettxoutsetinfo, dumptxoutset) call this once per coin.
  ## A test installs `raceHook` for point "utxo.walk" to park the walk.
  when defined(nimrodRaceHooks):
    racePoint("utxo.walk", BlockHash(array[32, byte](txid)))

type UtxoWalkInterrupted* = object of CatchableError

proc raiseIfUtxoWalkShutdown*() {.inline.} =
  ## Stop a snapshot walk once shutdown has been requested so the DB can close.
  if shutdownRequested():
    raise newException(UtxoWalkInterrupted, "Shutting down")

type
  ChainStateError* = object of CatchableError

  BlockStatus* = enum
    bsHeaderOnly    ## Only header stored
    bsDataStored    ## Full block data stored
    bsValidated     ## Block fully validated
    bsInvalid       ## Block validation failed

  ## Block failure flags for invalidateblock/reconsiderblock
  ## These are stored separately from BlockStatus to allow combinations
  BlockFailureFlags* = distinct uint8

const
  BLOCK_FAILED_VALID* = BlockFailureFlags(32)    ## Block failed validation (invalidateblock)
  BLOCK_FAILED_CHILD* = BlockFailureFlags(64)    ## Descendant of a failed block
  BLOCK_NO_FAILURE* = BlockFailureFlags(0)       ## No failure flags set
  SeqIdBestChainFromDisk* = 0'i32  ## Core chain.h SEQ_ID_BEST_CHAIN_FROM_DISK
  SeqIdInitFromDisk* = 1'i32       ## Core chain.h SEQ_ID_INIT_FROM_DISK
  SeqIdTrackMax = 50_000           ## noteBlockReceived evicts at this size ...
  SeqIdKeepDepth = 2_000'i32       ## ... ids more than this far below the tip

proc `or`*(a, b: BlockFailureFlags): BlockFailureFlags {.borrow.}
proc `and`*(a, b: BlockFailureFlags): BlockFailureFlags {.borrow.}
proc `not`*(a: BlockFailureFlags): BlockFailureFlags {.borrow.}
proc `==`*(a, b: BlockFailureFlags): bool {.borrow.}
proc `!=`*(a, b: BlockFailureFlags): bool = not (a == b)

proc hasFlag*(flags: BlockFailureFlags, flag: BlockFailureFlags): bool =
  (uint8(flags) and uint8(flag)) != 0

proc setFlag*(flags: var BlockFailureFlags, flag: BlockFailureFlags) =
  flags = BlockFailureFlags(uint8(flags) or uint8(flag))

proc clearFlag*(flags: var BlockFailureFlags, flag: BlockFailureFlags) =
  flags = BlockFailureFlags(uint8(flags) and (not uint8(flag)))

proc isFailed*(flags: BlockFailureFlags): bool =
  ## Check if block has the BLOCK_FAILED_VALID flag set.
  ## Reference: Bitcoin Core v25+ uses only BLOCK_FAILED_VALID for candidate
  ## filtering (validation.cpp:3139, chain.h — BLOCK_FAILED_CHILD is unused).
  ## BUG-02 fix: only BLOCK_FAILED_VALID constitutes a failure for chain selection.
  flags.hasFlag(BLOCK_FAILED_VALID)

type
  BlockIndex* = object
    hash*: BlockHash
    height*: int32
    status*: BlockStatus
    prevHash*: BlockHash
    header*: BlockHeader
    totalWork*: array[32, byte]  ## Cumulative chain work
    undoPos*: FlatFilePos        ## Position of undo data in rev*.dat files
    failureFlags*: BlockFailureFlags  ## Failure flags for invalidateblock/reconsiderblock
    sequenceId*: int32           ## For preciousblock: lower = more precious
    nTx*: int32                  ## Number of transactions in this block (0 = unknown)
    dataPos*: FlatFilePos        ## Position of block body in blk*.dat (-1 if legacy/header-only)

  UtxoEntry* = object
    output*: TxOut
    height*: int32
    isCoinbase*: bool

  ## UndoData stores spent outputs for block disconnect
  UndoData* = object
    spentOutputs*: seq[tuple[outpoint: OutPoint, entry: UtxoEntry]]

  ## ChainDb provides raw database access
  ChainDb* = ref object
    db*: Database
    blockMgr*: bstore.BlockFileManager
    bestBlockHash*: BlockHash
    bestHeight*: int32
    # IBD unflushed block-index shadow.
    #
    # During IBD `connectBlockIBD` defers ALL writes (block-index rows
    # included) into a single RocksDB WriteBatch and only flushes every
    # IbdBatchFlushInterval (2000) blocks. Until that flush, RocksDB does
    # NOT contain the just-connected blocks' index rows, so the raw reads
    # `getBlockIndex` / `getBlockHashByHeight` return stale data for the
    # whole unflushed window.
    #
    # That staleness silently mis-feeds EVERY contextual consensus check
    # that walks recent blocks through a `ChainDb`:
    #   - getMtpForHeight (BIP-113 finality cutoff in validateBlock, and
    #     the time-too-old gate in contextualCheckBlockHeader) — produced
    #     "bad-txns-nonfinal" on valid mainnet block 950149.
    #   - the bad-diffbits getAncestor walk in contextualCheckBlockHeader
    #     (493bcd1 patched only the immediate parent header, not the
    #     deeper retarget ancestor walk).
    #
    # These two maps shadow the unflushed window so the raw `ChainDb`
    # readers (used by validation, mempool, mining, RPC) transparently see
    # in-flight IBD blocks. They are the single source of truth for the
    # unflushed window: `connectBlockIBD` populates them, `flushIBDBatch`
    # clears them once the rows are durable in RocksDB.
    ibdIndexByHash*: Table[BlockHash, BlockIndex]
    ibdIndexByHeight*: Table[int32, BlockHash]

  ## ChainState wraps ChainDb with cache management and consensus params
  ChainState* = ref object
    db*: ChainDb
    # cs_main analogue. Held across every connect / disconnect / reorg /
    # flush below, and by every non-main thread for any read of chain, coin
    # or mempool state. The running node's main thread holds it by default
    # and hands it over at callback boundaries. See storage/chain_lock.nim
    # for the design and the lock order.
    chainLock*: ChainLock
    bestBlockHash*: BlockHash
    bestHeight*: int32
    totalWork*: array[32, byte]
    params*: ConsensusParams
    utxoCache*: Table[OutPoint, UtxoEntry]
    cacheSize*: int
    maxCacheSize*: int  ## Flush at 50000
    ## Per-instance byte-eviction ceiling for the UTXO cache (default
    ## MaxCacheBytes = 2 GiB). evictCleanEntries evicts down to half this
    ## value. Tunable via --dbcache=<MiB> (setDbCache); 0/absent leaves the
    ## compiled-in default untouched, so behavior is byte-for-byte unchanged.
    maxCacheBytes*: int
    ## Per-instance IBD entry-count flush target read by startIBD (default
    ## 200_000). Tunable via --dbcache (setDbCache scales it from the byte
    ## budget); default-preserving when the flag is absent.
    ibdMaxCacheSize*: int
    undoMgr*: UndoFileManager  ## Manages flat file undo storage
    # True only when the daemon was started with --prune=N (N>0). Archive
    # (default) leaves this false. Consulted by handleReorg to decide
    # whether the MAX_REORG_DEPTH cap applies: an archive node retains ALL
    # undo data and must follow the most-work valid chain to ANY depth
    # (Core's ActivateBestChainStep walks to the fork point unbounded —
    # MIN_BLOCKS_TO_KEEP=288 is a PRUNING floor, not a consensus reorg
    # limit). Only a pruned node may legitimately lack the undo data for a
    # too-deep reorg, and there the missing-undo detection already produces
    # a controlled abort (matching Core's FatalError on missing undo).
    # Wired by the daemon (src/nimrod.nim) when --prune > 0. Defaults false.
    pruningEnabled*: bool
    # IBD batching state
    ibdBatch*: WriteBatch        ## Persistent write batch for IBD
    ibdBatchBlocks*: int         ## Blocks accumulated in current batch
    ibdMode*: bool               ## True during initial block download
    # When true, this IBD session is extending a retained body window
    # (the current tip already has a cfBlocks row) and connectBlockIBD
    # must persist each new body. Reset by startIBD. See maybeRetainIbdBody.
    ibdStoreBodies*: bool
    # Cached contiguous-suffix floor for getblockchaininfo.pruneheight.
    # 0 = complete from height 1 (or unprobed). See discoverBodyFloor.
    # Not a substitute for genesis→floor backfill; IBD still skips those
    # bodies. An interior hole raises this above discoverFirstBody.
    historyFloor*: int32
    historyFloorProbed*: bool
    # Interior retained-range bodies to re-fetch (live 1,470 holes after
    # connectBlockIBD skipped cfBlocks). getblock/getdata enqueue here;
    # the sync loop drains it. Prefix below discoverFirstBody is never
    # queued — that is the 600 G archive decision, not this repair.
    pendingBodyRepairs*: HashSet[BlockHash]
    # Bodies stored by fillMissingBody this process. Operator progress
    # (getblockchaininfo.body_repair_filled); not persisted.
    bodyRepairFilled*: int
    # 1 while the startup body-audit thread owns the linear floor walk.
    # discoverBodyFloor then returns discoverFirstBody and does not cache
    # it, so getblockchaininfo on the RPC thread cannot repeat the
    # 10–20 min scan that used to run before RPC existed (2026-10-02).
    # Cleared with moRelease after historyFloor is published.
    bodyAuditDeferred*: Atomic[int32]
    # --prune height snapshotted on the main thread before the audit
    # thread starts. -1 = no pruner. Not consensus.
    startupAuditPrunerHeight*: int32
    # Repair hashes from the audit thread. The sync loop drains them
    # onto pendingBodyRepairs on the main thread. The HashSet is not
    # written from the audit thread.
    stagedBodyRepairs: seq[BlockHash]
    stagedBodyRepairsReady: bool
    bodyRepairStageLock: Lock
    # Shutdown handshake with the startup audit thread. The SIGTERM handler
    # closes RocksDB; doing that under a thread that is still iterating
    # cfBlocks is a use-after-close. bodyAuditRunning is 1 from just before
    # the thread is created until startupRetainedBodyAudit returns;
    # bodyAuditCancel makes its walks stop at the next height.
    bodyAuditRunning*: Atomic[int32]
    bodyAuditCancel*: Atomic[bool]
    # Pending UTXO deletes tracked during IBD (cache key -> true)
    ibdDeletedUtxos*: Table[string, bool]
    # Disk flush state — tracks blocks since last forced memtable→SST flush.
    # Separate from ibdBatchBlocks so that stopIBD/startIBD oscillations
    # (from P2P sync and RPC feeder running concurrently) don't trigger
    # expensive column-family flushes on every state transition.
    ibdBlocksSinceLastDiskFlush*: int
    ibdDiskFlushInterval*: int   ## Configurable via --ibd-flush-interval (default 2000)
    # NOTE: the IBD unflushed block-index shadow now lives on `ChainDb`
    # (`ibdIndexByHash` / `ibdIndexByHeight`). It used to be a height-only
    # `ibdHeightToHash` map here, but that could not cover hash -> index
    # lookups (getMtpForHeight's getBlockIndex walk, the diffbits
    # getAncestor retarget walk). Moving it down to ChainDb makes the raw
    # `getBlockIndex` / `getBlockHashByHeight` readers shadow-aware for
    # EVERY caller (validation, mempool, mining, RPC) — one source of truth.
    # Multi-block reorg atomicity: while a single-batch reorg is in progress
    # (handleReorg), reads from getUtxo must be filtered against UTXOs that
    # have been *staged* into the in-flight WriteBatch but not yet written
    # to disk. Without this filter, a getUtxo cache-miss would fall through
    # to RocksDB and return a stale (old-chain) UTXO that the staged batch
    # has marked for deletion. See `handleReorg` (Pattern D — single-batch
    # disconnect+reconnect, CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md).
    # nil outside of handleReorg.
    reorgDeletedUtxos*: TableRef[string, bool]
    # Optional disconnect hook fired after a successful block disconnect
    # (legacy `disconnectBlock` and Pattern-D `handleReorg`). Wired by the
    # daemon (src/nimrod.nim) when --blockfilterindex is enabled, so the
    # BIP-157 BlockFilterIndex's customRemove fires symmetrically with the
    # connect-side `addBlock` hook in network/sync.nim + rpc/server.nim.
    # nil when the index is disabled (or in tests that do not exercise the
    # filter index). Indirected through a callback so chainstate.nim does
    # not have to import storage/indexes/blockfilterindex (which would
    # create a circular dep through indexes/base via undo-shim).
    # Reference: bitcoin-core/src/index/base.cpp::BaseIndex::BlockDisconnected.
    disconnectHook*: proc(blockHash: BlockHash, prevHash: BlockHash,
                          height: int32) {.raises: [].}
    # Optional connect hook fired AFTER a block is successfully connected to
    # the active tip (connectBlock, connectBlockIBD, adoptAppliedBlock, and
    # each promoted block of handleReorg). Wired by the daemon to scan every
    # loaded wallet so outputs paying a wallet address are credited on the
    # P2P path, not only generatetoaddress/submitblock. Mirrors Bitcoin Core
    # CValidationInterface::BlockConnected. nil when no wallet is wired.
    # Best-effort: the hook is raises:[] so a wallet fault never rolls back
    # a fully-validated block.
    # Reference: bitcoin-core/src/validationinterface.cpp BlockConnected.
    connectHook*: proc(blk: Block, height: int32) {.gcsafe, raises: [].}
    # Best-known header tip metadata — updated by SyncManager whenever the
    # header chain advances (see updateBestHeaderInfo).  Used by the
    # assumevalid skip gate (shouldSkipScripts conditions 4-6) so that
    # acceptAndConnectBlock can apply the full Core gate rather than a
    # height-only proxy.  Defaults to conservative values (zero chainwork,
    # chain-tip height, zero bits) that cause conditions 4/6 to fail until
    # the SyncManager has loaded/advanced the header chain.
    bestHeaderChainWork*: array[32, byte]  ## Header-tip cumulative chainwork
    bestHeaderBits*: uint32                ## Header-tip nBits (for GetBlockProof)
    bestHeaderHeight*: int32               ## Header-tip height
    # Optional per-block script-verification hook fired by `handleReorg` while
    # connecting each promoted side-branch block, BEFORE that block's UTXO
    # mutation is staged. Closes the reorg false-accept (chain-split class):
    # the inline connect loop in `handleReorg` mutated the UTXO set
    # (spend/create/index/advance-tip) but ran NO per-input script
    # verification, so an invalid-script block sitting on a higher-work
    # side-branch could be promoted onto the active chain with forged
    # signatures unchecked. Bitcoin Core re-runs full script verification on
    # every reorg-connected block via ConnectTip -> ConnectBlock
    # (validation.cpp), and rustoshi (reorganize -> connect_block_with_
    # sequence_locks) + blockbrew (ReorgTo -> ConnectBlock) do the same.
    #
    # The hook receives the candidate block and its height and returns ok()
    # when every input script verifies (or scripts are legitimately skipped
    # under assume-valid), or an error string on the first script failure —
    # which aborts the reorg and rolls the in-memory + on-disk state back to
    # the pre-reorg chain (RocksDB WriteBatch is never committed).
    #
    # Indirected through a callback so chainstate.nim does NOT import
    # consensus/validation (which imports storage/chainstate — a cycle).
    # Wired by the layer that owns both the ChainState and a CryptoEngine
    # (src/rpc/server.nim, the only handleReorg caller). When nil (tests, or
    # before wiring) the loop behaves as before — but the production reorg
    # path MUST wire it so promoted blocks are script-verified.
    #
    # Returns (ok: true) when every input script verifies, or
    # (ok: false, err: <reason>) on the first failure. A plain tuple is used
    # instead of ChainStateResult[void] because this field is declared inside
    # the ChainState object body, before the generic `case` ChainStateResult
    # type is fully defined in the same `type` section (Nim rejects the
    # forward reference to a generic variant type as a proc return type here).
    reorgVerifyHook*: proc(blk: Block, height: int32): tuple[ok: bool, err: string]
                          {.gcsafe, raises: [].}
    # Optional per-block ConnectBlock-checks hook fired by `handleReorg` while
    # connecting each promoted side-branch block, BEFORE that block's UTXO
    # mutation is staged and independent of the assume-valid script skip. Runs
    # the two ConnectBlock consensus checks nimrod's side-branch STORE path
    # defers and the reorg loop did NOT already inline (nimrod#4):
    #   * BIP-68 relative sequence locks (Core validation.cpp:2557 ->
    #     "bad-txns-nonfinal"), and
    #   * BIP-30 duplicate-unspent-coinbase scan (validation.cpp:2467 ->
    #     "bad-txns-BIP30").
    # Bitcoin Core runs the SAME ConnectBlock on a reorg-connected block as on a
    # tip-extend (ActivateBestChainStep -> ConnectTip -> ConnectBlock, no
    # reorg-specific skip); the tip-extend path enforces these via
    # validateBlock(skipConnectChecks=false) + acceptBlock-step-3, but the
    # side-branch store path runs skipConnectChecks=true and defers them, so
    # without this hook a strictly-heavier side branch carrying a v2 tx with an
    # UNMET BIP-68 relative timelock (or a BIP-30 dup coinbase) was promoted onto
    # the active chain where Core rejects it — a chain-split-class false-accept.
    #
    # Unlike reorgVerifyHook this is fired UNCONDITIONALLY (assume-valid gates
    # only script verification, never BIP-68/BIP-30 — matching Core). Returning
    # (ok: false) aborts the reorg and leaves the original tip intact.
    # Indirected through a callback for the same import-cycle reason as
    # reorgVerifyHook (chainstate cannot import consensus/validation). Wired by
    # the layer that owns the ChainState + params (rpc/server.nim, network/sync.nim
    # via acceptSideBranchBlock). When nil (tests, or before wiring) the loop
    # behaves as before — but the production reorg path MUST wire it.
    reorgConnectChecksHook*: proc(blk: Block, height: int32): tuple[ok: bool, err: string]
                          {.gcsafe, raises: [].}
    # Hash of the block a side-branch acceptance was REJECTED for — the block
    # itself when validate-for-storage failed, or the promoted block whose
    # connect failed inside handleReorg (which may be an ANCESTOR stored
    # earlier, delivered by a different peer). Zero when the rejection names no
    # block (unknown parent, internal/disconnect failure). Read by the P2P
    # caller right after an sboRejected outcome to mark the right block failed
    # and punish the right peer — Core InvalidBlockFound(pindex) +
    # BlockChecked/mapBlockSource. Only meaningful immediately after a call.
    lastRejectedBlock*: BlockHash
    # Core nSequenceId (chain.h), the tie-break of CBlockIndexWorkComparator:
    # between two chains with equal work the one whose tip was received first
    # wins. In memory only, like Core: after a restart every block is
    # SEQ_ID_INIT_FROM_DISK (1) except the loaded tip's chain, which is
    # SEQ_ID_BEST_CHAIN_FROM_DISK (0); blocks received from then on count up
    # from 2. Read through blockSeqId. Entries far below the tip are evicted
    # (noteBlockReceived) so a long session stays bounded; an evicted block
    # reads as a block loaded from disk.
    blockSeqIds*: Table[BlockHash, tuple[seq: int32, height: int32]]
    nextBlockSeqId*: int32
    # Core nBlockReverseSequenceId / nLastPreciousChainwork, held by Core's
    # chainstate manager (validation.cpp PreciousBlock): preciousblock hands
    # out -1, -2, ... so the newest precious block wins an equal-work tie
    # against every received (>= 2) or loaded-from-disk (0 / 1) id; the
    # counter restarts at -1 once the tip has gained work since the last
    # call. In memory only, like Core.
    preciousNextSeqId*: int32
    lastPreciousWork*: array[32, byte]
    loadedTip*: BlockHash
    loadedTipHeight*: int32
    # Optional tip-advance hook fired AFTER the active-chain tip pointer is
    # durably advanced — on post-IBD connect (`connectBlock`), IBD connect
    # (`connectBlockIBD`), and reorg (`handleReorg`, which atomically advances
    # the tip across BOTH halves: disconnect-to-fork then connect-new-branch).
    # Wired by the daemon (src/nimrod.nim) to the wait-family tip notifier
    # (src/util/tip_notifier.nim) so `waitfornewblock` / `waitforblock` /
    # `waitforblockheight` wake promptly on every tip change. Mirrors Bitcoin
    # Core's KernelNotifications::blockTip / WaitTipChanged fan-out from
    # validation.cpp (fired once per tip update, reorg included). Indirected
    # through a callback so chainstate.nim does not import the RPC layer. nil
    # when no notifier is wired (tests / degraded boot) — fire is then a no-op.
    tipChangedHook*: proc() {.gcsafe, raises: [].}
    # Mempool hooks: keep the mempool consistent with the active chain INSIDE
    # the connect / disconnect / reorg, under the chain lock, before any
    # hand-off to a waiting RPC thread and before tipChangedHook wakes one.
    # Bitcoin Core does this in the validation layer under cs_main:
    #   ConnectTip -> m_mempool->removeForBlock(blockConnected.vtx) +
    #                 disconnectpool->removeForBlock (every connected block:
    #                 net, disk, reorg, reconsider, submitblock, generate)
    #   DisconnectTip -> disconnectpool->AddTransactionsFromBlock(block.vtx)
    #   InvalidateBlock (per disconnected block) / ActivateBestChainStep (once,
    #                 at the end) -> MaybeUpdateMempoolForReorg
    # nimrod used to do the mempool update in the P2P caller after
    # processBlock returned (nimrod.nim mkBlock arm), so drainBlockBuffer's
    # between-block yield let RPC see confirmed txs in the pool, blocks
    # connected from disk (connectStoredBlocks) never reached removeForBlock,
    # and invalidateblock returned nothing to the pool (NI-7, T4).
    # Wired by mempool.newMempool (the Mempool owns the logic; chainstate
    # cannot import mempool). nil = no mempool attached (tests, tools).
    mempoolConnectHook*: proc(blk: Block) {.gcsafe, raises: [].}
    mempoolDisconnectHook*: proc(blk: Block) {.gcsafe, raises: [].}
    mempoolUpdateHook*: proc() {.gcsafe, raises: [].}

  ## Result type for chainstate operations
  ChainStateResult*[T] = object
    case isOk*: bool
    of true:
      value*: T
    of false:
      error*: string

# Result constructors
proc ok*[T](val: T): ChainStateResult[T] =
  ChainStateResult[T](isOk: true, value: val)

proc ok*(): ChainStateResult[void] =
  ChainStateResult[void](isOk: true)

proc err*(T: typedesc, msg: string): ChainStateResult[T] =
  ChainStateResult[T](isOk: false, error: msg)

proc err*(msg: string): ChainStateResult[void] =
  ChainStateResult[void](isOk: false, error: msg)

# Key helpers

template lockChainScope*(cs: ChainState) =
  ## Hold the chain lock (recursively) until the end of the enclosing scope.
  ## The enclosing scope must be synchronous (no `await`).
  acquireChain(cs.chainLock)
  defer: releaseChain(cs.chainLock)

template lockChainScopeOpt*(csOrNil: ChainState) =
  ## lockChainScope for a ChainState that may be nil (offline replay paths).
  let lockedCsOpt = csOrNil
  if lockedCsOpt != nil: acquireChain(lockedCsOpt.chainLock)
  defer:
    if lockedCsOpt != nil: releaseChain(lockedCsOpt.chainLock)

proc yieldChainToWaiters*(cs: ChainState): bool {.inline, gcsafe, raises: [].} =
  ## Main-thread hand-over point between units of work in a long synchronous
  ## loop (between blocks). A no-op unless a foreign thread is waiting AND
  ## the caller is at its base hold (inside no lockChainScope).
  if cs == nil: return false
  cs.chainLock.yieldToWaiters()

template withChainLock*(cs: ChainState, body: untyped) =
  ## Hold the chain lock (recursively) for `body`. Synchronous bodies only.
  withChainLock(cs.chainLock):
    body

proc outpointKey(txid: TxId, vout: uint32): string =
  ## Cache key for outpoints
  result = newString(36)
  let txidArr = array[32, byte](txid)
  for i in 0..<32:
    result[i] = char(txidArr[i])
  result[32] = char((vout shr 24) and 0xff)
  result[33] = char((vout shr 16) and 0xff)
  result[34] = char((vout shr 8) and 0xff)
  result[35] = char(vout and 0xff)

proc outpointKey(op: OutPoint): string =
  outpointKey(op.txid, op.vout)

# Serialization for BlockIndex

proc serializeBlockIndex*(idx: BlockIndex): seq[byte] =
  var w = BinaryWriter()
  w.writeBlockHash(idx.hash)
  w.writeInt32LE(idx.height)
  w.writeUint8(uint8(ord(idx.status)))
  w.writeBlockHash(idx.prevHash)
  w.writeBlockHeader(idx.header)
  w.writeBytes(idx.totalWork)
  # Serialize undo file position
  w.writeInt32LE(idx.undoPos.fileNum)
  w.writeInt32LE(idx.undoPos.pos)
  # Serialize failure flags and sequence ID (new in phase 51)
  w.writeUint8(uint8(idx.failureFlags))
  w.writeInt32LE(idx.sequenceId)
  # Serialize nTx (W57: transaction count per block for getblockheader RPC)
  w.writeInt32LE(idx.nTx)
  # Serialize flat-file block body coordinates (blk*.dat)
  w.writeInt32LE(idx.dataPos.fileNum)
  w.writeInt32LE(idx.dataPos.pos)
  w.data

proc deserializeBlockIndex*(data: seq[byte]): BlockIndex =
  var r = BinaryReader(data: data, pos: 0)
  result.hash = r.readBlockHash()
  result.height = r.readInt32LE()
  result.status = BlockStatus(r.readUint8())
  result.prevHash = r.readBlockHash()
  result.header = r.readBlockHeader()
  result.totalWork = r.readHash()
  # Deserialize undo file position (with backward compatibility)
  if r.remaining() >= 8:
    result.undoPos.fileNum = r.readInt32LE()
    result.undoPos.pos = r.readInt32LE()
  else:
    # Legacy format without undo position
    result.undoPos = FlatFilePos(fileNum: -1, pos: -1)
  # Deserialize failure flags and sequence ID (with backward compatibility)
  if r.remaining() >= 5:
    result.failureFlags = BlockFailureFlags(r.readUint8())
    result.sequenceId = r.readInt32LE()
  else:
    result.failureFlags = BLOCK_NO_FAILURE
    result.sequenceId = 0
  # Deserialize nTx (W57, backward compatible — 0 if not present in old data)
  if r.remaining() >= 4:
    result.nTx = r.readInt32LE()
  else:
    result.nTx = 0
  # Deserialize flat-file block body position (backward compatible with cfBlocks rows)
  if r.remaining() >= 8:
    result.dataPos.fileNum = r.readInt32LE()
    result.dataPos.pos = r.readInt32LE()
  else:
    result.dataPos = FlatFilePos(fileNum: -1, pos: -1)

# Serialization for UtxoEntry

proc serializeUtxoEntry*(entry: UtxoEntry): seq[byte] =
  ## Exported so the snapshot loader can stage per-coin writes directly into
  ## its WriteBatch (FIX-D, chainstate atomicity family 2026-05-26) without
  ## taking the per-coin `putUtxo` round-trip.
  var w = BinaryWriter()
  w.writeTxOut(entry.output)
  w.writeInt32LE(entry.height)
  w.writeUint8(if entry.isCoinbase: 1 else: 0)
  w.data

proc deserializeUtxoEntry*(data: seq[byte]): UtxoEntry =
  var r = BinaryReader(data: data, pos: 0)
  result.output = r.readTxOut()
  result.height = r.readInt32LE()
  result.isCoinbase = r.readUint8() != 0

# Serialization for UndoData

proc serializeUndoData*(undo: UndoData): seq[byte] =
  var w = BinaryWriter()
  w.writeCompactSize(uint64(undo.spentOutputs.len))
  for (outpoint, entry) in undo.spentOutputs:
    w.writeOutPoint(outpoint)
    let entryBytes = serializeUtxoEntry(entry)
    w.writeCompactSize(uint64(entryBytes.len))
    w.writeBytes(entryBytes)
  w.data

proc deserializeUndoData*(data: seq[byte]): UndoData =
  var r = BinaryReader(data: data, pos: 0)
  let count = r.readCompactSize()
  for i in 0 ..< int(count):
    let outpoint = r.readOutPoint()
    let entryLen = r.readCompactSize()
    let entryBytes = r.readBytes(int(entryLen))
    let entry = deserializeUtxoEntry(entryBytes)
    result.spentOutputs.add((outpoint, entry))

# TxIndex entry: block hash + position in block

type TxLocation* = object
  blockHash*: BlockHash
  txIndex*: uint32  ## Index within block

proc serializeTxLocation(loc: TxLocation): seq[byte] =
  var w = BinaryWriter()
  w.writeBlockHash(loc.blockHash)
  w.writeUint32LE(loc.txIndex)
  w.data

proc deserializeTxLocation(data: seq[byte]): TxLocation =
  var r = BinaryReader(data: data, pos: 0)
  result.blockHash = r.readBlockHash()
  result.txIndex = r.readUint32LE()

# ChainDb operations (low-level database access)

# Forward declaration — definition lives further down with the rest of the
# snapshot-load atomicity helpers (FIX-D). Declared here so `openChainDb` can
# call it during DB open.
proc recoverFromSnapshotCrash*(cdb: ChainDb): bool

proc openChainDb*(path: string): ChainDb =
  ## Open the chain database
  let rawDb = openDatabase(path)
  var defaultParams = mainnetParams()
  let blk0Path = path / "blocks" / bstore.blockFileName(0)
  if fileExists(blk0Path):
    var f: File
    if open(f, blk0Path, fmRead):
      var magic: array[4, byte]
      if readBuffer(f, addr magic[0], 4) == 4:
        defaultParams.networkMagic = magic
      close(f)

  result = ChainDb(
    db: rawDb,
    blockMgr: bstore.newBlockFileManager(path, defaultParams, rawDb),
    bestBlockHash: BlockHash(default(array[32, byte])),
    bestHeight: -1,
    ibdIndexByHash: initTable[BlockHash, BlockIndex](),
    ibdIndexByHeight: initTable[int32, BlockHash]()
  )

  # FIX-D (chainstate atomicity family 2026-05-26): if the previous process
  # crashed mid-`loadtxoutset`, the SNAPSHOT_LOAD_IN_PROGRESS marker is still
  # set in cfMeta. Clear the partial chainstate + reset tip BEFORE we read the
  # tip pointer below — otherwise we'd publish the stale tip pointer to
  # consensus code that would then read inconsistent UTXOs.
  #
  # Wrapped in try/except + {.cast(gcsafe).} so the recovery code's
  # chronicles-log + RocksDB iterator exception surface (Exception-typed,
  # and the iter pulls from globals that the strict-gcsafe checker can't
  # see across) does not widen the exception/gcsafe footprint of
  # openChainDb / newChainState — which is called from the
  # chronos-`{.async.}` daemon entry point.
  {.cast(gcsafe).}:
    try:
      discard result.recoverFromSnapshotCrash()
    except CatchableError as e:
      warn "recoverFromSnapshotCrash failed; daemon will continue with on-disk tip",
           err = e.msg
    except Exception as e:
      warn "recoverFromSnapshotCrash hit unexpected Exception; daemon continuing",
           err = e.msg

  # Load best block from meta
  let bestHashData = result.db.get(cfMeta, metaKey("bestblock"))
  if bestHashData.isSome:
    var hash: array[32, byte]
    copyMem(addr hash[0], addr bestHashData.get()[0], 32)
    result.bestBlockHash = BlockHash(hash)

  let heightData = result.db.get(cfMeta, metaKey("height"))
  if heightData.isSome:
    var r = BinaryReader(data: heightData.get(), pos: 0)
    result.bestHeight = r.readInt32LE()

proc close*(cdb: var ChainDb) =
  if cdb.blockMgr != nil:
    cdb.blockMgr.close()
  cdb.db.close()

# Block storage (ChainDb)

var shadowReadLock {.threadvar.}: ptr ChainLock
  ## Set ONLY on a background thread that reads the ChainDb height/hash index
  ## without otherwise holding the chain lock (the retained-body audit). The
  ## unflushed-IBD shadow tables below are mutated by the main thread; with
  ## this set, each read of them takes the chain lock. Nil on every other
  ## thread: the main thread is the writer, and RPC/REST/rescan readers
  ## already hold the lock for their whole operation. Not used by the
  ## script-verify workers (they never touch ChainDb and run while the main
  ## thread holds the lock and waits on them — acquiring it there would
  ## deadlock).

template shadowReadScope() =
  let srl = shadowReadLock
  if srl != nil: acquireChain(srl[])
  defer:
    if srl != nil: releaseChain(srl[])

proc getBlockHashByHeight*(cdb: ChainDb, height: int32): Option[BlockHash] {.gcsafe.}
proc getBlockIndex*(cdb: ChainDb, hash: BlockHash): Option[BlockIndex]
proc putBlockIndexHashOnly*(cdb: ChainDb, idx: BlockIndex)

proc storeBlock*(cdb: ChainDb, blk: Block) {.gcsafe, raises: [CatchableError].} =
  ## Store full block data once in flat `blk*.dat` files and record file
  ## coordinates in `cfBlockIndex` (no `cfBlocks` writes on new blocks).
  if cdb == nil:
    return
  {.cast(gcsafe).}:
    try:
      let headerBytes = serialize(blk.header)
      let blockHash = BlockHash(doubleSha256(headerBytes))
      let idxOpt = cdb.getBlockIndex(blockHash)
      let height = if idxOpt.isSome: idxOpt.get().height else: 0'i32
      if cdb.blockMgr != nil:
        let posOpt = bstore.storeBlock(cdb.blockMgr, blk, height)
        if posOpt.isSome and idxOpt.isSome:
          var idx = idxOpt.get()
          idx.dataPos = FlatFilePos(fileNum: posOpt.get().fileNum,
                                    pos: posOpt.get().dataPos)
          cdb.putBlockIndexHashOnly(idx)
    except CatchableError as e:
      raise e
    except Exception as e:
      raise newException(ChainStateError, e.msg)

proc getBlock*(cdb: ChainDb, hash: BlockHash): Option[Block] {.gcsafe, raises: [CatchableError].} =
  ## Retrieve block by hash: read flat `blk*.dat` first (via `blockMgr` or
  ## `BlockIndex.dataPos`), falling back to `cfBlocks` for pre-existing datadirs.
  if cdb == nil:
    return none(Block)
  {.cast(gcsafe).}:
    try:
      if cdb.blockMgr != nil:
        let loaded = bstore.loadBlock(cdb.blockMgr, hash)
        if loaded.isSome:
          return loaded
        let idxOpt = cdb.getBlockIndex(hash)
        if idxOpt.isSome:
          let dp = idxOpt.get().dataPos
          if dp.fileNum >= 0 and dp.pos >= bstore.StorageHeaderBytes and
             idxOpt.get().status in {bsDataStored, bsValidated}:
            let (blk, ok) = bstore.readBlockFromDisk(
              cdb.blockMgr, bstore.BlockFilePos(fileNum: dp.fileNum, dataPos: dp.pos), hash)
            if ok:
              return some(blk)
      if cdb.db == nil:
        return none(Block)
      let data = cdb.db.get(cfBlocks, blockKey(array[32, byte](hash)))
      if data.isSome:
        return some(deserializeBlock(data.get()))
      return none(Block)
    except CatchableError as e:
      raise e
    except Exception as e:
      raise newException(ChainStateError, e.msg)

proc hasBlockBody*(cdb: ChainDb, hash: BlockHash): bool {.gcsafe, raises: [].} =
  ## True iff `blk*.dat` (or a legacy `cfBlocks` row) holds the body for `hash`.
  if cdb == nil:
    return false
  {.cast(gcsafe).}:
    try:
      if cdb.blockMgr != nil:
        if bstore.hasBlockOnDisk(cdb.blockMgr, hash):
          return true
        let idxOpt = cdb.getBlockIndex(hash)
        if idxOpt.isSome:
          let dp = idxOpt.get().dataPos
          if dp.fileNum >= 0 and dp.pos >= bstore.StorageHeaderBytes and
             idxOpt.get().status in {bsDataStored, bsValidated} and
             bstore.hasValidBlockAtPos(
               cdb.blockMgr, bstore.BlockFilePos(fileNum: dp.fileNum, dataPos: dp.pos), hash):
            return true
      if cdb.db == nil:
        return false
      result = cdb.db.hasKey(cfBlocks, blockKey(array[32, byte](hash)))
    except CatchableError:
      result = false
    except Exception:
      result = false

proc deleteBlockBody*(cdb: ChainDb, hash: BlockHash) {.gcsafe, raises: [CatchableError].} =
  ## Drop the body reference in `cfBlockIndex` (and any legacy `cfBlocks` row)
  ## for `hash`. Height index and UTXO set stay untouched.
  if cdb == nil:
    return
  {.cast(gcsafe).}:
    try:
      if cdb.blockMgr != nil:
        bstore.clearBlockBodyIndex(cdb.blockMgr, hash)
      let idxOpt = cdb.getBlockIndex(hash)
      if idxOpt.isSome and idxOpt.get().dataPos.pos >= bstore.StorageHeaderBytes:
        var idx = idxOpt.get()
        idx.dataPos = FlatFilePos(fileNum: -1, pos: -1)
        cdb.putBlockIndexHashOnly(idx)
      if cdb.db != nil:
        cdb.db.delete(cfBlocks, blockKey(array[32, byte](hash)))
    except CatchableError as e:
      raise e
    except Exception as e:
      raise newException(ChainStateError, e.msg)

proc heightHasBody*(cdb: ChainDb, height: int32): bool {.gcsafe, raises: [].} =
  ## True iff the height→hash index resolves and cfBlocks holds that body.
  if cdb == nil:
    return false
  try:
    let hashOpt = cdb.getBlockHashByHeight(height)
    result = hashOpt.isSome and cdb.hasBlockBody(hashOpt.get())
  except CatchableError:
    result = false
  except Exception:
    result = false

proc hasRetainedBodyWindow*(cdb: ChainDb, tip: int32): bool {.gcsafe, raises: [].} =
  ## True when some post-genesis body is stored, so interior holes are
  ## worth repairing. False for snapshot boot / genesis IBD: height 1
  ## and the tip both lack bodies, discoverFirstBody returns the tip,
  ## and treating that as a one-block hole queued the snapshot base
  ## (live 550000→575000 at 550001 after 65adc07). A missing tip with
  ## height 1 present is still a window — the tip is just another hole.
  if cdb == nil or tip <= 0:
    return false
  heightHasBody(cdb, 1) or heightHasBody(cdb, tip)

proc discoverFirstBody*(cdb: ChainDb, tip: int32): int32 {.gcsafe, raises: [].} =
  ## Lowest height > 0 whose body is stored, if height 1 is missing.
  ##
  ## 0 means no prefix gap (height 1 has a body, or tip <= 0). Does not
  ## notice interior holes — that is discoverBodyFloor. Binary search,
  ## O(log tip). Used as the default audit floor so a hole above the
  ## first body is visible.
  if cdb == nil or tip <= 0:
    return 0
  if heightHasBody(cdb, 1):
    return 0
  if not heightHasBody(cdb, tip):
    return tip
  var lo = 1'i32
  var hi = tip
  while lo < hi:
    let mid = lo + (hi - lo) div 2
    if heightHasBody(cdb, mid):
      hi = mid
    else:
      lo = mid + 1
  lo

proc discoverBodyFloor*(cdb: ChainDb, tip: int32,
                        cancel: ptr Atomic[bool] = nil): int32 {.gcsafe, raises: [].} =
  ## First height of the contiguous body run ending at `tip`.
  ##
  ## Core BlockManager::GetFirstBlock / getblockchaininfo.pruneheight:
  ## "the first block unpruned, all previous blocks were pruned". Walk
  ## tip→genesis until the parent is missing. 0 means height 1..tip are
  ## all present. Otherwise H such that H..tip all have bodies and H-1
  ## does not (or `tip` if even the tip is missing).
  ##
  ## An interior hole raises this above discoverFirstBody. Live mainnet
  ## 2026-09-18: first body 952185, hole 966302..967347, suffix 967348
  ## — pruneheight must be 967348, not 952185. Does not backfill.
  ## O(contiguous suffix); the implicit-prune prefix is not walked.
  if cdb == nil or tip <= 0:
    return 0
  if not heightHasBody(cdb, tip):
    return tip
  var h = tip
  while h > 0:
    if cancel != nil and cancel[].load(moRelaxed):
      return h   # caller checks the flag; a cancelled walk is never published
    if not heightHasBody(cdb, h - 1):
      if h == 1:
        return 0
      return h
    dec h
  0

type
  RetainedBodyAudit* = object
    ## Result of walking [floor, tip] and asking whether each active-chain
    ## body's cfBlocks row is actually readable. A hole is a height whose
    ## height→hash index resolves (the block was connected) but whose body
    ## is missing — getblockhash is now -1, getblock still -5.
    floor*: int32          ## lowest height treated as retained (inclusive)
    tip*: int32
    checked*: int          ## heights inspected in [floor, tip]
    holeCount*: int        ## missing bodies in that range (may exceed holes.len)
    holes*: seq[int32]     ## sample of hole heights, ascending, capped at maxHoles
    truncated*: bool       ## true if holeCount > holes.len

proc auditRetainedBodies*(cdb: ChainDb, tip: int32,
                          pruneHeight: int32 = -1,
                          maxHoles: int = 64,
                          unretainedGap: int32 = UnretainedGapThreshold,
                          cancel: ptr Atomic[bool] = nil):
                          RetainedBodyAudit {.gcsafe, raises: [].} =
  ## Walk every height between the retained floor and `tip` and record
  ## connected blocks whose body is unreadable.
  ##
  ## Floor is `pruneHeight` when that is >= 0. Otherwise it is
  ## discoverFirstBody — the lowest height getblockchaininfo might have
  ## claimed — so a hole above that floor is reported. Inferring the
  ## floor from the contiguous suffix (a run of `unretainedGap` misses
  ## walking tip→genesis) made the audit structurally unable to fail:
  ## the hole decided where it started looking (live 87ac1d8: floor
  ## 967348, checked=145, hole 966302..967347 never visited).
  ##
  ## Does not abort the node — callers log. A wallet rescan or a peer
  ## getdata at a hole height is what actually fails.
  discard unretainedGap
  result.tip = tip
  result.floor = 0
  result.checked = 0
  result.holeCount = 0
  result.holes = @[]
  result.truncated = false
  if cdb == nil or tip < 0:
    return

  var floor = 0'i32
  if pruneHeight >= 0:
    floor = pruneHeight
  else:
    floor = discoverFirstBody(cdb, tip)

  if floor > tip:
    result.floor = floor
    return
  result.floor = floor
  result.checked = int(tip - floor + 1)

  var found: seq[int32] = @[]
  var h = floor
  while h <= tip:
    if cancel != nil and cancel[].load(moRelaxed):
      break
    var have = false
    var indexed = false
    try:
      let hashOpt = cdb.getBlockHashByHeight(h)
      indexed = hashOpt.isSome
      have = indexed and cdb.hasBlockBody(hashOpt.get())
    except CatchableError:
      have = false
      indexed = true
    except Exception:
      have = false
      indexed = true
    # A height with no index row is not "connected" — that is a snapshot
    # hole (next queue item), not a retained-range body hole. Count only
    # connected-but-unreadable.
    if indexed and not have:
      inc result.holeCount
      if found.len < maxHoles:
        found.add(h)
    inc h
  result.holes = found
  result.truncated = result.holeCount > found.len

proc countRetainedBodyHoles*(cdb: ChainDb, tip: int32): int {.raises: [].} =
  ## Untruncated number of connected bodies missing in [firstBody, tip].
  ##
  ## auditRetainedBodies.holes is a capped sample (truncated=true when
  ## holeCount > maxHoles). Differencing that sample is comparing two
  ## ceilings. This count is the total an operator can poll against.
  ## No retained window (snapshot/genesis IBD) is zero holes, not a
  ## one-block repair of the tip.
  result = 0
  if cdb == nil or tip < 0:
    return
  if not hasRetainedBodyWindow(cdb, tip):
    return
  try:
    let floor = discoverFirstBody(cdb, tip)
    var h = floor
    while h <= tip:
      let hashOpt = cdb.getBlockHashByHeight(h)
      if hashOpt.isSome and not cdb.hasBlockBody(hashOpt.get()):
        inc result
      inc h
  except CatchableError:
    discard
  except Exception:
    discard

proc planBodyRepairs*(cdb: ChainDb, tip: int32,
                      maxHoles: int = 0,
                      cancel: ptr Atomic[bool] = nil): seq[BlockHash] {.raises: [].} =
  ## Hashes of connected active-chain bodies missing in [firstBody, tip].
  ##
  ## Interior holes only. The unretained prefix below discoverFirstBody
  ## is a floor, not a repair list (live genesis→952185; ~600 G). Live
  ## 2026-09-18: 1,470 hashes between 952411 and pruneheight.
  ##
  ## maxHoles <= 0 means no cap — remaining must be the real total, not
  ## a sample. A 4096 cap would silently drop holes past that point and
  ## a drained queue would look like completion.
  result = @[]
  if cdb == nil or tip < 0:
    return
  if not hasRetainedBodyWindow(cdb, tip):
    return
  try:
    let floor = discoverFirstBody(cdb, tip)
    var h = floor
    while h <= tip:
      if cancel != nil and cancel[].load(moRelaxed):
        break
      let hashOpt = cdb.getBlockHashByHeight(h)
      if hashOpt.isSome and not cdb.hasBlockBody(hashOpt.get()):
        result.add(hashOpt.get())
        if maxHoles > 0 and result.len >= maxHoles:
          break
      inc h
  except CatchableError:
    discard
  except Exception:
    discard

proc enqueueBodyRepair*(cs: ChainState, hash: BlockHash): bool {.raises: [].} =
  ## Queue `hash` for peer getdata iff it is a retained-range hole.
  ## Returns false for unknown headers, already-have, side-branch, not-
  ## yet-connected, or the unretained prefix.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if cs == nil or cs.db == nil:
    return false
  try:
    if not hasRetainedBodyWindow(cs.db, cs.bestHeight):
      return false
    if cs.db.hasBlockBody(hash):
      return false
    let idxOpt = cs.db.getBlockIndex(hash)
    if idxOpt.isNone:
      return false
    let idx = idxOpt.get()
    if idx.height > cs.bestHeight:
      return false
    let floor = discoverFirstBody(cs.db, cs.bestHeight)
    if idx.height < floor:
      return false
    let canon = cs.db.getBlockHashByHeight(idx.height)
    if canon.isNone or canon.get() != hash:
      return false
    cs.pendingBodyRepairs.incl(hash)
    return true
  except CatchableError:
    return false
  except Exception:
    return false

proc bodyRepairRemaining*(cs: ChainState): int {.raises: [].} =
  ## Queued retained-range holes not yet stored. Cheap; pollable.
  if cs == nil:
    return 0
  cs.pendingBodyRepairs.len

proc enqueueRetainedBodyRepairs*(cs: ChainState,
                                 maxHoles: int = 0): int {.raises: [].} =
  ## Seed pendingBodyRepairs from planBodyRepairs. Returns how many hashes
  ## were queued. Main-thread callers only (the sync loop's requeue when
  ## the set drains but holes remain). The startup audit stages instead
  ## of writing this HashSet from its own thread.
  ## maxHoles <= 0 means no cap (honest remaining).
  if cs == nil:
    return 0
  try:
    let hashes = planBodyRepairs(cs.db, cs.bestHeight, maxHoles)
    for h in hashes:
      cs.pendingBodyRepairs.incl(h)
    return hashes.len
  except CatchableError:
    return 0
  except Exception:
    return 0

proc deferStartupBodyAudit*(cs: ChainState) {.gcsafe, raises: [].} =
  ## The startup audit thread owns the linear retained-range walk.
  ## Call before the RPC thread starts. discoverBodyFloor stays on the
  ## cheap discoverFirstBody path until startupRetainedBodyAudit publishes.
  if cs == nil:
    return
  cs.bodyAuditDeferred.store(1, moRelease)

proc releaseDeferredBodyAudit*(cs: ChainState) {.gcsafe, raises: [].} =
  ## Drop the deferred-audit flag without publishing a floor. Used when
  ## the audit thread fails to start, so a later getblockchaininfo can
  ## walk itself instead of staying provisional forever.
  if cs == nil:
    return
  cs.bodyAuditDeferred.store(0, moRelease)

proc markStartupBodyAuditRunning*(cs: ChainState) {.gcsafe, raises: [].} =
  ## Main thread, immediately before createThread, so a SIGTERM that lands
  ## between thread creation and the first walk still waits for it.
  if cs == nil:
    return
  cs.bodyAuditCancel.store(false, moRelease)
  cs.bodyAuditRunning.store(1, moRelease)

proc markStartupBodyAuditStopped*(cs: ChainState) {.gcsafe, raises: [].} =
  ## The audit thread failed to start: nothing to wait for at shutdown.
  if cs == nil:
    return
  cs.bodyAuditRunning.store(0, moRelease)

proc stopStartupBodyAudit*(cs: ChainState, timeoutMs: int = 5000): bool {.gcsafe, raises: [].} =
  ## Ask the startup audit thread to stop and wait up to `timeoutMs` for it
  ## to leave RocksDB. true = it is not running (safe to close the DB).
  ## Its walks check the flag once per height, so the wait is one body read.
  if cs == nil:
    return true
  cs.bodyAuditCancel.store(true, moRelease)
  var waited = 0
  while cs.bodyAuditRunning.load(moAcquire) != 0:
    if waited >= timeoutMs:
      return false
    # The audit thread may be blocked on the chain lock this (shutdown)
    # thread holds; let it through so it can see the cancel flag and exit.
    discard cs.chainLock.yieldForShutdown()
    sleep(10)
    waited += 10
  true

proc stageBodyRepairs*(cs: ChainState, hashes: seq[BlockHash]): int {.gcsafe, raises: [].} =
  ## Publish repair hashes from the audit thread. Does not touch
  ## pendingBodyRepairs. Returns how many hashes were staged.
  if cs == nil:
    return 0
  withLock cs.bodyRepairStageLock:
    cs.stagedBodyRepairs = hashes
    cs.stagedBodyRepairsReady = true
    result = hashes.len

proc drainStagedBodyRepairs*(cs: ChainState): int {.gcsafe, raises: [].} =
  ## Main thread (sync loop). Move a staged repair list onto
  ## pendingBodyRepairs. Returns 0 when nothing is staged, including
  ## a second call after a successful drain.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if cs == nil:
    return 0
  var staged: seq[BlockHash]
  withLock cs.bodyRepairStageLock:
    if not cs.stagedBodyRepairsReady:
      return 0
    staged = cs.stagedBodyRepairs
    cs.stagedBodyRepairs = @[]
    cs.stagedBodyRepairsReady = false
  for h in staged:
    cs.pendingBodyRepairs.incl(h)
  staged.len

proc startupRetainedBodyAudit*(cs: ChainState) {.gcsafe, raises: [].} =
  ## Walk the retained range, log holes, and stage repairs.
  ##
  ## Same checks the boot path used to run inline before RPC existed.
  ## Runs on retainedBodyAuditThreadMain so the walk cannot hold
  ## getblockcount. Publishes the contiguous-suffix floor (historyFloor)
  ## before clearing bodyAuditDeferred.
  if cs == nil:
    return
  # Cleared on every return so the SIGTERM handler's wait ends.
  defer: cs.bodyAuditRunning.store(0, moRelease)
  if cs.db == nil:
    cs.releaseDeferredBodyAudit()
    return
  let cancel = addr cs.bodyAuditCancel
  template cancelled(): bool = cancel[].load(moAcquire)
  # This thread reads the height index the main thread's IBD batch shadows:
  # take the chain lock for each such read (see shadowReadLock), and read the
  # tip once, under the lock, instead of racing the main thread for it.
  shadowReadLock = addr cs.chainLock
  defer: shadowReadLock = nil
  var auditTip: int32
  withChainLock(cs.chainLock):
    auditTip = cs.bestHeight
  var suffix = 0'i32
  var haveSuffix = false
  try:
    suffix = discoverBodyFloor(cs.db, auditTip, cancel)
    if cancelled():
      return
    haveSuffix = true
    let firstBody = discoverFirstBody(cs.db, auditTip)
    var pruneH = firstBody
    if cs.startupAuditPrunerHeight > pruneH:
      pruneH = cs.startupAuditPrunerHeight
    let audit = auditRetainedBodies(cs.db, auditTip, pruneH, cancel = cancel)
    if cancelled():
      return
    if suffix != audit.floor:
      warn "pruneheight is the contiguous suffix; first body is lower",
           pruneheight = suffix, firstBody = audit.floor,
           tip = audit.tip
    if not hasRetainedBodyWindow(cs.db, auditTip):
      info "no retained-range body window to repair",
           tip = auditTip, firstBody = firstBody, pruneheight = suffix
    elif audit.holeCount > 0:
      let firstHole = if audit.holes.len > 0: audit.holes[0] else: -1'i32
      warn "retained-range body hole",
           floor = audit.floor, tip = audit.tip,
           checked = audit.checked, holeCount = audit.holeCount,
           firstHole = firstHole, sample = audit.holes.len,
           truncated = audit.truncated,
           pruneheight = suffix
      let hashes = planBodyRepairs(cs.db, auditTip, maxHoles = 0,
                                   cancel = cancel)
      if cancelled():
        return
      let staged = cs.stageBodyRepairs(hashes)
      info "staged retained-range body repair",
           staged = staged, holeCount = audit.holeCount
      if staged < audit.holeCount:
        warn "repair queue is short of the hole count",
             queued = staged, holeCount = audit.holeCount
    else:
      info "retained-range bodies contiguous",
           floor = audit.floor, tip = audit.tip, checked = audit.checked,
           pruneheight = suffix
  except CatchableError as e:
    warn "retained-range body audit failed", error = e.msg
  except Exception as e:
    warn "retained-range body audit failed", error = e.msg
  # Publish the suffix even if staging failed: the walk already paid
  # for it, and clearing the flag without a floor sends the next
  # getblockchaininfo down the same linear path.
  if haveSuffix:
    withChainLock(cs.chainLock):
      cs.historyFloor = suffix
      cs.historyFloorProbed = true
  cs.bodyAuditDeferred.store(0, moRelease)

proc fillMissingBody*(cs: ChainState, blk: Block): ChainStateResult[void] =
  ## Store an already-connected active-chain body that IBD skipped.
  ##
  ## Does not reconnect UTXO (the block is already on the active tip's
  ## ancestry). Header must be in the index, height on the active chain,
  ## at or above discoverFirstBody, and the txid merkle root must match.
  ## Already-have is ok (idempotent). Clears the pruneheight cache so a
  ## filled hole can lower the contiguous suffix.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if cs == nil or cs.db == nil:
    return err("no chainstate")
  try:
    let headerBytes = serialize(blk.header)
    let hash = BlockHash(doubleSha256(headerBytes))
    let idxOpt = cs.db.getBlockIndex(hash)
    if idxOpt.isNone:
      cs.pendingBodyRepairs.excl(hash)
      return err("header missing")
    let idx = idxOpt.get()
    if cs.db.hasBlockBody(hash):
      cs.pendingBodyRepairs.excl(hash)
      return ok()
    if not hasRetainedBodyWindow(cs.db, cs.bestHeight):
      cs.pendingBodyRepairs.excl(hash)
      return err("no retained window")
    let floor = discoverFirstBody(cs.db, cs.bestHeight)
    if idx.height < floor:
      cs.pendingBodyRepairs.excl(hash)
      return err("below retained floor")
    if idx.height > cs.bestHeight:
      return err("not yet connected")
    let canon = cs.db.getBlockHashByHeight(idx.height)
    if canon.isNone or canon.get() != hash:
      return err("not on active chain")
    if blk.txs.len == 0:
      return err("empty block")
    var txHashes: seq[array[32, byte]]
    for tx in blk.txs:
      txHashes.add(array[32, byte](tx.txid()))
    if merkleRoot(txHashes) != blk.header.merkleRoot:
      return err("merkle root mismatch")
    cs.db.storeBlock(blk)
    inc cs.bodyRepairFilled
    cs.historyFloorProbed = false
    cs.pendingBodyRepairs.excl(hash)
    return ok()
  except CatchableError as e:
    return err(e.msg)
  except Exception as e:
    return err(e.msg)

# Block index operations (ChainDb)

proc putBlockIndex*(cdb: ChainDb, idx: BlockIndex) =
  ## Store block index entry (by hash)
  cdb.db.put(cfBlockIndex, blockKey(array[32, byte](idx.hash)), serializeBlockIndex(idx))
  # Also store height -> hash mapping
  cdb.db.put(cfBlockIndex, blockIndexKey(idx.height), @(array[32, byte](idx.hash)))

proc putBlockIndexHashOnly*(cdb: ChainDb, idx: BlockIndex) =
  ## Store a block index entry by hash WITHOUT touching the height -> hash
  ## mapping. Used for side-branch blocks where the active chain already
  ## owns the height -> hash slot. Mirrors Bitcoin Core's
  ## `BlockManager::AcceptBlock` (validation.cpp), which always writes the
  ## CBlockIndex regardless of which chain the block lives on but never
  ## mutates the active chain's height index until ActivateBestChain.
  cdb.db.put(cfBlockIndex, blockKey(array[32, byte](idx.hash)), serializeBlockIndex(idx))

proc putHeightIndex*(cdb: ChainDb, height: int32, hash: BlockHash) =
  ## Persist the active-chain height -> hash slot without inserting a
  ## hash -> BlockIndex row. Snapshot activation uses this when the base
  ## header is not yet in the index (CLI `--load-snapshot` before
  ## submitheader); a dummy CBlockIndex would make later submitheader
  ## treat the real header as already-known and never store it.
  cdb.db.put(cfBlockIndex, blockIndexKey(height), @(array[32, byte](hash)))

proc deleteHeightIndexIf*(cdb: ChainDb, height: int32, hash: BlockHash) =
  ## Drop the height -> hash slot iff it currently names `hash`. Used when a
  ## header written ahead of the validated chain (handleHeaders claims empty
  ## height slots for header-only rows) turns out to be a failed block, so the
  ## slot does not keep naming it once a valid sibling takes that height.
  if cdb.db == nil:
    return
  let data = cdb.db.get(cfBlockIndex, blockIndexKey(height))
  if data.isSome and data.get().len >= 32:
    var h: array[32, byte]
    copyMem(addr h[0], addr data.get()[0], 32)
    if BlockHash(h) == hash:
      cdb.db.delete(cfBlockIndex, blockIndexKey(height))

proc getBlockIndex*(cdb: ChainDb, hash: BlockHash): Option[BlockIndex] =
  ## Get block index by hash.
  ##
  ## Consults the IBD unflushed shadow FIRST: during IBD `connectBlockIBD`
  ## defers index rows into a write batch that is not visible to a plain
  ## RocksDB read until the periodic flush. Without this, every contextual
  ## consensus check that walks recent blocks (getMtpForHeight finality
  ## cutoff, the diffbits getAncestor retarget walk) would read stale data
  ## for the whole unflushed window. See the `ibdIndexByHash` field comment.
  shadowReadScope()
  if cdb.ibdIndexByHash.len > 0:
    let shadow = cdb.ibdIndexByHash.getOrDefault(hash, BlockIndex(height: -1))
    if shadow.height >= 0:
      return some(shadow)
  # Same nil-db guard as getBlockHashByHeight: a nil handle means no persisted
  # index (harness/offline contexts), so report "no row" instead of passing nil
  # into the RocksDB C API (uncatchable SIGSEGV).  Callers treat none
  # conservatively — getAncestor stops its retarget walk, checkBip30 keeps
  # BIP-30 enforced.
  if cdb.db == nil:
    return none(BlockIndex)
  let data = cdb.db.get(cfBlockIndex, blockKey(array[32, byte](hash)))
  if data.isSome:
    return some(deserializeBlockIndex(data.get()))
  none(BlockIndex)

proc getBlockHashByHeight*(cdb: ChainDb, height: int32): Option[BlockHash] {.gcsafe.} =
  ## Get block hash at given height.
  ##
  ## Consults the IBD unflushed shadow FIRST (see `getBlockIndex` above and
  ## the `ibdIndexByHeight` field comment): mid-IBD the height -> hash rows
  ## for the unflushed window live only in the in-memory shadow, not yet in
  ## RocksDB. getMtpForHeight walks this proc for the previous 11 blocks; a
  ## stale miss there silently truncated the MTP window and rejected valid
  ## blocks with "bad-txns-nonfinal".
  shadowReadScope()
  if cdb.ibdIndexByHeight.len > 0 and height in cdb.ibdIndexByHeight:
    return some(cdb.ibdIndexByHeight[height])
  # A nil db handle means no persisted index exists (harness/offline contexts;
  # never the case in the running node).  Report "no row" rather than passing
  # a nil handle into the RocksDB C API (uncatchable SIGSEGV).  Callers treat
  # none conservatively — e.g. checkBip30 keeps BIP-30 ENFORCED (fail-safe).
  if cdb.db == nil:
    return none(BlockHash)
  let data = cdb.db.get(cfBlockIndex, blockIndexKey(height))
  if data.isSome and data.get().len >= 32:
    var hash: array[32, byte]
    copyMem(addr hash[0], addr data.get()[0], 32)
    return some(BlockHash(hash))
  none(BlockHash)

proc getBlockByHeight*(cdb: ChainDb, height: int32): Option[Block] =
  ## Get block at height
  let hashOpt = cdb.getBlockHashByHeight(height)
  if hashOpt.isSome:
    return cdb.getBlock(hashOpt.get())
  none(Block)

proc getBlockHashByHeight*(cs: ChainState, height: int32): Option[BlockHash] =
  ## Get block hash at given height.
  ##
  ## Delegates to the raw `ChainDb` reader, which now consults the IBD
  ## unflushed shadow itself — so the unflushed window is covered uniformly
  ## for every caller (validation/mempool/mining/RPC) instead of only this
  ## ChainState-typed path. During IBD blocks are batched and only written
  ## to RocksDB every 2000 blocks; the shadow ensures getblockhash is never
  ## "out of range" for heights that are already connected.
  cs.db.getBlockHashByHeight(height)

proc discoverBodyFloor*(cs: ChainState): int32 {.gcsafe, raises: [].} =
  ## Cached wrapper around ChainDb.discoverBodyFloor (contiguous suffix).
  ##
  ## Reused while the cached floor and the tip still have bodies and
  ## the height below the floor still does not. Mid-IBD the tip itself
  ## has no body, so a cached `tip` would go stale; that case re-probes.
  ## A complete chain (floor 0) stays complete — punching a hole in
  ## tests must clear historyFloorProbed.
  ##
  ## While the startup audit owns the linear walk (`bodyAuditDeferred`),
  ## return discoverFirstBody and do not cache it. That answer matches
  ## the contiguous suffix when there is no interior hole; an interior
  ## hole is published by the audit when the walk finishes. Doing the
  ## walk here blocked the RPC thread for the same 10–20 min the boot
  ## path used to spend before the socket was bound.
  if cs == nil or cs.db == nil:
    return 0
  if cs.bodyAuditDeferred.load(moAcquire) != 0:
    return discoverFirstBody(cs.db, cs.bestHeight)
  if cs.historyFloorProbed:
    if cs.historyFloor == 0:
      return 0
    if cs.historyFloor <= cs.bestHeight and
       heightHasBody(cs.db, cs.historyFloor) and
       heightHasBody(cs.db, cs.bestHeight) and
       not heightHasBody(cs.db, cs.historyFloor - 1):
      return cs.historyFloor
  cs.historyFloor = discoverBodyFloor(cs.db, cs.bestHeight)
  cs.historyFloorProbed = true
  cs.historyFloor

proc holdsIncompleteHistory*(cs: ChainState): bool {.gcsafe, raises: [].} =
  ## True when the node does not hold the full chain: explicit prune
  ## mode, or a prefix of bodies is missing (IBD skip / snapshot).
  ## Core reports getblockchaininfo.pruned from IsPruneMode(); we also
  ## report it for a missing prefix so an operator is not told the
  ## chain is complete.
  if cs == nil:
    return false
  cs.pruningEnabled or cs.discoverBodyFloor() > 0

# UTXO operations (ChainDb - low level)

proc putUtxo*(cdb: ChainDb, outpoint: OutPoint, entry: UtxoEntry) =
  ## Add or update UTXO
  let key = utxoKey(array[32, byte](outpoint.txid), outpoint.vout)
  cdb.db.put(cfUtxo, key, serializeUtxoEntry(entry))

proc getUtxo*(cdb: ChainDb, outpoint: OutPoint): Option[UtxoEntry] =
  ## Get UTXO entry directly from database (no caching at this layer;
  ## ChainState.utxoCache provides bounded caching above).
  let key = utxoKey(array[32, byte](outpoint.txid), outpoint.vout)
  let data = cdb.db.get(cfUtxo, key)
  if data.isSome:
    return some(deserializeUtxoEntry(data.get()))
  none(UtxoEntry)

proc deleteUtxo*(cdb: ChainDb, outpoint: OutPoint) =
  ## Remove UTXO
  let key = utxoKey(array[32, byte](outpoint.txid), outpoint.vout)
  cdb.db.delete(cfUtxo, key)

proc hasUtxo*(cdb: ChainDb, outpoint: OutPoint): bool =
  cdb.getUtxo(outpoint).isSome

# TX index operations (ChainDb)

proc putTxIndex*(cdb: ChainDb, txid: TxId, location: TxLocation) =
  ## Index a transaction
  cdb.db.put(cfTxIndex, txIndexKey(array[32, byte](txid)), serializeTxLocation(location))

proc getTxIndex*(cdb: ChainDb, txid: TxId): Option[TxLocation] =
  ## Look up transaction location
  let data = cdb.db.get(cfTxIndex, txIndexKey(array[32, byte](txid)))
  if data.isSome:
    return some(deserializeTxLocation(data.get()))
  none(TxLocation)

# Undo data operations (ChainDb)

proc undoKey(hash: BlockHash): seq[byte] =
  ## Key for undo data: "undo:" prefix + block hash
  result = @[byte('u'), byte('n'), byte('d'), byte('o'), byte(':')]
  result.add(@(array[32, byte](hash)))

proc putUndoData*(cdb: ChainDb, blockHash: BlockHash, undo: UndoData) =
  ## Store undo data for a block
  cdb.db.put(cfMeta, undoKey(blockHash), serializeUndoData(undo))

proc getUndoData*(cdb: ChainDb, blockHash: BlockHash): Option[UndoData] =
  ## Get undo data for a block
  let data = cdb.db.get(cfMeta, undoKey(blockHash))
  if data.isSome:
    return some(deserializeUndoData(data.get()))
  none(UndoData)

proc deleteUndoData*(cdb: ChainDb, blockHash: BlockHash) =
  ## Remove undo data for a block
  cdb.db.delete(cfMeta, undoKey(blockHash))

proc getBlockUndoFromFile*(cs: ChainState, blockIdx: BlockIndex,
                           prevHash: BlockHash): Option[BlockUndo] =
  ## Read BlockUndo from the flat file rev*.dat using the block index undoPos.
  ## Returns none if undoPos is invalid, undoMgr is nil, or the read fails.
  ## Exported so that RPC handlers can compute per-tx fees without needing
  ## to import undo.nim directly.
  if blockIdx.undoPos.fileNum < 0 or blockIdx.undoPos.pos < 0:
    return none(BlockUndo)
  if cs.undoMgr == nil:
    return none(BlockUndo)
  let (bu, ok) = cs.undoMgr.readBlockUndo(blockIdx.undoPos, prevHash, cs.params)
  if ok: some(bu) else: none(BlockUndo)

# Chain state updates (ChainDb)

proc updateBestBlock*(cdb: ChainDb, hash: BlockHash, height: int32) =
  ## Update best block pointer
  cdb.bestBlockHash = hash
  cdb.bestHeight = height

  cdb.db.put(cfMeta, metaKey("bestblock"), @(array[32, byte](hash)))

  var w = BinaryWriter()
  w.writeInt32LE(height)
  cdb.db.put(cfMeta, metaKey("height"), w.data)

# ============================================================================
# Snapshot-load atomicity marker (analog of ouroboros FIX-D, 2026-05-26).
# ============================================================================
#
# `loadSnapshot` (the `loadtxoutset` RPC handler in `snapshot.nim`) historically
# wrote per-coin UTXOs directly via `putUtxo` and then called `updateBestBlock`
# as a separate step. A SIGKILL between those two steps left RocksDB with a mix
# of new-snapshot UTXOs and the old chain tip pointer — a half-loaded state
# that subsequent block validation would happily mistake for a healthy chain.
#
# To close this gap we follow ouroboros's three-phase FIX-D protocol:
#
#   Phase 1 (begin): write the `SNAPSHOT_LOAD_IN_PROGRESS` marker via
#     `writeSynced` (WAL + fsync) BEFORE any per-coin write. After this
#     completes, a crash leaves the marker on disk and `recoverFromSnapshotCrash`
#     on next open detects + clears the partial state.
#   Phase 2 (chunks): apply N coins per RocksDB WriteBatch (single batch is
#     atomic across all CFs; we still keep WAL on for the chunked writes so
#     the per-chunk write is durable, matching ouroboros's chunk semantics).
#   Phase 3 (commit): a single WriteBatch fuses tip update + marker delete,
#     written via `writeSynced` so either all three (bestblock, height, marker
#     deletion) land or none do.
#
# The marker key lives in `cfMeta` under a fixed name. Value is
# `[32-byte base_blockhash][4-byte base_height LE]` (36 bytes), matching the
# ouroboros payload so future cross-impl tooling can read it byte-identically.
#
# Reference: ouroboros commit 2b76e0e + family doc
# `CORE-PARITY-AUDIT/_chainstate-atomicity-family-2026-05-26.md`.

const SnapshotLoadMarkerKey* = "snapshot_load_in_progress"
  ## cfMeta key name for the SNAPSHOT_LOAD_IN_PROGRESS marker. Public so
  ## tests and tooling can probe it.

proc writeSnapshotLoadMarker*(cdb: ChainDb,
                               baseBlockhash: BlockHash,
                               baseHeight: int32) =
  ## Phase 1 — write the SNAPSHOT_LOAD_IN_PROGRESS marker to cfMeta. Caller
  ## should invoke this BEFORE any per-coin UTXO write so a crash mid-load can
  ## be detected on next open. We persist via the synced sibling
  ## (`writeSynced` on a single-entry batch) so the marker survives a crash
  ## even if the daemon previously called `disableWAL` for IBD throughput.
  var value = newSeq[byte](36)
  let h = array[32, byte](baseBlockhash)
  for i in 0 ..< 32:
    value[i] = h[i]
  let height = cast[uint32](baseHeight)
  value[32] = byte(height and 0xff)
  value[33] = byte((height shr 8) and 0xff)
  value[34] = byte((height shr 16) and 0xff)
  value[35] = byte((height shr 24) and 0xff)

  let batch = cdb.db.newWriteBatch()
  defer: batch.destroy()
  batch.put(cfMeta, metaKey(SnapshotLoadMarkerKey), value)
  cdb.db.writeSynced(batch)

proc getSnapshotLoadMarker*(cdb: ChainDb):
    Option[tuple[baseBlockhash: BlockHash, baseHeight: int32]] =
  ## Read the SNAPSHOT_LOAD_IN_PROGRESS marker if present. Returns the
  ## `(baseBlockhash, baseHeight)` of the in-progress load, or `none` if no
  ## load is in progress.
  let data = cdb.db.get(cfMeta, metaKey(SnapshotLoadMarkerKey))
  if data.isNone:
    return none(tuple[baseBlockhash: BlockHash, baseHeight: int32])
  let bytes = data.get()
  if bytes.len != 36:
    # Defensive: corrupt marker. Treat as present so the recovery path clears
    # the chainstate — better to lose a not-yet-committed snapshot than to
    # silently keep a half-loaded one.
    return some((baseBlockhash: BlockHash(default(array[32, byte])),
                 baseHeight: 0'i32))
  var hash: array[32, byte]
  for i in 0 ..< 32:
    hash[i] = bytes[i]
  let height = int32(
    uint32(bytes[32]) or
    (uint32(bytes[33]) shl 8) or
    (uint32(bytes[34]) shl 16) or
    (uint32(bytes[35]) shl 24)
  )
  some((baseBlockhash: BlockHash(hash), baseHeight: height))

proc hasSnapshotLoadMarker*(cdb: ChainDb): bool =
  ## Convenience predicate — tests + operator diagnostics.
  cdb.db.contains(cfMeta, metaKey(SnapshotLoadMarkerKey))

proc clearUtxoColumnFamily*(cdb: ChainDb) =
  ## Iterate every key in `cfUtxo` and delete it in a single WriteBatch. Used
  ## by `recoverFromSnapshotCrash` to reset the chainstate after detecting a
  ## crashed `loadtxoutset` — partial per-coin chunks have half-overwritten the
  ## UTXO set and there is no per-block undo trail to replay back to the prior
  ## tip, so the only safe recovery is to wipe the UTXO CF and force the
  ## operator to re-run `loadtxoutset`. Mirrors ouroboros's `clear_chainstate`.
  var keysToDelete: seq[seq[byte]] = @[]
  for (key, _) in cdb.db.iterCf(cfUtxo):
    keysToDelete.add(key)
  if keysToDelete.len == 0:
    return
  let batch = cdb.db.newWriteBatch()
  defer: batch.destroy()
  for k in keysToDelete:
    batch.delete(cfUtxo, k)
  cdb.db.writeSynced(batch)

proc recoverFromSnapshotCrash*(cdb: ChainDb): bool =
  ## Called during `openChainDb`. If a SNAPSHOT_LOAD_IN_PROGRESS marker is
  ## present, the previous process crashed mid-`loadtxoutset` and the UTXO CF
  ## contains a mix of partial-snapshot + partial-old coins that cannot be
  ## safely repaired. We:
  ##   1. wipe the UTXO column family,
  ##   2. reset the on-disk tip pointer to all-zeros / height 0 (genesis
  ##      sentinel — distinguishable from any real tip),
  ##   3. delete the marker.
  ## The operator must re-run `loadtxoutset` from the source file to restore
  ## the chainstate. Returns `true` if a recovery was performed, `false`
  ## otherwise. Mirrors ouroboros's `recover_from_crash` (snapshot branch).
  let markerOpt = cdb.getSnapshotLoadMarker()
  if markerOpt.isNone:
    return false

  let marker = markerOpt.get()
  warn "SNAPSHOT_LOAD_IN_PROGRESS marker found — crash detected during loadtxoutset; clearing chainstate",
       baseHeight = marker.baseHeight

  cdb.clearUtxoColumnFamily()

  # Reset best-block to all-zeros / height 0 so callers see a clean slate
  # and don't try to validate blocks above a missing UTXO set. Fuse the
  # reset + marker-delete into one atomic, synced WriteBatch — either both
  # land or neither does, so a second crash here cannot leave the daemon in
  # a state where the marker is gone but the tip still points at the snapshot.
  let zeroHash = BlockHash(default(array[32, byte]))
  cdb.bestBlockHash = zeroHash
  cdb.bestHeight = 0
  let batch = cdb.db.newWriteBatch()
  defer: batch.destroy()
  batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](zeroHash)))
  var w = BinaryWriter()
  w.writeInt32LE(0)
  batch.put(cfMeta, metaKey("height"), w.data)
  batch.delete(cfMeta, metaKey(SnapshotLoadMarkerKey))
  cdb.db.writeSynced(batch)

  warn "Snapshot-load crash recovery complete — chainstate cleared; tip reset to genesis-sentinel; re-run loadtxoutset to restore"
  true

# ============================================================================
# ChainState - High-level UTXO set manager with cache and reorg support
# ============================================================================

const
  DefaultMaxCacheSize* = 50000
  ## Minimum --dbcache budget (4 MiB — Bitcoin Core MIN_DB_CACHE, node/caches.h:16)
  MinDbCacheMiB* = 4
  MinDbCacheBytes* = MinDbCacheMiB * 1024 * 1024
  ## Maximum memory budget for UTXO cache (2 GiB — increased for faster IBD)
  MaxCacheBytes* = 2_147_483_648
  ## Eviction target: evict down to half the max (~225 MiB)
  EvictTargetBytes* = MaxCacheBytes div 2
  ## IBD batch flush interval: write batch to memtable every N blocks
  IbdBatchFlushInterval* = 2000
  ## Bytes per resident cache entry, used by `evictCleanEntries` to decide when
  ## the UTXO cache has exceeded its budget. This is the ONLY bound on the cache
  ## during IBD, so an underestimate here is not a rounding error — it silently
  ## disables eviction entirely and lets RSS grow until the host OOMs.
  ##
  ## MEASURED, not estimated: `tests/measure_utxo_entry_bytes.nim` inserts 2M
  ## entries with realistic mainnet script sizes (P2WPKH/P2PKH/P2TR/P2SH) into
  ## the same Table shape and reports the MARGINAL RSS cost — 336 B/entry on
  ## Nim 2.2.8 / Linux amd64. Re-run that harness if the entry types or the
  ## allocator change.
  ##
  ## The previous value (172) was a hand-derived guess and was ~2x too low, so
  ## `cacheSize * EstimatedEntryBytes` never reached the ceiling: the 2026-08-15
  ## mainnet genesis rig held 38.5M entries / 37 GiB RSS against a configured
  ## --dbcache=8192 with cacheAfter == cacheBefore on all 14 flushes — eviction
  ## had never once fired. It OOM-killed a neighbouring node twice.
  EstimatedEntryBytes* = 336
  ## Default IBD entry-count flush target (set by startIBD; was the inline
  ## literal 200_000). Named so setDbCache can scale it from a byte budget
  ## while leaving the default-flag path on this exact value.
  IbdMaxCacheEntries* = 200_000

proc storageDir*(cs: ChainState): string =
  ## Filesystem directory backing the chainstate/block RocksDB (the dbPath
  ## passed to newChainState). Read-only; used by getblockchaininfo to report
  ## size_on_disk from the actual on-disk bytes. Empty string if unavailable.
  if cs != nil and cs.db != nil and cs.db.db != nil: cs.db.db.storagePath()
  else: ""

proc newChainState*(dbPath: string, params: ConsensusParams): ChainState =
  ## Create a new ChainState with given path and consensus params
  let cdb = openChainDb(dbPath)
  if cdb.blockMgr != nil:
    cdb.blockMgr.params = params
  result = ChainState(
    db: cdb,
    bestBlockHash: cdb.bestBlockHash,
    bestHeight: cdb.bestHeight,
    totalWork: default(array[32, byte]),
    params: params,
    utxoCache: initTable[OutPoint, UtxoEntry](),
    cacheSize: 0,
    maxCacheSize: DefaultMaxCacheSize,
    maxCacheBytes: MaxCacheBytes,        # default 2 GiB — unchanged unless --dbcache set
    ibdMaxCacheSize: IbdMaxCacheEntries, # default 200_000 IBD flush target
    undoMgr: newUndoFileManager(dbPath / "blocks"),
    pruningEnabled: false,  # archive by default; daemon sets true under --prune
    ibdBatch: nil,
    ibdBatchBlocks: 0,
    ibdMode: false,
    ibdStoreBodies: false,
    historyFloor: 0,
    historyFloorProbed: false,
    pendingBodyRepairs: initHashSet[BlockHash](),
    bodyRepairFilled: 0,
    startupAuditPrunerHeight: -1,
    stagedBodyRepairs: @[],
    stagedBodyRepairsReady: false,
    ibdDeletedUtxos: initTable[string, bool](),
    ibdBlocksSinceLastDiskFlush: 0,
    ibdDiskFlushInterval: IbdBatchFlushInterval,  # default: flush to disk every 2000 blocks
    reorgDeletedUtxos: nil,
    disconnectHook: nil,
    connectHook: nil,
    # Best-header info: conservative defaults until SyncManager calls
    # updateBestHeaderInfo.  Zero chainwork → condition 4 fails →
    # scripts verified (fail-safe).
    bestHeaderChainWork: default(array[32, byte]),
    bestHeaderBits: 0'u32,
    bestHeaderHeight: cdb.bestHeight,   # fallback: chain-tip height
    blockSeqIds: initTable[BlockHash, tuple[seq: int32, height: int32]](),
    nextBlockSeqId: SeqIdInitFromDisk + 1,
    preciousNextSeqId: -1,
    loadedTip: cdb.bestBlockHash,
    loadedTipHeight: cdb.bestHeight
  )
  initChainLock(result.chainLock)
  initLock(result.bodyRepairStageLock)
  result.bodyAuditDeferred.store(0, moRelaxed)
  result.bodyAuditRunning.store(0, moRelaxed)
  result.bodyAuditCancel.store(false, moRelaxed)

  # Load total work from DB if available
  let workData = cdb.db.get(cfMeta, metaKey("totalwork"))
  if workData.isSome and workData.get().len >= 32:
    copyMem(addr result.totalWork[0], addr workData.get()[0], 32)

proc close*(cs: var ChainState) =
  cs.undoMgr.close()
  cs.db.close()
  deinitLock(cs.bodyRepairStageLock)

proc noteBlockReceived*(cs: ChainState, hash: BlockHash, height: int32) =
  ## Give a block its sequence id the first time its body is accepted (Core
  ## ReceivedBlockTransactions: pindex->nSequenceId = nBlockSequenceId++).
  ## A block that already has one keeps it.
  if hash in cs.blockSeqIds:
    return
  if cs.blockSeqIds.len >= SeqIdTrackMax:
    # Ties are only ever decided near the tip; drop ids far below it.
    var old: seq[BlockHash]
    for h, v in cs.blockSeqIds:
      if v.height < cs.bestHeight - SeqIdKeepDepth:
        old.add(h)
    for h in old:
      cs.blockSeqIds.del(h)
  cs.blockSeqIds[hash] = (seq: cs.nextBlockSeqId, height: height)
  inc cs.nextBlockSeqId

proc blockSeqId*(cs: ChainState, idx: BlockIndex): int32 =
  ## Core nSequenceId of `idx` (see ChainState.blockSeqIds): its receive
  ## order this session, else 0 on the chain the node loaded at startup,
  ## else 1.
  if idx.hash in cs.blockSeqIds:
    return cs.blockSeqIds[idx.hash].seq
  if cs.loadedTipHeight >= 0 and idx.height <= cs.loadedTipHeight:
    # Ancestor of the loaded tip? While the active chain still runs through
    # that tip its height slots answer directly; otherwise walk back.
    let atLoaded = if cs.bestHeight >= cs.loadedTipHeight:
                     cs.db.getBlockHashByHeight(cs.loadedTipHeight)
                   else: none(BlockHash)
    if atLoaded.isSome and atLoaded.get() == cs.loadedTip:
      let here = cs.db.getBlockHashByHeight(idx.height)
      if here.isSome and here.get() == idx.hash:
        return SeqIdBestChainFromDisk
    else:
      var cur = cs.db.getBlockIndex(cs.loadedTip)
      while cur.isSome and cur.get().height > idx.height:
        cur = cs.db.getBlockIndex(cur.get().prevHash)
      if cur.isSome and cur.get().hash == idx.hash:
        return SeqIdBestChainFromDisk
  SeqIdInitFromDisk

proc updateBestHeaderInfo*(cs: ChainState, chainWork: array[32, byte],
                           headerHeight: int32, bits: uint32) =
  ## Update the best-known header tip metadata used by the assumevalid skip gate.
  ## Called by SyncManager whenever the header chain advances (batch or single header).
  ## Thread note: nimrod's sync + connect paths run on the same async executor thread,
  ## so no lock is needed here.
  cs.bestHeaderChainWork = chainWork
  cs.bestHeaderHeight    = headerHeight
  cs.bestHeaderBits      = bits

# UTXO operations (ChainState - with cache management)

proc getUtxo*(cs: ChainState, op: OutPoint): Option[UtxoEntry] =
  ## Get UTXO entry, checking cache first
  ## During IBD, also checks deletion tracking
  ## During a single-batch reorg, also checks reorg-tentative-delete tracking
  ## so cache-misses don't fall through to RocksDB and return UTXOs that the
  ## in-flight batch has already marked for deletion.
  let ck = outpointKey(op)

  # During IBD, check if this UTXO was deleted in the current unflushed batch
  if cs.ibdMode:
    if ck in cs.ibdDeletedUtxos:
      return none(UtxoEntry)

  # During a multi-block reorg, the WriteBatch is held open across N+M blocks
  # and not flushed to disk until the end. UTXOs that the batch has staged
  # for deletion (created by disconnected old-chain blocks, or spent by
  # connected new-chain blocks) must not be returned from RocksDB.
  if cs.reorgDeletedUtxos != nil:
    if ck in cs.reorgDeletedUtxos[]:
      return none(UtxoEntry)

  # Check local cache first
  if op in cs.utxoCache:
    return some(cs.utxoCache[op])

  # Fall back to database
  cs.db.getUtxo(op)

proc putUtxoCache*(cs: var ChainState, op: OutPoint, entry: UtxoEntry) =
  ## Add UTXO to cache (doesn't write to DB until flush)
  if op notin cs.utxoCache:
    inc cs.cacheSize
  cs.utxoCache[op] = entry

proc deleteUtxoCache*(cs: var ChainState, op: OutPoint) =
  ## Mark UTXO as deleted in cache
  if op in cs.utxoCache:
    cs.utxoCache.del(op)
    dec cs.cacheSize

proc flushCache*(cs: var ChainState) =
  ## Flush cached UTXOs to database
  ##
  ## Gate 6: never after AbortNode. In IBD the cache holds coins whose batch
  ## could not be committed; writing them one by one here would persist a
  ## UTXO set that no tip pointer describes. The cache is cleared only after
  ## every put has returned (a raise leaves it intact).
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if isFatal():
    warn "fatal error latched: NOT flushing the UTXO cache", entries = cs.cacheSize
    return
  for op, entry in cs.utxoCache:
    cs.db.putUtxo(op, entry)
  cs.utxoCache.clear()
  cs.cacheSize = 0

  # Also save total work
  cs.db.db.put(cfMeta, metaKey("totalwork"), @(cs.totalWork))

proc shouldFlush*(cs: ChainState): bool =
  cs.cacheSize >= cs.maxCacheSize

# Work calculation helpers

proc addWork(total: var array[32, byte], work: array[32, byte]) =
  ## Add work to total (256-bit addition, little-endian)
  var carry: uint32 = 0
  for i in 0 ..< 32:
    let sum = uint32(total[i]) + uint32(work[i]) + carry
    total[i] = byte(sum and 0xff)
    carry = sum shr 8

proc calculateBlockWork*(bits: uint32): array[32, byte] =
  ## Calculate work from difficulty target: EXACT 2^256 / (target + 1)
  ## (Core arith_uint256 GetBlockProof, chain.cpp).
  ##
  ## #53 (2026-08-27): this used to QUANTISE work to a single bit
  ## ("for simplicity, set one bit at position 256-log2(target)") while
  ## network/sync.nim's calculateWork was exact — the second-implementation
  ## trap, on the STORAGE-side selection path. Quantised work makes two
  ## chains whose true works differ by up to 2x compare EQUAL (and lets a
  ## lighter branch tie or win at compareWork256), exactly the close-work
  ## 1-block-race case chain selection exists to decide. Now byte-identical
  ## math to sync.calculateWork (duplicated here because importing network
  ## from storage is a module cycle; pinned equal by test).
  ##
  ## NOTE: totalWork rows persisted BEFORE this fix carry quantised
  ## increments. Relative comparisons at the tip remain sound (competing
  ## branches share the same stored base row); absolute historical values
  ## are approximate until a backfill — same documented posture as
  ## clearbit's placeholder-base convention.
  let target = compactToTarget(bits)

  var isZero = true
  for b in target:
    if b != 0:
      isZero = false
      break
  if isZero:
    return default(array[32, byte])

  # target + 1
  var targetPlusOne: array[32, byte]
  var carry: uint16 = 1
  for i in 0 ..< 32:
    let sum = uint16(target[i]) + carry
    targetPlusOne[i] = byte(sum and 0xFF)
    carry = sum shr 8
  if carry != 0:
    result[0] = 1
    return result

  # Long division: 2^256 / targetPlusOne
  var dividend: array[33, byte]
  dividend[32] = 1
  var remainder: array[33, byte]
  for i in countdown(32, 0):
    for j in countdown(32, 1):
      remainder[j] = remainder[j - 1]
    remainder[0] = dividend[i]
    if i < 32:
      var quotient: byte = 0
      while true:
        var ge = true
        for k in countdown(32, 0):
          let rByte = if k < 33: remainder[k] else: 0'u8
          let tByte = if k < 32: targetPlusOne[k] else: 0'u8
          if rByte != tByte:
            ge = rByte > tByte
            break
        if not ge:
          break
        # remainder -= targetPlusOne
        var borrow: int16 = 0
        for k in 0 ..< 33:
          let tByte = if k < 32: int16(targetPlusOne[k]) else: 0'i16
          var diff = int16(remainder[k]) - tByte - borrow
          if diff < 0:
            diff += 256
            borrow = 1
          else:
            borrow = 0
          remainder[k] = byte(diff)
        inc quotient
      result[i] = quotient

proc compareWork256(a, b: array[32, byte]): int =
  ## Compare two 256-bit work values stored little-endian.  Returns -1 if a < b,
  ## 0 if a == b, 1 if a > b.  Byte-identical to consensus/chain.compareWork256
  ## and network/sync.compareWork; duplicated file-private here because chain.nim
  ## imports chainstate (cycle), exactly like calculateBlockWork/addWork above.
  for i in countdown(31, 0):
    if a[i] < b[i]:
      return -1
    elif a[i] > b[i]:
      return 1
  0

# Generate undo data before connecting a block

proc generateUndoData*(cs: ChainState, blk: Block, height: int32 = -1): UndoData =
  ## Generate undo data for a block (record all spent outputs).
  ## Legacy format - kept for backward compatibility.
  ##
  ## ``height`` is the height of the block being connected.  It is used as
  ## the per-coin ``height`` for any intra-block output spent later in the
  ## same block (those outputs would otherwise live at the current block's
  ## height in Bitcoin Core's view — they are not yet flushed to chainstate).
  ## If callers pass -1 (legacy default) we fall back to ``cs.bestHeight + 1``
  ## which is the height of the block currently being connected in all the
  ## existing call sites.
  ##
  ## W93 Gate (Core val:2600 / coins.cpp AddCoins): Bitcoin Core's view is
  ## mutated incrementally — `UpdateCoins` is called immediately after each
  ## transaction's input checks, so a later tx in the same block can spend
  ## an output created by an earlier tx in the same block.  nimrod calls
  ## `generateUndoData` BEFORE any state mutation, so `cs.getUtxo()` cannot
  ## see same-block outputs.  We must therefore track intra-block outputs
  ## locally and consult them first, otherwise the undo entry is silently
  ## dropped and disconnectBlock fails with the vin-count gate
  ## (chainstate.nim:1470 — Bitcoin Core val:2229-2232).
  let coinHeight = if height >= 0: height else: cs.bestHeight + 1
  var intra = initTable[string, UtxoEntry]()
  for txIdx, tx in blk.txs:
    # Skip coinbase inputs (nothing spent)
    if txIdx == 0:
      # Add coinbase outputs to intra-block index so a later tx in the
      # same block could spend them (CSV-style; matches Core's AddCoins
      # order).  Skip provably unspendable outputs to mirror AddCoins.
      let cbTxid = tx.txid()
      for vout, output in tx.outputs:
        if isUnspendable(output.scriptPubKey):
          continue
        let key = utxoMapKey(cbTxid, vout)
        intra[key] = UtxoEntry(
          output: output, height: coinHeight,
          isCoinbase: true
        )
      continue

    for input in tx.inputs:
      let intraKey = utxoMapKey(input.prevOut.txid, input.prevOut.vout)
      if intraKey in intra:
        result.spentOutputs.add((input.prevOut, intra[intraKey]))
        intra.del(intraKey)
        continue
      let utxoOpt = cs.getUtxo(input.prevOut)
      if utxoOpt.isSome:
        result.spentOutputs.add((input.prevOut, utxoOpt.get()))

    # After spending, add this tx's outputs to the intra-block index.
    let thisTxid = tx.txid()
    for vout, output in tx.outputs:
      if isUnspendable(output.scriptPubKey):
        continue
      let key = utxoMapKey(thisTxid, vout)
      intra[key] = UtxoEntry(
        output: output, height: coinHeight,
        isCoinbase: false
      )

proc generateBlockUndo*(cs: ChainState, blk: Block, height: int32 = -1): BlockUndo =
  ## Generate BlockUndo data for flat file storage.
  ## One TxUndo per non-coinbase transaction, each containing all spent outputs.
  ##
  ## ``height`` is the height of the block being connected (same semantics as
  ## ``generateUndoData``).
  ##
  ## W93 Gate (Core val:2600 / coins.cpp AddCoins): same intra-block tracking
  ## as `generateUndoData` — see comment there.  Without this, a block with
  ## an intra-block tx chain (tx[2] spends tx[1]'s output) writes a TxUndo
  ## with fewer prevOutputs than tx.inputs, and disconnectBlock fails the
  ## vin-count gate (chainstate.nim:1470 — Bitcoin Core val:2229-2232).
  let coinHeight = if height >= 0: height else: cs.bestHeight + 1
  var intra = initTable[string, UtxoEntry]()
  for txIdx, tx in blk.txs:
    if txIdx == 0:
      # Index coinbase outputs as intra-block candidates.
      let cbTxid = tx.txid()
      for vout, output in tx.outputs:
        if isUnspendable(output.scriptPubKey):
          continue
        let key = utxoMapKey(cbTxid, vout)
        intra[key] = UtxoEntry(
          output: output, height: coinHeight,
          isCoinbase: true
        )
      continue

    var txUndo = TxUndo()
    for input in tx.inputs:
      let intraKey = utxoMapKey(input.prevOut.txid, input.prevOut.vout)
      if intraKey in intra:
        let entry = intra[intraKey]
        txUndo.prevOutputs.add(SpentOutput(
          output: entry.output,
          height: entry.height,
          isCoinbase: entry.isCoinbase
        ))
        intra.del(intraKey)
        continue
      let utxoOpt = cs.getUtxo(input.prevOut)
      if utxoOpt.isSome:
        let entry = utxoOpt.get()
        txUndo.prevOutputs.add(SpentOutput(
          output: entry.output,
          height: entry.height,
          isCoinbase: entry.isCoinbase
        ))
    result.txUndo.add(txUndo)

    # After this tx, add its outputs to intra-block index for any later tx.
    let thisTxid = tx.txid()
    for vout, output in tx.outputs:
      if isUnspendable(output.scriptPubKey):
        continue
      let key = utxoMapKey(thisTxid, vout)
      intra[key] = UtxoEntry(
        output: output, height: coinHeight,
        isCoinbase: false
      )

# Connect a block to the chain

proc buildAssumeValidContext(cs: ChainState, blockHash: BlockHash,
                              height: int32): AssumeValidContext =
  ## Build an AssumeValidContext from ChainState for a block being connected.
  ##
  ## Best-header fields come from cs.bestHeaderChainWork / bestHeaderHeight /
  ## bestHeaderBits, which are kept up-to-date by SyncManager via
  ## updateBestHeaderInfo as the header chain advances.
  ##
  ## blockChainWork is the cumulative chainwork of the block being connected,
  ## read from the block index entry written during header sync (bsHeaderOnly).
  ## During IBD headers are synced well ahead of blocks, so this entry exists
  ## with the correct totalWork before the body arrives.
  result = AssumeValidContext(
    blockHash: blockHash,
    blockHeight: height,
    assumeValidHeight: cs.params.assumeValidHeight,
    bestHeaderHeight: cs.bestHeaderHeight,
    bestHeaderChainWork: cs.bestHeaderChainWork,
    bestHeaderBits: cs.bestHeaderBits,
    # pindex.nChainWork: look up from the bsHeaderOnly block index entry.
    # Defaults to all-zeros when the entry is absent (e.g. freshly mined
    # block not yet in DB); condition 3 (active-chain check) will fail for
    # such a block before condition 6 is reached, so zero is safe.
    blockChainWork: block:
      let idxOpt = cs.db.getBlockIndex(blockHash)
      if idxOpt.isSome: idxOpt.get().totalWork
      else: default(array[32, byte])
  )
  result.activeHashAtBlockHeight = cs.db.getBlockHashByHeight(height)
  if cs.params.assumeValidHeight > 0:
    result.activeHashAtAssumeValidHeight =
      cs.db.getBlockHashByHeight(cs.params.assumeValidHeight)

proc computeSkipScripts*(cs: ChainState, blockHash: BlockHash, height: int32): bool =
  ## Evaluate the full Bitcoin Core assumevalid ancestor-check gate for a block
  ## about to be connected.  Returns true iff script verification may be skipped.
  ##
  ## Replaces the height-only proxy used in acceptAndConnectBlock: the old
  ##   height <= assumeValidHeight
  ## admitted FORK blocks below the assumevalid height (they pass the height
  ## check but are NOT ancestors of the assumevalid block).  This gate adds:
  ##   (3) active-chain ancestor check
  ##   (4) best-header chainwork >= minimumChainWork
  ##   (5) GetBlockProofEquivalentTime(best_header, pindex, ...) > 2 weeks
  let ctx = buildAssumeValidContext(cs, blockHash, height)
  shouldSkipScripts(ctx, cs.params) == ssrSkip

proc runTipHooks(cs: ChainState, blk: Block, height: int32) =
  ## Wake the wait-family RPCs (Core KernelNotifications blockTip /
  ## WaitTipChanged) and the wallet/index connect hook. Best-effort: they run
  ## after the chainstate commit, so a raise here must never surface as a
  ## failure to connect a block that is already the durable tip.
  # Mempool first (Core ConnectTip -> removeForBlock, under cs_main): the
  # tip-changed notification below wakes waiters that may read the pool.
  if cs.mempoolConnectHook != nil:
    cs.mempoolConnectHook(blk)
  try:
    if cs.tipChangedHook != nil:
      cs.tipChangedHook()
  except Exception as e:
    warn "tip-changed hook failed (block stays connected)", error = e.msg
  try:
    if cs.connectHook != nil:
      cs.connectHook(blk, height)
  except Exception as e:
    warn "connect hook failed (block stays connected)", height = height,
         error = e.msg

proc postCommitFlushAndNotify(cs: var ChainState, blk: Block, height: int32) =
  ## Per-block tail shared by connectBlock: periodic cache flush (retry once,
  ## then AbortNode — never an error to the caller), then the tip hooks.
  if cs.shouldFlush():
    let csRef = cs
    discard retryOnceOrAbort("UTXO cache flush",
                             proc() {.gcsafe.} =
                               {.cast(gcsafe).}:
                                 var c = csRef
                                 c.flushCache())
  cs.runTipHooks(blk, height)

proc connectBlock*(cs: var ChainState, blk: Block, height: int32): ChainStateResult[void] =
  ## Connect a block: spend inputs, create outputs, update state
  ## Returns error if any input is missing or immature coinbase
  ## Undo data is written to flat files (rev*.dat) for efficient reorg handling

  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  # W93 Gate (Core val:2333): the view's best block must match the candidate
  # block's parent before mutation.  Bitcoin Core enforces this via
  # `assert(hashPrevBlock == view.GetBestBlock())` (validation.cpp:2333).
  # Without this guard, calling connectBlock with a non-extending block —
  # e.g. via a stale RPC call, an internal scheduler bug, or a future
  # callsite that forgets the parent check — would silently corrupt the
  # UTXO set.  Genesis (height==0) bypasses because cs.bestBlockHash is
  # zero-initialised before genesis is applied.
  if height > 0 and cs.bestBlockHash != blk.header.prevBlock:
    return err("connectBlock precondition violated: cs.bestBlockHash " &
               $cs.bestBlockHash & " != block.prevBlock " &
               $blk.header.prevBlock & " (height " & $height & ")")

  # Gate 6: after AbortNode nothing advances the chain.
  if isFatal():
    return err(fatalRefusal())

  # Generate undo data before making changes (both formats for compatibility).
  # Pass `height` so intra-block-spent outputs get the correct creation height
  # in their SpentOutput entries (matches Core's UpdateCoins per-tx AddCoins).
  let undo = cs.generateUndoData(blk, height)
  let blockUndo = cs.generateBlockUndo(blk, height)

  # Write undo data to flat file
  var undoPos = FlatFilePos(fileNum: -1, pos: -1)
  if blk.txs.len > 1:  # Only write undo if there are non-coinbase transactions
    var (pos, ok) = cs.undoMgr.writeBlockUndo(blockUndo, blk.header.prevBlock, cs.params)
    if not ok:
      # Core WriteUndoDataForBlock failure -> FatalError (AbortNode). Retry
      # once (an unreferenced rev*.dat record is inert), then halt. Nothing
      # in memory has been touched yet.
      (pos, ok) = cs.undoMgr.writeBlockUndo(blockUndo, blk.header.prevBlock, cs.params)
      if not ok:
        abortNode("failed to write undo data for block " & $blockHash)
        return err(fatalErrorToken & ": failed to write undo data for block " &
                   $blockHash)
    undoPos = pos

  # Write-before-forget (gate 6, Core CCoinsViewCache discipline): this proc
  # stages EVERY UTXO-cache, totalWork and tip change and applies them only
  # after `write(batch)` has returned. A connect that fails part-way (a
  # missing input, a raise from a coin read) or a write that fails therefore
  # leaves memory exactly as it was. Before this, outputs created by the
  # block's earlier txs were already in the cache (phantom coins a later
  # block could spend, and that a later flushCache persisted) and totalWork
  # was already incremented (double-counted on the retry).
  var cacheOps: seq[tuple[isPut: bool, op: OutPoint, entry: UtxoEntry]]
  var createdThisBlock = initTable[OutPoint, UtxoEntry]()

  # Create a write batch for atomic updates
  let batch = cs.db.db.newWriteBatch()
  defer: batch.destroy()

  # Genesis block: skip transaction connection.
  #
  # Bitcoin Core special-cases the genesis block at the top of `ConnectBlock`
  # (`bitcoin-core/src/validation.cpp:2337-2343`) and returns early without
  # touching the UTXO set:
  #
  #     if (block.GetHash() == m_chainman.GetParams()
  #             .GetConsensus().hashGenesisBlock) {
  #         if (!fJustCheck)
  #             view.SetBestBlock(pindex->GetBlockHash());
  #         return true;
  #     }
  #
  # Consequently the genesis coinbase output is unspendable and never
  # enters Core's chainstate. Without this guard, `connectBlock(genesis, 0)`
  # would write the genesis coinbase to `cfUtxo` and `gettxoutsetinfo` /
  # `dumptxoutset` would diverge from Core by one coin (W12 + W14).
  #
  # We still write the block index entry, totalWork, best-block pointer,
  # and full-block storage below — that bookkeeping is what `connectBlock`
  # needs to set up the chain tip, equivalent to the post-skip codepath in
  # Core's `ConnectTip` (`view.SetBestBlock` + the pindex flag updates).
  if height == 0:
    discard
  else:
    # Per-block spent-outpoint set: mirrors Core's CCoinsViewCache tombstone-
    # on-spend.  Populated as we process each non-coinbase input; prevents
    # a later tx in the same block from re-spending an already-spent coin
    # before the write batch commits to RocksDB.
    var spentThisBlock = initTable[string, bool]()

    # Process each transaction
    for txIdx, tx in blk.txs:
      let txId = tx.txid()

      # Spend inputs (skip coinbase which has no inputs to spend)
      if txIdx > 0:
        for input in tx.inputs:
          # Per-block double-spend guard: mirrors Core's CCoinsViewCache
          # tombstone-on-spend (coins.cpp:153-175 SpendCoin).  An input whose
          # prevOut was already spent by an earlier tx in THIS block must be
          # rejected as bad-txns-inputs-missingorspent.  Without this check,
          # batch.delete is uncommitted so the RocksDB fallback in getUtxo
          # returns the coin as still-spendable to the next tx.
          let ckSpent = outpointKey(input.prevOut)
          if ckSpent in spentThisBlock:
            return err("bad-txns-inputs-missingorspent: double-spend within block at " &
                       $input.prevOut.txid & ":" & $input.prevOut.vout)

          # Outputs created by an earlier tx of THIS block live only in the
          # staged overlay until the commit.
          let utxoOpt =
            if input.prevOut in createdThisBlock:
              some(createdThisBlock[input.prevOut])
            else:
              cs.getUtxo(input.prevOut)
          if utxoOpt.isNone:
            return err("missing input: " & $input.prevOut.txid)

          let entry = utxoOpt.get()

          # Check coinbase maturity.  Bitcoin Core's Consensus::CheckTxInputs
          # (consensus/tx_verify.cpp:179) enforces this rule unconditionally;
          # assume-valid only gates verifyScripts (signature checks), never
          # economic / maturity rules.
          if entry.isCoinbase:
            let age = height - entry.height
            if age < int32(cs.params.coinbaseMaturity):
              return err("immature coinbase spend at height " & $height &
                        ", coinbase height " & $entry.height &
                        ", age " & $age & " < " & $cs.params.coinbaseMaturity)

          # Delete from DB (staged) and cache (after the commit)
          let key = utxoKey(array[32, byte](input.prevOut.txid), input.prevOut.vout)
          batch.delete(cfUtxo, key)
          cacheOps.add((isPut: false, op: input.prevOut, entry: UtxoEntry()))
          # Mark this outpoint as spent within the current block so later txs
          # in the same block cannot re-spend it before the batch commits.
          spentThisBlock[ckSpent] = true

      # Create outputs
      for voutIdx, output in tx.outputs:
        # Skip provably unspendable outputs (OP_RETURN, oversized scripts).
        # Mirrors `AddCoins` in bitcoin-core/src/coins.cpp which calls
        # `IsUnspendable()` (script.h:563) and never adds them to the UTXO
        # set. Without this filter, dumptxoutset emits 2x the coin count
        # for any chain whose coinbases carry the segwit witness-commitment
        # OP_RETURN output.
        if isUnspendable(output.scriptPubKey):
          continue
        let entry = UtxoEntry(
          output: output,
          height: height,
          isCoinbase: txIdx == 0
        )
        let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
        let key = utxoKey(array[32, byte](txId), uint32(voutIdx))
        batch.put(cfUtxo, key, serializeUtxoEntry(entry))
        createdThisBlock[outpoint] = entry
        cacheOps.add((isPut: true, op: outpoint, entry: entry))

      # Index transaction
      let loc = TxLocation(blockHash: blockHash, txIndex: uint32(txIdx))
      batch.put(cfTxIndex, txIndexKey(array[32, byte](txId)), serializeTxLocation(loc))

  # Calculate the new total work (applied to cs only after the commit)
  let blockWork = calculateBlockWork(blk.header.bits)
  var newTotalWork = cs.totalWork
  addWork(newTotalWork, blockWork)

  # Write block body once to flat blk*.dat before committing the index/tip batch.
  var blkDataPos = FlatFilePos(fileNum: -1, pos: -1)
  if cs.db.blockMgr != nil:
    var posOpt = bstore.storeBlock(cs.db.blockMgr, blk, height, batch)
    if posOpt.isNone:
      posOpt = bstore.storeBlock(cs.db.blockMgr, blk, height, batch)
      if posOpt.isNone:
        abortNode("failed to write block data for block " & $blockHash)
        return err(fatalErrorToken & ": failed to write block data for block " &
                   $blockHash)
    blkDataPos = FlatFilePos(fileNum: posOpt.get().fileNum, pos: posOpt.get().dataPos)
    bstore.stageMetaToBatch(cs.db.blockMgr, batch)

  # Create block index entry with undo and flat-file body positions
  let idx = BlockIndex(
    hash: blockHash,
    height: height,
    status: bsValidated,
    prevHash: blk.header.prevBlock,
    header: blk.header,
    totalWork: newTotalWork,
    undoPos: undoPos,
    nTx: int32(blk.txs.len),
    dataPos: blkDataPos
  )
  batch.put(cfBlockIndex, blockKey(array[32, byte](blockHash)), serializeBlockIndex(idx))
  batch.put(cfBlockIndex, blockIndexKey(height), @(array[32, byte](blockHash)))

  # Store undo data (legacy RocksDB format for backward compatibility)
  batch.put(cfMeta, undoKey(blockHash), serializeUndoData(undo))

  # Update best block
  batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](blockHash)))
  var w = BinaryWriter()
  w.writeInt32LE(height)
  batch.put(cfMeta, metaKey("height"), w.data)
  batch.put(cfMeta, metaKey("totalwork"), @newTotalWork)

  # Commit atomically. A failed write is retried once; a second failure is
  # AbortNode (Core FlushStateToDisk / ConnectTip FatalError). Memory has not
  # been touched, so the block is not connected, and the latch stops anyone
  # from deciding anything about it.
  racePoint("connect.precommit", blockHash)
  let rawDb = cs.db.db
  if not retryOnceOrAbort("connectBlock chainstate write",
                          proc() {.gcsafe.} = rawDb.write(batch)):
    bstore.discardStagedBlock(cs.db.blockMgr, blockHash)
    return err(fatalErrorToken & ": chainstate write failed for block " &
               $blockHash & " (" & fatalMessage() & ")")
  bstore.clearStagedAfterCommit(cs.db.blockMgr)

  # Committed: now (and only now) update in-memory state.
  when defined(nimrodRaceHooks):
    var parkedMid = false
  for c in cacheOps:
    if c.isPut: cs.putUtxoCache(c.op, c.entry)
    else:
      when defined(nimrodRaceHooks):
        # Inside the cache-apply loop, before its first spend: the batch has
        # already deleted the spent coins on disk, the cache still holds them.
        if not parkedMid:
          parkedMid = true
          racePoint("connect.midcache", blockHash)
      cs.deleteUtxoCache(c.op)
  racePoint("connect.postcache", blockHash)
  cs.totalWork = newTotalWork
  cs.bestBlockHash = blockHash
  cs.bestHeight = height
  cs.db.bestBlockHash = blockHash
  cs.db.bestHeight = height
  cs.noteBlockReceived(blockHash, height)

  # The block is connected and durable from here on: nothing below may turn
  # into a connect failure (the caller would then retry a block that IS the
  # tip and read its own spends as missing inputs).
  cs.postCommitFlushAndNotify(blk, height)

  ok()

proc startIBD*(cs: var ChainState) =
  ## Enter IBD mode: enable write batching for performance
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  cs.ibdMode = true
  cs.ibdStoreBodies = false
  cs.ibdBatch = cs.db.db.newWriteBatch()
  cs.ibdBatchBlocks = 0
  cs.ibdDeletedUtxos = initTable[string, bool]()
  # Increase cache size during IBD to reduce DB lookups. Reads the
  # per-instance target (default IbdMaxCacheEntries = 200_000, scaled up or
  # down to MinDbCacheMiB by setDbCache via --dbcache) so every startIBD call
  # site — block-import, P2P SyncManager, RPC — inherits the operator override
  # without each path needing to thread `config`.
  cs.maxCacheSize = cs.ibdMaxCacheSize
  # Disable WAL for faster writes (data is durable via periodic batch flushes)
  cs.db.db.disableWAL()

proc evictCleanEntries*(cs: var ChainState) =
  ## Evict clean (already flushed) entries from the UTXO cache when memory
  ## exceeds cs.maxCacheBytes. Evicts down to half cs.maxCacheBytes.
  ## During IBD the cache grows unbounded because flushIBDBatch writes entries
  ## to RocksDB but never removes them from memory. This bounds RSS.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let cacheBytes = cs.cacheSize * EstimatedEntryBytes
  # Per-instance ceiling (default MaxCacheBytes = 2 GiB; scaled up or down to
  # MinDbCacheBytes by --dbcache via setDbCache). Evict target is half the
  # ceiling, matching the original EvictTargetBytes = MaxCacheBytes div 2
  # relationship.
  # EvictTargetBytes = MaxCacheBytes div 2 relationship.
  let evictTargetBytes = cs.maxCacheBytes div 2
  if cacheBytes <= cs.maxCacheBytes:
    return

  var toRemove: seq[OutPoint] = @[]
  var currentBytes = cacheBytes

  for op, entry in cs.utxoCache:
    if currentBytes <= evictTargetBytes:
      break
    toRemove.add(op)
    currentBytes -= EstimatedEntryBytes

  for op in toRemove:
    cs.utxoCache.del(op)
    dec cs.cacheSize

proc flushIBDBatch*(cs: var ChainState) =
  ## Flush the accumulated IBD write batch to RocksDB as ONE atomically
  ## crash-durable operation.
  ##
  ## The batch carries the chain-tip pointer (`cfMeta` bestblock/height/
  ## totalwork), every staged UTXO mutation (`cfUtxo`), AND the block-index
  ## rows (`cfBlockIndex`, accumulated by `connectBlockIBD`). RocksDB applies a
  ## multi-column-family WriteBatch atomically across CFs, so the tip and the
  ## UTXO set move together — exactly the invariant Bitcoin Core's
  ## CCoinsViewDB::BatchWrite preserves with its DB_BEST_BLOCK batch.
  ##
  ## DURABILITY: the write goes through `writeSynced` (WAL on + fsync). During
  ## IBD the primary write path has its WAL disabled (`startIBD` → `disableWAL`)
  ## for throughput, so a plain `write` here would land only in the volatile
  ## memtable; durability would then hinge on `flushAllColumnFamilies`, whose
  ## per-CF `rocksdb_flush_cf` calls are NOT mutually atomic. A SIGKILL after
  ## the UTXO CF flushed but before the meta CF flushed would leave the
  ## on-disk tip pointer inconsistent with the on-disk UTXO set — silent
  ## chainstate corruption surviving the restart. `writeSynced` fsyncs the
  ## whole multi-CF batch as a unit, so a crash either loses the entire
  ## checkpoint (chainstate stays consistent at the previous flush; IBD just
  ## redownloads) or keeps all of it. There is no partial-checkpoint window.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if cs.ibdBatch != nil and cs.ibdBatchBlocks > 0:
    # Write best block pointer into the batch so it's atomic
    cs.ibdBatch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](cs.bestBlockHash)))
    var w = BinaryWriter()
    w.writeInt32LE(cs.bestHeight)
    cs.ibdBatch.put(cfMeta, metaKey("height"), w.data)
    cs.ibdBatch.put(cfMeta, metaKey("totalwork"), @(cs.totalWork))

    # UTXO mutations are ALREADY staged in the batch incrementally by
    # connectBlockIBD: every created output is `put` at creation time and every
    # spend is `delete`d when the input is processed (symmetric writes). The
    # batch therefore already carries exactly the DIRTY set for this interval —
    # there is no whole-cache rescan here. Rescanning `utxoCache` (the old
    # behavior) re-serialized and re-wrote every RESIDENT coin on every flush;
    # once the cache is retained across batches (below) that resident set is the
    # entire hot working set, so the rescan would re-write millions of already-
    # durable coins every 2000 blocks. Core's CCoinsViewDB::BatchWrite writes
    # only DIRTY coins for the same reason. Staging at mutation time keeps the
    # write volume identical to the old wipe path while letting the read cache
    # stay hot.

    # Commit the entire batch atomically AND crash-durably (WAL + fsync).
    # See the proc docstring: a plain `write` is only memtable-durable while
    # IBD has the WAL disabled, which opens a tip-vs-UTXO desync window.
    # Fsync active blk*.dat and stage BlockFileInfo + lastBlockFileKey first so
    # every body in this window is durable on disk before the tip advances.
    let flushedBlocks = cs.ibdBatchBlocks
    bstore.stageMetaToBatch(cs.db.blockMgr, cs.ibdBatch)
    cs.db.db.writeSynced(cs.ibdBatch)
    bstore.clearStagedAfterCommit(cs.db.blockMgr)

    # Reset batch
    cs.ibdBatch.clear()
    cs.ibdBatchBlocks = 0
    cs.ibdDeletedUtxos.clear()
    # The batch is now durably committed to RocksDB (the `writeSynced` above
    # fsyncs the WAL), so the block-index rows are visible to plain reads.
    # Clear the unflushed shadow — clearing AFTER the write guarantees no
    # window where a read finds neither shadow nor DB.
    cs.db.ibdIndexByHash.clear()
    cs.db.ibdIndexByHeight.clear()

    # Update ChainDb in-memory state
    cs.db.bestBlockHash = cs.bestBlockHash
    cs.db.bestHeight = cs.bestHeight

    # Every resident coin has now been staged into the batch at mutation time
    # and durably committed by the writeSynced above, so ALL cache entries are
    # CLEAN: dropping one loses no UTXO — a later read falls through to the DB
    # (getUtxo cache-miss → db.getUtxo), a later spend stages a delete off the
    # DB value + records it in ibdDeletedUtxos. So instead of WIPING the whole
    # cache every batch — the old behavior threw away the hot working set 119
    # times across a 238k-block replay, forcing cold DB re-reads of the very
    # outputs the next batches immediately reference — byte-bound it: keep hot
    # entries resident and only evict down to target when we exceed the
    # cs.maxCacheBytes ceiling (configured by --dbcache via setDbCache). This mirrors
    # Bitcoin Core's CCoinsViewCache, which never discards hot entries on a
    # periodic flush (see CCoinsViewCache::Flush / Sync in coins.cpp — it clears
    # only when actually syncing the whole view, and normal operation trims by
    # memory, not on a fixed block interval). CONSENSUS-NEUTRAL: eviction only
    # changes which entries are resident, never which UTXO getUtxo returns —
    # evicted entries are re-read from RocksDB, and only clean (already-flushed)
    # entries are ever evicted, so no dirty write is ever dropped.
    let cacheBefore = cs.cacheSize
    cs.evictCleanEntries()
    if cs.cacheSize * EstimatedEntryBytes >= cs.maxCacheBytes:
      let targetBytes = cs.maxCacheBytes div 2
      var curBytes = cs.cacheSize * EstimatedEntryBytes
      var extraRemove: seq[OutPoint] = @[]
      for op, _ in cs.utxoCache:
        if curBytes <= targetBytes:
          break
        extraRemove.add(op)
        curBytes -= EstimatedEntryBytes
      for op in extraRemove:
        cs.utxoCache.del(op)
        dec cs.cacheSize
    # Report the BUDGET alongside the counts. Without it, "cacheAfter ==
    # cacheBefore" on every flush is indistinguishable from "cache is healthily
    # under budget" — which is precisely how a 2x-low EstimatedEntryBytes hid
    # unbounded growth for 38.5M entries / 37 GiB on the 2026-08-15 rig.
    info "flushed IBD batch", height = cs.bestHeight,
         cacheBefore = cacheBefore, cacheAfter = cs.cacheSize,
         cacheMiB = (cs.cacheSize * EstimatedEntryBytes) div (1024 * 1024),
         budgetMiB = cs.maxCacheBytes div (1024 * 1024),
         batchBlocks = flushedBlocks

proc flushToDiskIfNeeded*(cs: var ChainState, force: bool = false) =
  ## Force all memtables to SST files if enough blocks have accumulated
  ## since the last disk flush, or unconditionally if force=true.
  ## WAL is disabled during IBD, so memtable data is volatile. This call
  ## is the ONLY mechanism that makes chainstate durable during IBD.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if force or cs.ibdBlocksSinceLastDiskFlush >= cs.ibdDiskFlushInterval:
    cs.db.db.flushAllColumnFamilies()
    info "flushed memtables to SST", height = cs.bestHeight,
         blocksSinceFlush = cs.ibdBlocksSinceLastDiskFlush
    cs.ibdBlocksSinceLastDiskFlush = 0

proc guardedIbdFlush*(cs: var ChainState, flushBatch: bool, forceDisk: bool = false): bool =
  ## The IBD durability steps (the periodic writeSynced batch and the memtable
  ## flush), each retried once, then AbortNode. In IBD the in-memory tip and
  ## cache run ahead of disk by design (Core's dbcache); a checkpoint that
  ## cannot be written leaves that state consistent in memory and NOT on disk,
  ## so the node must stop here and must not flush it at shutdown — the
  ## restart replays from the last checkpoint that committed. Returns false
  ## once the node is latched.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let csRef = cs
  if flushBatch:
    if not retryOnceOrAbort("IBD checkpoint batch write",
                            proc() {.gcsafe.} =
                              {.cast(gcsafe).}:
                                var c = csRef
                                c.flushIBDBatch()):
      return false
  retryOnceOrAbort("IBD memtable flush",
                   proc() {.gcsafe.} =
                     {.cast(gcsafe).}:
                       var c = csRef
                       c.flushToDiskIfNeeded(force = forceDisk))

proc stopIBD*(cs: var ChainState) =
  ## Exit IBD mode: flush remaining batch and switch to per-block writes
  ##
  ## Gate 6: after AbortNode the unflushed batch is exactly the state that
  ## could not be made durable — it is NOT written (Core skips the shutdown
  ## flush after a fatal error). A flush that fails here latches the node
  ## (retry once inside guardedIbdFlush) and leaves the batch in place.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if cs.ibdBatch != nil:
    if isFatal():
      warn "fatal error latched: NOT flushing the IBD batch", height = cs.bestHeight
      return
    # Force memtables to SST so all data is durable before leaving IBD
    if not cs.guardedIbdFlush(flushBatch = true, forceDisk = true):
      return
    cs.ibdBatch.destroy()
    cs.ibdBatch = nil
  cs.ibdMode = false
  cs.maxCacheSize = min(DefaultMaxCacheSize, cs.ibdMaxCacheSize)
  # Re-enable WAL for normal operation
  cs.db.db.enableWAL()

proc flushStateForShutdown*(cs: var ChainState) =
  ## The ONE chainstate flush of a clean shutdown (Core init.cpp Shutdown:
  ## `LOCK(cs_main); chainstate->ForceFlushStateToDisk()`), run by the main
  ## thread at a callback boundary after RPC and P2P have been stopped — never
  ## from a signal handler and never from inside a connect/disconnect/reorg.
  ##
  ## Coins before the best-block marker, atomically: in IBD the staged batch
  ## (coins + tip marker) is committed by stopIBD; then every resident cache
  ## entry and the marker that describes them go to disk in a single synced
  ## WriteBatch (Core CCoinsViewDB::BatchWrite: coins, then DB_BEST_BLOCK).
  ## At a callback boundary every cached coin is already on disk, so this
  ## rewrites identical values; what matters is that it can no longer run
  ## while the cache and the disk disagree (NI-4).
  ##
  ## Gate 6: never after AbortNode (the in-memory state is exactly what could
  ## not be made durable).
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if isFatal():
    warn "fatal error latched: NOT flushing the chainstate at shutdown"
    return
  if cs.ibdMode:
    info "flushing IBD batch before shutdown", height = cs.bestHeight
    cs.stopIBD()
    if isFatal():
      return
    if cs.db.bestBlockHash == cs.bestBlockHash and cs.db.bestHeight == cs.bestHeight:
      bstore.syncActiveFile(cs.db.blockMgr)
      cs.utxoCache.clear()
      cs.cacheSize = 0
      info "chainstate flushed for shutdown", height = cs.bestHeight,
           hash = $cs.bestBlockHash, coins = 0
      return
  let batch = cs.db.db.newWriteBatch()
  defer: batch.destroy()
  var n = 0
  for op, entry in cs.utxoCache:
    batch.put(cfUtxo, utxoKey(array[32, byte](op.txid), op.vout),
              serializeUtxoEntry(entry))
    inc n
  batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](cs.bestBlockHash)))
  var w = BinaryWriter()
  w.writeInt32LE(cs.bestHeight)
  batch.put(cfMeta, metaKey("height"), w.data)
  batch.put(cfMeta, metaKey("totalwork"), @(cs.totalWork))
  cs.db.db.writeSynced(batch)
  cs.db.bestBlockHash = cs.bestBlockHash
  cs.db.bestHeight = cs.bestHeight
  cs.utxoCache.clear()
  cs.cacheSize = 0
  info "chainstate flushed for shutdown", height = cs.bestHeight,
       hash = $cs.bestBlockHash, coins = n

proc setDbCache*(cs: var ChainState, dbcacheMiB: int) =
  ## Apply an operator --dbcache=<MiB> override to this ChainState's UTXO
  ## cache sizing. PERF-ONLY / CONSENSUS-NEUTRAL: cache sizing never changes
  ## which blocks/txs validate — only how often the cache flushes/evicts.
  ##
  ## When `dbcacheMiB <= 0` this is a strict NO-OP, so omitting --dbcache
  ## leaves both the byte-eviction ceiling (MaxCacheBytes = 2 GiB) and the
  ## IBD entry-count target (IbdMaxCacheEntries = 200_000) at their compiled
  ## defaults — behavior byte-for-byte unchanged.
  ##
  ## When set (`dbcacheMiB > 0`), it clamps down to Core's MIN_DB_CACHE floor
  ## (`MinDbCacheMiB = 4` MiB, `bitcoin-core/src/node/caches.h:16`) and sizes
  ## BOTH bounds from that byte budget (raising or lowering from the default):
  ##   - maxCacheBytes  = clampedMiB * 1 MiB (the evictCleanEntries ceiling)
  ##   - ibdMaxCacheSize = budgetBytes / EstimatedEntryBytes (the startIBD
  ##     entry target)
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  if dbcacheMiB <= 0:
    return
  let clampedMiB = max(dbcacheMiB, MinDbCacheMiB)
  let budgetBytes = clampedMiB * 1024 * 1024
  cs.maxCacheBytes = budgetBytes
  cs.ibdMaxCacheSize = budgetBytes div EstimatedEntryBytes
  # Apply the new entry target immediately: in IBD use ibdMaxCacheSize; in
  # steady-state keep DefaultMaxCacheSize unless the override is smaller.
  if cs.ibdMode:
    cs.maxCacheSize = cs.ibdMaxCacheSize
  else:
    cs.maxCacheSize = min(DefaultMaxCacheSize, cs.ibdMaxCacheSize)

proc scrubUnspendable*(cs: var ChainState):
    tuple[removed: uint64, bytesFreed: uint64] =
  ## One-shot operator-invoked scrub: walk the entire UTXO column family,
  ## delete every entry whose scriptPubKey is provably unspendable per
  ## `CScript::IsUnspendable()` (OP_RETURN-prefixed OR > MAX_SCRIPT_SIZE).
  ##
  ## Closes the legacy datadir gap left by the byte-identity fix
  ## (94b7755): existing chainstates created BEFORE that commit still carry
  ## orphan OP_RETURN coins from segwit-coinbase witness commitments. The
  ## write-time filter only stops new writes — it can't remove stale rows.
  ##
  ## Idempotent: a second call removes 0 rows. Safe to run with the cache
  ## non-empty; we also drop in-cache unspendable entries so the user can
  ## scrub mid-IBD if desired (though "operator-invoked, not on startup"
  ## remains the canonical use case).
  ##
  ## Returns (removed_count, bytes_freed) where bytes_freed sums
  ## (key_len + value_len) for every deleted entry (an estimate of LSM
  ## payload reclaimed once compaction sweeps the tombstones).
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  result.removed = 0
  result.bytesFreed = 0

  # Phase 1: drop unspendable rows from the in-memory cache so we don't
  # re-flush them and so a same-process gettxoutsetinfo sees the truth.
  var cacheKeysToDrop: seq[OutPoint] = @[]
  for op, entry in cs.utxoCache:
    if isUnspendable(entry.output.scriptPubKey):
      cacheKeysToDrop.add(op)
  for op in cacheKeysToDrop:
    cs.utxoCache.del(op)
    if cs.cacheSize > 0:
      dec cs.cacheSize

  # Phase 2: stream the on-disk UTXO column family. Collect candidate keys
  # first (we can't safely delete during iteration on every backend), then
  # delete them in a single write batch.
  var keysToDelete: seq[seq[byte]] = @[]
  var bytesFreed: uint64 = 0
  for (key, value) in cs.db.db.iterCf(cfUtxo):
    # Defensive: skip malformed entries rather than crash mid-scrub.
    var entry: UtxoEntry
    try:
      entry = deserializeUtxoEntry(value)
    except CatchableError:
      continue
    if isUnspendable(entry.output.scriptPubKey):
      keysToDelete.add(key)
      bytesFreed += uint64(key.len + value.len)

  if keysToDelete.len == 0:
    info "scrubunspendable: no orphan entries found"
    return (0'u64, 0'u64)

  let batch = cs.db.db.newWriteBatch()
  defer: batch.destroy()
  for k in keysToDelete:
    batch.delete(cfUtxo, k)
  cs.db.db.write(batch)

  result.removed = uint64(keysToDelete.len)
  result.bytesFreed = bytesFreed
  info "scrubunspendable: removed entries",
       removed = result.removed, bytesFreed = result.bytesFreed

# ============================================================================
# gettxoutsetinfo — UTXO set walk + Core-byte-parity statistics
# ============================================================================
#
# Mirrors `bitcoin-core/src/kernel/coinstats.cpp::ComputeUTXOStats`. The
# canonical iteration order is "raw txid bytes ascending, then vout
# ascending"; nimrod's UTXO key is `txid(32) || vout(4 BE)` which sorts
# lexicographically the same way RocksDB walks `cfUtxo`, so a forward
# cursor walk yields Core's exact ordering.
#
# Per-tx grouping: Core's `ApplyHash` rebuilds a `std::map<uint32_t, Coin>`
# keyed on vout for each txid. Since vout-asc cursor order == numeric-asc
# map order for our 4-BE encoding, we can stream every (outpoint, coin)
# pair through a single `HashWriter` (SHA256d) directly without
# rebuffering by txid — the resulting digest is byte-identical to Core's
# `hash_serialized_3`.
#
# Hash type:
#   * `hash_serialized_3` — `HashWriter` (SHA256d) over canonical TxOutSer.
#     This is the historical `gettxoutsetinfo` default.
#   * `hash_serialized_2` — emitted as an alias to `hash_serialized_3` for
#     compatibility with the cross-impl diff-test harness, which checks
#     `_2` first before falling back to `_3` / `hash_serialized`.
#   * `muhash` — `MuHash3072`. Order-independent, computed via the same
#     TxOutSer byte stream (`bitcoin-core/src/kernel/coinstats.cpp:58-63`).
#   * `none` — skip the hash, just return counts/totals.
#
# WARNING: same as Core's coinstats.cpp comment — the byte stream fed
# through these hashes is exactly `serializeCoinForHash` (= TxOutSer).
# Changing that layout invalidates assumeutxo commitments and snapshot
# round-trip tests.

type
  CoinStatsHashType* = enum
    cshtNone
    cshtHashSerialized   ## SHA256d HashWriter (Core's hash_serialized_3)
    cshtMuHash           ## MuHash3072 (gettxoutsetinfo hash_type=muhash)

  UtxoSetInfo* = object
    height*: int32
    bestBlock*: BlockHash
    transactions*: uint64    ## distinct txids with at least one UTXO
    txOuts*: uint64          ## total number of UTXOs
    bogosize*: uint64        ## Core's database-independent size estimate
    totalAmount*: int64      ## sum of all UTXO values (satoshi)
    diskSize*: uint64        ## estimated on-disk size of the chainstate UTXO
                             ## data (sum of raw key+value bytes for every
                             ## cfUtxo entry). Mirrors Core's `disk_size`
                             ## (`view->EstimateSize()`); impl-specific, NOT
                             ## byte-comparable across nodes.
    hashType*: CoinStatsHashType
    hashSerialized*: array[32, byte]  ## populated when hashType != cshtNone

proc bogoSizeFor(scriptPubKeyLen: int): uint64 =
  ## Mirrors `bitcoin-core/src/kernel/coinstats.cpp::GetBogoSize`:
  ##   32 (txid) + 4 (vout) + 4 (height|coinbase) + 8 (amount) +
  ##   2 (scriptPubKey len) + scriptPubKey.size().
  uint64(32 + 4 + 4 + 8 + 2 + scriptPubKeyLen)

iterator iterateUtxos*(cs: var ChainState): tuple[outpoint: OutPoint,
                                                   entry: UtxoEntry] =
  ## Forward cursor walk of the authoritative UTXO set, yielding each
  ## logical (outpoint, coin) pair. Used by `scantxoutset` and any other
  ## consumer that needs to scan the whole set without recomputing stats.
  ##
  ## Same pre-walk flush + unspendable-coin filter + key decode as
  ## `computeUtxoSetInfo` (see that proc for the rationale on each step);
  ## factored out here so the RPC layer doesn't reach into the raw
  ## `cs.db.db` cursor directly.
  if cs.ibdMode:
    cs.flushIBDBatch()
  else:
    cs.flushCache()

  for (key, value) in cs.db.db.iterCf(cfUtxo):
    if key.len != 36:
      continue
    var entry: UtxoEntry
    try:
      entry = deserializeUtxoEntry(value)
    except CatchableError:
      continue

    if isUnspendable(entry.output.scriptPubKey):
      continue

    var txidBytes: array[32, byte]
    copyMem(addr txidBytes[0], unsafeAddr key[0], 32)
    let vout = (uint32(key[32]) shl 24) or
               (uint32(key[33]) shl 16) or
               (uint32(key[34]) shl 8)  or
                uint32(key[35])
    yield (OutPoint(txid: TxId(txidBytes), vout: vout), entry)

proc openFlushedSnapshot*(cs: var ChainState): DbSnapshotView =
  ## Under the chain lock: make the database authoritative (the same pre-walk
  ## flush `iterateUtxos` does — Core ForceFlushStateToDisk) and open ONE
  ## RocksDB snapshot of it. The caller walks the snapshot with the lock
  ## released (Core scantxoutset / gettxoutsetinfo hold cs_main only for the
  ## flush + cursor) and closes it with `closeSnapshotView`.
  lockChainScope(cs)
  if cs.ibdMode:
    cs.flushIBDBatch()
  else:
    cs.flushCache()
  openSnapshotView(cs.db.db)

proc openConsistentSnapshot*(cs: var ChainState): DbSnapshotView =
  ## Chain lock held by the caller or taken here. Flush an unflushed IBD
  ## batch so the snapshot is the current tip (Core ForceFlushStateToDisk
  ## before CoinsDB().Cursor()), then open one RocksDB snapshot. Steady-state
  ## connectBlock already committed coins and the tip in one batch, so the
  ## read cache stays resident (Core passes wipe_cache=false).
  lockChainScope(cs)
  if cs.ibdMode:
    cs.flushIBDBatch()
  openSnapshotView(cs.db.db)

proc snapshotTip*(v: DbSnapshotView, fallbackHeight: int32,
                  fallbackHash: BlockHash): tuple[height: int32, hash: BlockHash] =
  ## The best-block pointer stored IN the snapshot (committed in the same
  ## WriteBatch as the coins it describes), else the fallback.
  result = (fallbackHeight, fallbackHash)
  let hb = v.get(cfMeta, metaKey("bestblock"))
  let hh = v.get(cfMeta, metaKey("height"))
  if hb.isSome and hb.get().len == 32 and hh.isSome and hh.get().len == 4:
    var h: array[32, byte]
    let hbv = hb.get()
    copyMem(addr h[0], unsafeAddr hbv[0], 32)
    let d = hh.get()
    result.hash = BlockHash(h)
    result.height = cast[int32](uint32(d[0]) or (uint32(d[1]) shl 8) or
                                (uint32(d[2]) shl 16) or (uint32(d[3]) shl 24))

proc snapshotHashAtHeight*(v: DbSnapshotView, height: int32): Option[BlockHash] =
  ## Active-chain hash at `height` as of the snapshot (height-index row).
  let data = v.get(cfBlockIndex, blockIndexKey(height))
  if data.isSome and data.get().len >= 32:
    var hash: array[32, byte]
    let d = data.get()
    copyMem(addr hash[0], unsafeAddr d[0], 32)
    return some(BlockHash(hash))
  none(BlockHash)

iterator iterateUtxosAt*(v: DbSnapshotView): tuple[outpoint: OutPoint,
                                                   entry: UtxoEntry] =
  ## `iterateUtxos` over a snapshot: same unspendable filter and key decode,
  ## no flush, no ChainState access — safe without the chain lock.
  for (key, value) in v.iterCf(cfUtxo):
    if key.len != 36:
      continue
    var entry: UtxoEntry
    try:
      entry = deserializeUtxoEntry(value)
    except CatchableError:
      continue
    if isUnspendable(entry.output.scriptPubKey):
      continue
    var txidBytes: array[32, byte]
    copyMem(addr txidBytes[0], unsafeAddr key[0], 32)
    let vout = (uint32(key[32]) shl 24) or
               (uint32(key[33]) shl 16) or
               (uint32(key[34]) shl 8)  or
                uint32(key[35])
    yield (OutPoint(txid: TxId(txidBytes), vout: vout), entry)

type
  UtxoStatsAcc = object
    hw: HashWriter
    muh: MuHash3072
    sawAny: bool
    prevTxid: array[32, byte]

proc initUtxoStatsAcc(): UtxoStatsAcc =
  result.hw = initHashWriter()
  result.muh = newMuHash3072()

proc addUtxoRow(info: var UtxoSetInfo, acc: var UtxoStatsAcc,
                key, value: seq[byte]) =
  ## Fold one cfUtxo row into the stats (`ComputeUTXOStats` per-coin step).
  if key.len != 36:
    # Defensive: skip malformed entries rather than abort the walk.
    return
  var entry: UtxoEntry
  try:
    entry = deserializeUtxoEntry(value)
  except CatchableError:
    return

  # Skip provably unspendable entries that may persist on legacy
  # datadirs (pre-94b7755 chainstates carry orphan OP_RETURN coins
  # from segwit witness-commitment outputs). Core's `AddCoins` filters
  # these at write time so its UTXO walk never sees them; we mirror
  # that by filtering at read time too. `scrubUnspendable` is the
  # idempotent operator tool for permanent removal.
  if isUnspendable(entry.output.scriptPubKey):
    return

  # Reconstruct the outpoint from the 36-byte key (txid(32) || vout(4 BE)).
  var txidBytes: array[32, byte]
  copyMem(addr txidBytes[0], unsafeAddr key[0], 32)

  let vout = (uint32(key[32]) shl 24) or
             (uint32(key[33]) shl 16) or
             (uint32(key[34]) shl 8)  or
              uint32(key[35])
  let outpoint = OutPoint(txid: TxId(txidBytes), vout: vout)
  noteUtxoWalkCoin(outpoint.txid)

  # Distinct-tx count: increment whenever the leading 32 bytes change.
  if not acc.sawAny or txidBytes != acc.prevTxid:
    inc info.transactions
    acc.prevTxid = txidBytes
    acc.sawAny = true

  inc info.txOuts
  info.bogosize += bogoSizeFor(entry.output.scriptPubKey.len)
  info.totalAmount += int64(entry.output.value)
  # Estimated on-disk chainstate size: the raw key + value bytes for this
  # cfUtxo entry, as they sit in the column family. This is a deterministic
  # proxy for Core's `view->EstimateSize()` (RocksDB has no leveldb-style
  # range estimate bound here). Impl-specific by design — the differential
  # test only asserts disk_size is PRESENT + integer-typed, never byte-equal.
  info.diskSize += uint64(key.len + value.len)

  if info.hashType != cshtNone:
    let coinBytes = serializeCoinForHash(
      outpoint, int64(entry.output.value), entry.output.scriptPubKey,
      entry.height, entry.isCoinbase)
    case info.hashType
    of cshtHashSerialized:
      acc.hw.update(coinBytes)
    of cshtMuHash:
      acc.muh.insert(coinBytes)
    of cshtNone: discard

proc finishUtxoStats(info: var UtxoSetInfo, acc: var UtxoStatsAcc) =
  case info.hashType
  of cshtHashSerialized:
    if info.txOuts > 0:
      info.hashSerialized = acc.hw.finalizeHash()
    else:
      info.hashSerialized = default(array[32, byte])
  of cshtMuHash:
    info.hashSerialized = acc.muh.finalize()
  of cshtNone: discard

proc computeUtxoSetInfo*(cs: var ChainState,
                         hashType: CoinStatsHashType): UtxoSetInfo =
  ## Walk the entire UTXO set and return Core-parity stats.
  ##
  ## Order: forward `cfUtxo` cursor (raw txid bytes asc, then vout asc).
  ## This matches `ComputeUTXOStats` (`coinstats.cpp:111-146`).
  ##
  ## Pre-walk: flush in-memory state to disk so the cursor sees the
  ## authoritative UTXO set. In IBD mode this drains the pending
  ## WriteBatch and the deletion-tracking table; in steady-state it
  ## flushes the read cache (a no-op if all entries are already on disk).
  ## Without this, freshly-connected blocks would either be missed
  ## (entries only in cache) or double-counted (entries pending in
  ## ibdDeletedUtxos that still exist on disk).
  if cs.ibdMode:
    cs.flushIBDBatch()
  else:
    cs.flushCache()

  result.height = cs.bestHeight
  result.bestBlock = cs.bestBlockHash
  result.hashType = hashType


  # NOTE: W12 (efdc4bf) had a walk-time genesis-coinbase filter here as a
  # workaround for nimrod adding the genesis coinbase to cfUtxo via
  # `connectBlock(genesis, 0)`. W14 fixes that at the writer
  # (chainstate.nim:626 — height==0 skips per-tx UTXO mutation, matching
  # `validation.cpp:2337-2343`), so the filter is no longer needed.
  # `createSnapshot` keeps its dump-time filter as belt-and-suspenders
  # for legacy datadirs created before W14.

  var acc = initUtxoStatsAcc()

  for (key, value) in cs.db.db.iterCf(cfUtxo):
    addUtxoRow(result, acc, key, value)
  finishUtxoStats(result, acc)

proc computeUtxoSetInfoAt*(v: DbSnapshotView, hashType: CoinStatsHashType,
                           fallbackHeight: int32,
                           fallbackHash: BlockHash,
                           interrupt: bool = false): UtxoSetInfo =
  ## `computeUtxoSetInfo` over ONE RocksDB snapshot, with no ChainState access
  ## and no flush, so it can run on its own OS thread while the main thread
  ## keeps connecting blocks (Core's ComputeUTXOStats walks a cursor snapshot
  ## without cs_main).
  ##
  ## The height/bestblock come from the SAME snapshot as the coins: every
  ## writer commits `bestblock`/`height` in the WriteBatch that carries the
  ## coin changes (`connectBlock`, `flushIBDBatch`), so the label always
  ## describes the hashed set -- Core seeds them from `pcursor->GetBestBlock()`
  ## (coinstats.cpp:147-157). The old RPC path read `cs.bestHeight` from the
  ## RPC thread, then opened an iterator later, while the main thread kept
  ## connecting, so the label and the set could be different blocks.
  ##
  ## In IBD mode the snapshot is the last `flushIBDBatch` checkpoint (still
  ## self-consistent). The fallbacks are used only when the pointer is absent.
  if interrupt:
    raiseIfUtxoWalkShutdown()
  result.hashType = hashType
  result.height = fallbackHeight
  result.bestBlock = fallbackHash
  let hb = v.get(cfMeta, metaKey("bestblock"))
  let hh = v.get(cfMeta, metaKey("height"))
  if hb.isSome and hb.get().len == 32 and hh.isSome and hh.get().len == 4:
    var h: array[32, byte]
    let hbv = hb.get()
    copyMem(addr h[0], unsafeAddr hbv[0], 32)
    let d = hh.get()
    result.bestBlock = BlockHash(h)
    result.height = cast[int32](uint32(d[0]) or (uint32(d[1]) shl 8) or
                                (uint32(d[2]) shl 16) or (uint32(d[3]) shl 24))
  var acc = initUtxoStatsAcc()
  var seen = 0
  for (key, value) in v.iterCf(cfUtxo):
    addUtxoRow(result, acc, key, value)
    if interrupt:
      inc seen
      if (seen and 1023) == 0:
        raiseIfUtxoWalkShutdown()
  finishUtxoStats(result, acc)

const
  ## Maximum staged RocksDB WriteBatch byte size during IBD before forcing a
  ## mid-window checkpoint flush (256 MiB).
  IbdMaxBatchBytes* = 256 * 1024 * 1024

proc maybeRetainIbdBody(cs: var ChainState, blk: Block, blockHash: BlockHash,
                        height: int32): ChainStateResult[FlatFilePos] =
  ## Persist every IBD-connected body once to flat `blk*.dat` files and stage
  ## its file coordinates into `cs.ibdBatch` (`cfBlockIndex`), without staging
  ## serialized block bodies in `cs.ibdBatch` (`cfBlocks`) or duplicating writes
  ## via `cs.db.storeBlock`.
  if cs.ibdBatch == nil:
    return ok(FlatFilePos(fileNum: -1, pos: -1))
  cs.ibdStoreBodies = true
  if cs.db.blockMgr == nil:
    return ok(FlatFilePos(fileNum: -1, pos: -1))
  var posOpt = bstore.storeBlock(cs.db.blockMgr, blk, height, cs.ibdBatch)
  if posOpt.isNone:
    posOpt = bstore.storeBlock(cs.db.blockMgr, blk, height, cs.ibdBatch)
    if posOpt.isNone:
      abortNode("failed to write IBD block data for block " & $blockHash)
      return err(FlatFilePos, fatalErrorToken &
                 ": failed to write IBD block data for block " & $blockHash)
  ok(FlatFilePos(fileNum: posOpt.get().fileNum, pos: posOpt.get().dataPos))

proc connectBlockIBD*(cs: var ChainState, blk: Block, height: int32): ChainStateResult[void] =
  ## Fast-path block connection for IBD
  ## Skips: undo data, tx index, per-block RocksDB flush
  ## Full block storage is skipped only during genesis IBD (the current tip
  ## has no post-genesis body). Catch-up that extends a retained window
  ## stores the body so a stall cannot punch a hole in the range getblock
  ## serves. Accumulates UTXO changes in memory + write batch, flushes
  ## every IbdBatchFlushInterval blocks.

  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  # W93 Gate (Core val:2333): same precondition as connectBlock above.  IBD
  # callsites have always relied on the SyncManager to enforce this, but
  # defense-in-depth keeps the chainstate self-consistent if anyone wires
  # a new caller without the parent check.  Genesis (height==0) bypasses.
  if height > 0 and cs.bestBlockHash != blk.header.prevBlock:
    return err("connectBlockIBD precondition violated: cs.bestBlockHash " &
               $cs.bestBlockHash & " != block.prevBlock " &
               $blk.header.prevBlock & " (height " & $height & ")")

  # Gate 6: after AbortNode nothing advances the chain.
  if isFatal():
    return err(fatalRefusal())

  # ── PASS 1: validate EVERY input resolves BEFORE mutating anything. ──────
  #
  # The old single-pass loop deleted inputs / created outputs as it walked and
  # returned err() mid-block on the first missing input — leaving a PARTIAL
  # mutation prefix in the cache, the write batch and ibdDeletedUtxos with no
  # rollback. Every failed retry of the same block re-staged that prefix, and
  # a later flush (shutdown included) committed the poison durably: observed
  # live 2026-08-15 on the genesis rig, where retries of a rejected 838705
  # left a durable prefix of its mutations (1718/18516 outputs) under a tip
  # marker of 838704. Core can mutate-then-fail because CCoinsViewCache +
  # undo data let it roll back; the WAL-less IBD path has neither, so the
  # nimrod-shaped equivalent is: verify first, mutate only when the whole
  # block is known to connect. A failed connect is now mutation-free.
  #
  # Intra-block topology is honoured exactly like the mutation walk did:
  # outputs created by earlier txs in THIS block are spendable by later txs
  # (tracked in intraCreated), and an in-block double-spend is caught via
  # intraSpent.
  var intraCreated = initTable[string, UtxoEntry]()
  var intraSpent = initTable[string, bool]()
  for txIdx, tx in blk.txs:
    let txId = tx.txid()
    if txIdx > 0:
      for input in tx.inputs:
        let ck = outpointKey(input.prevOut)
        if ck in intraSpent:
          return err("double spend within block: " & $input.prevOut.txid)
        var entryOpt: Option[UtxoEntry]
        if ck in intraCreated:
          entryOpt = some(intraCreated[ck])
        else:
          entryOpt = cs.getUtxo(input.prevOut)
        if entryOpt.isNone:
          return err("missing input: " & $input.prevOut.txid)
        let entry = entryOpt.get()
        # Check coinbase maturity.  Assume-valid only gates script
        # verification, never maturity (consensus/tx_verify.cpp:179).
        if entry.isCoinbase:
          let age = height - entry.height
          if age < int32(cs.params.coinbaseMaturity):
            return err("immature coinbase spend at height " & $height &
                      ", coinbase height " & $entry.height &
                      ", age " & $age & " < " & $cs.params.coinbaseMaturity)
        intraSpent[ck] = true
    for voutIdx, output in tx.outputs:
      if isUnspendable(output.scriptPubKey):
        continue
      intraCreated[outpointKey(OutPoint(txid: txId, vout: uint32(voutIdx)))] =
        UtxoEntry(output: output, height: height, isCoinbase: txIdx == 0)

  # Body first, while bestBlockHash is still the parent: a crash after this
  # write and before the tip batch commits leaves an extra body, never a
  # connected-without-body hole. Pass 2 cannot fail.
  let bodyRes = maybeRetainIbdBody(cs, blk, blockHash, height)
  if not bodyRes.isOk:
    return err(bodyRes.error)
  let blkDataPos = bodyRes.value

  # ── PASS 2: apply mutations (guaranteed to succeed by pass 1). ───────────
  for txIdx, tx in blk.txs:
    let txId = tx.txid()

    # Spend inputs (skip coinbase)
    if txIdx > 0:
      for input in tx.inputs:
        # Delete from batch and cache
        let key = utxoKey(array[32, byte](input.prevOut.txid), input.prevOut.vout)
        cs.ibdBatch.delete(cfUtxo, key)
        cs.deleteUtxoCache(input.prevOut)
        # Track deletion so we don't serve stale data from DB
        cs.ibdDeletedUtxos[outpointKey(input.prevOut)] = true

    # Create outputs - add to cache (will be flushed in batch)
    for voutIdx, output in tx.outputs:
      # Skip provably unspendable outputs — see connectBlock comment above.
      if isUnspendable(output.scriptPubKey):
        continue
      let entry = UtxoEntry(
        output: output,
        height: height,
        isCoinbase: txIdx == 0
      )
      let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
      cs.putUtxoCache(outpoint, entry)
      # Stage the create into the batch NOW (symmetric with the spend `delete`
      # above), so flushIBDBatch no longer has to rescan the whole resident
      # cache to persist it. This is what lets the read cache stay hot across
      # flushes without inflating write volume: the batch carries exactly the
      # dirty set, the cache carries the hot set. Byte-identical to the value
      # the old whole-cache flush loop would have written (an output is created
      # once and never mutated before it is spent).
      let outKey = utxoKey(array[32, byte](txId), uint32(voutIdx))
      cs.ibdBatch.put(cfUtxo, outKey, serializeUtxoEntry(entry))
      # Remove from deleted tracking if re-created
      let ck = outpointKey(outpoint)
      if ck in cs.ibdDeletedUtxos:
        cs.ibdDeletedUtxos.del(ck)

  # Calculate and add work
  let blockWork = calculateBlockWork(blk.header.bits)
  addWork(cs.totalWork, blockWork)

  # Store block index entry (lightweight - needed for chain tracking)
  let idx = BlockIndex(
    hash: blockHash,
    height: height,
    status: bsValidated,
    prevHash: blk.header.prevBlock,
    header: blk.header,
    totalWork: cs.totalWork,
    undoPos: FlatFilePos(fileNum: -1, pos: -1),
    nTx: int32(blk.txs.len),
    dataPos: blkDataPos
  )
  cs.ibdBatch.put(cfBlockIndex, blockKey(array[32, byte](blockHash)), serializeBlockIndex(idx))
  cs.ibdBatch.put(cfBlockIndex, blockIndexKey(height), @(array[32, byte](blockHash)))

  # Track the row in the ChainDb unflushed shadow so that the raw readers
  # `getBlockIndex` (by hash) AND `getBlockHashByHeight` (by height) serve
  # this block before the write batch is flushed to RocksDB (every 2000
  # blocks). This is what makes the contextual consensus checks correct
  # mid-IBD: getMtpForHeight walks the previous 11 blocks via these readers
  # (BIP-113 finality cutoff + the time-too-old gate), and the bad-diffbits
  # getAncestor retarget walk uses getBlockIndex. Cleared by flushIBDBatch
  # once the rows are durable. See the `ChainDb.ibdIndexByHash` comment.
  cs.db.ibdIndexByHash[blockHash] = idx
  cs.db.ibdIndexByHeight[height] = blockHash

  # Update in-memory state
  cs.bestBlockHash = blockHash
  cs.bestHeight = height

  cs.ibdBatchBlocks += 1
  cs.ibdBlocksSinceLastDiskFlush += 1

  # Flush batch every N blocks (write batch → memtable, fast), and
  # periodically force memtables to SST (memtable → disk, slower but durable).
  #
  # Gate 6: the block above is connected IN MEMORY (tip, cache, batch) —
  # that is IBD's dbcache design. A checkpoint that fails is retried once and
  # then latches AbortNode: the in-memory state stays consistent, nothing is
  # forgotten, and it is never reported as a failure to connect THIS block.
  # (It used to raise out of here after the tip had advanced; the caller then
  # retried the block, read its own spends as missing inputs and persisted a
  # BLOCK_FAILED_VALID mark + punished the peer for a valid block.)
  let needBatchFlush =
    cs.ibdBatchBlocks >= IbdBatchFlushInterval or
    cs.cacheSize * EstimatedEntryBytes >= cs.maxCacheBytes or
    cs.ibdBatch.byteSize() >= IbdMaxBatchBytes
  discard cs.guardedIbdFlush(flushBatch = needBatchFlush)

  # Wake the wait-family RPCs on this IBD tip advance (Core KernelNotifications
  # blockTip / WaitTipChanged fires during IBD too). Best-effort.
  cs.runTipHooks(blk, height)

  ok()

proc adoptAppliedBlock*(cs: var ChainState, blk: Block, height: int32): ChainStateResult[void] =
  ## Marker-lag repair: adopt a block whose UTXO mutations are ALREADY durable
  ## in the DB while the recorded chain tip still points at its parent.
  ##
  ## WHY THIS STATE EXISTS: during IBD the WAL is disabled (`startIBD` →
  ## `disableWAL`) and RocksDB flushes memtables on its own schedule, so a
  ## SIGKILL can land after a block's staged UTXO writes became durable but
  ## before the batch's tip-pointer meta write did. On restart, replaying that
  ## block rejects "missing input" — its spends are already deleted — which is
  ## byte-for-byte indistinguishable from corruption UNLESS probed. Observed
  ## live 2026-08-15: genesis rig SIGKILLed mid-shutdown-flush at 838704; the
  ## durable UTXO set was exactly ONE block ahead (838705 fully applied).
  ##
  ## POSITIVE-EVIDENCE PROBE: an outpoint (txid, vout) is unique to the block
  ## that created it — the txid commits to the whole transaction, which exists
  ## only in this block. So finding ANY of this block's own outputs in the
  ## UTXO set proves ITS connect batch committed; false positives are
  ## impossible. A genuinely un-applied block (its "missing input" is real
  ## corruption or an invalid spend) has none of its outputs present and
  ## keeps the normal reject path.
  ##
  ## Core analogue: `ReplayBlocks`' tolerant roll-forward
  ## (validation.cpp::RollforwardBlock re-adds coins with possible_overwrite
  ## and tolerates already-spent inputs). Fleet precedent: blockbrew
  ## `AdoptAppliedBlock` (e7d0afe), live-validated over 791 blocks.
  ##
  ## Adoption = raw-DB evidence gate + TOLERANT RE-APPLY of every mutation
  ## (idempotent deletes, deterministic overwrite puts — converges partial,
  ## full, or poisoned states to the exact post-block state), then
  ## connectBlockIBD's bookkeeping tail with an IMMEDIATE atomic flush.
  ## IBD-mode only: the disease arises on the WAL-less IBD path, and the
  ## mutations below stage into `ibdBatch`.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  if isFatal():
    return err(fatalRefusal())
  if cs.ibdBatch == nil:
    return err("adoption requires IBD mode (no ibdBatch)")
  if height != cs.bestHeight + 1 or cs.bestBlockHash != blk.header.prevBlock:
    return err("adoption precondition violated: block does not extend tip " &
               $cs.bestBlockHash & " at height " & $cs.bestHeight)

  # Positive-evidence probe over the block's own outputs — against the RAW
  # DB (cs.db.getUtxo), NEVER the ChainState view. The cached view is
  # polluted by this session's own failed connect attempts (before the
  # two-pass rework a failed connect left a partial mutation prefix in the
  # cache; even after it, adoption must attest what is DURABLE, not what is
  # staged). Reading the cache here turned the probe into a false-positive
  # machine: it confirmed the residue of the very attempt that just failed
  # (observed live 2026-08-15: evidence=1718/18516 was the in-memory prefix
  # of a partial pre-crash apply, not a fully-durable block).
  #
  # Outputs spent WITHIN the block are legitimately absent after a full
  # apply, so they are excluded from the probe set.
  var intraSpentProbe = initTable[string, bool]()
  for txIdx, tx in blk.txs:
    if txIdx > 0:
      for input in tx.inputs:
        intraSpentProbe[outpointKey(input.prevOut)] = true
  #
  # EVIDENCE MUST BE THIS BLOCK'S OWN COIN, NOT JUST ITS OUTPOINT. An outpoint
  # is NOT unique to one block: a block may re-include a transaction that is
  # already confirmed (same txid ⇒ same outpoints). Its outputs then sit on
  # disk from the ORIGINAL block, its inputs are spent, so the block fails
  # "missing input" — and a bare presence probe used to read those coins as
  # proof that THIS block was applied, adopt it, and roll forward every tx in
  # it (incl. spends of coins that never existed). Core never infers "already
  # applied" from the coin set (ReplayBlocks rolls forward only the blocks
  # named by the durable HEAD_BLOCKS marker) and rejects such a block
  # bad-txns-inputs-missingorspent (BIP30's HaveCoin scan is skipped between
  # BIP34 activation and 1,983,702, validation.cpp:2430-2467). So a durable
  # coin counts as evidence only if it is byte-identical to what THIS block
  # creates at THIS height (output, height, coinbase flag); any of the
  # block's outpoints present with a DIFFERENT coin proves a txid collision
  # with an earlier block and refuses adoption outright.
  var evidence = 0
  var probed = 0
  for txIdx, tx in blk.txs:
    let txId = tx.txid()
    for voutIdx, output in tx.outputs:
      if isUnspendable(output.scriptPubKey):
        continue
      let op = OutPoint(txid: txId, vout: uint32(voutIdx))
      if outpointKey(op) in intraSpentProbe:
        continue
      inc probed
      let onDisk = cs.db.getUtxo(op)
      if onDisk.isSome:
        let coin = onDisk.get()
        if coin.height != height or coin.isCoinbase != (txIdx == 0) or
           coin.output != output:
          return err("adoption refused: output " & $txId & ":" & $voutIdx &
                     " is durable from height " & $coin.height &
                     " — created by an earlier block, not this one at height " &
                     $height & " (re-included/duplicate txid)")
        inc evidence
  if evidence == 0:
    return err("no adoption evidence: 0/" & $probed &
               " of the block's own outputs durable at height " & $height)

  info "adoption evidence found (durable)", height = height, hash = $blockHash,
       evidence = evidence, probed = probed

  # ── Tolerant roll-forward (Core validation.cpp::RollforwardBlock). ────────
  # The durable state may hold only a PREFIX of this block's mutations (a
  # crash mid-flush, or poison from pre-two-pass failed retries). Skipping
  # re-apply ("adopt the tip and move on") would freeze that partial state
  # under a tip that claims the block is done — every later block spending
  # one of the missing outputs then wedges. Instead, re-apply EVERY mutation
  # tolerantly: deletes are idempotent (spending an already-deleted input is
  # a no-op), creates are deterministic overwrites (same outpoint ⇒ same
  # bytes). This converges prefix, full, or empty-suffix states to exactly
  # the full post-block state.
  for txIdx, tx in blk.txs:
    let txId = tx.txid()
    if txIdx > 0:
      for input in tx.inputs:
        let key = utxoKey(array[32, byte](input.prevOut.txid), input.prevOut.vout)
        cs.ibdBatch.delete(cfUtxo, key)
        cs.deleteUtxoCache(input.prevOut)
        cs.ibdDeletedUtxos[outpointKey(input.prevOut)] = true
    for voutIdx, output in tx.outputs:
      if isUnspendable(output.scriptPubKey):
        continue
      let entry = UtxoEntry(output: output, height: height, isCoinbase: txIdx == 0)
      let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
      cs.putUtxoCache(outpoint, entry)
      cs.ibdBatch.put(cfUtxo, utxoKey(array[32, byte](txId), uint32(voutIdx)),
                      serializeUtxoEntry(entry))
      let ck = outpointKey(outpoint)
      if ck in cs.ibdDeletedUtxos:
        cs.ibdDeletedUtxos.del(ck)

  # ── connectBlockIBD bookkeeping tail ──
  let adoptBodyRes = maybeRetainIbdBody(cs, blk, blockHash, height)
  if not adoptBodyRes.isOk:
    return err(adoptBodyRes.error)
  let blockWork = calculateBlockWork(blk.header.bits)
  addWork(cs.totalWork, blockWork)

  let idx = BlockIndex(
    hash: blockHash,
    height: height,
    status: bsValidated,   # the block WAS fully validated when it connected
    prevHash: blk.header.prevBlock,
    header: blk.header,
    totalWork: cs.totalWork,
    undoPos: FlatFilePos(fileNum: -1, pos: -1),
    nTx: int32(blk.txs.len),
    dataPos: adoptBodyRes.value
  )
  cs.ibdBatch.put(cfBlockIndex, blockKey(array[32, byte](blockHash)), serializeBlockIndex(idx))
  cs.ibdBatch.put(cfBlockIndex, blockIndexKey(height), @(array[32, byte](blockHash)))
  cs.db.ibdIndexByHash[blockHash] = idx
  cs.db.ibdIndexByHeight[height] = blockHash

  cs.bestBlockHash = blockHash
  cs.bestHeight = height

  cs.ibdBatchBlocks += 1
  cs.ibdBlocksSinceLastDiskFlush += 1
  # Flush IMMEDIATELY (deviation from connectBlockIBD's every-2000 cadence,
  # deliberate): adoption exists because a crash left tip and UTXO set out of
  # step. Committing the converged block + tip pointer as one atomic
  # writeSynced batch NOW closes the window where another crash would
  # re-poison the same frontier. One extra batch per adoption is noise.
  # Gate 6: retry once, then AbortNode — never an error for this block.
  discard cs.guardedIbdFlush(flushBatch = true)
  cs.runTipHooks(blk, height)

  info "rolled forward already-applied block", height = height,
       hash = $blockHash

  ok()

proc getUtxoIBD*(cs: ChainState, op: OutPoint): Option[UtxoEntry] =
  ## Get UTXO during IBD - checks deletions tracking
  # Check if deleted in current batch
  let ck = outpointKey(op)
  if ck in cs.ibdDeletedUtxos:
    return none(UtxoEntry)

  # Check local cache first
  if op in cs.utxoCache:
    return some(cs.utxoCache[op])

  # Fall back to database
  cs.db.getUtxo(op)

# Disconnect a block from the chain

proc isBip30UnspendableForDisconnect(height: int32, blockHash: BlockHash): bool =
  ## Return true iff this block's coinbase outputs are considered unspendable
  ## for the purpose of DisconnectBlock — i.e. the two original BIP-30
  ## violating mainnet blocks whose duplicate coinbases were overwritten.
  ##
  ## Reference: Bitcoin Core validation.cpp:2201-2202 (DisconnectBlock).
  ##   h=91722  hash=00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e
  ##   h=91812  hash=00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f
  ##
  ## Duplicated here (not imported from validation.nim) to avoid a circular
  ## dependency: chainstate <- validation <- chainstate.
  const bip30Unspend1Hash = block:
    var h: array[32, byte]
    let hex = "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e"
    for i in 0..31:
      let hi = hex[i*2]; let lo = hex[i*2+1]
      let hiV = (if hi >= '0' and hi <= '9': ord(hi)-ord('0') elif hi >= 'a' and hi <= 'f': ord(hi)-ord('a')+10 else: ord(hi)-ord('A')+10)
      let loV = (if lo >= '0' and lo <= '9': ord(lo)-ord('0') elif lo >= 'a' and lo <= 'f': ord(lo)-ord('a')+10 else: ord(lo)-ord('A')+10)
      h[31 - i] = byte(hiV * 16 + loV)
    h
  const bip30Unspend2Hash = block:
    var h: array[32, byte]
    let hex = "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f"
    for i in 0..31:
      let hi = hex[i*2]; let lo = hex[i*2+1]
      let hiV = (if hi >= '0' and hi <= '9': ord(hi)-ord('0') elif hi >= 'a' and hi <= 'f': ord(hi)-ord('a')+10 else: ord(hi)-ord('A')+10)
      let loV = (if lo >= '0' and lo <= '9': ord(lo)-ord('0') elif lo >= 'a' and lo <= 'f': ord(lo)-ord('a')+10 else: ord(lo)-ord('A')+10)
      h[31 - i] = byte(hiV * 16 + loV)
    h
  (height == 91722'i32 and array[32, byte](blockHash) == bip30Unspend1Hash) or
  (height == 91812'i32 and array[32, byte](blockHash) == bip30Unspend2Hash)

type
  DisconnectResult* = enum
    ## Tri-valued outcome of a view-level block disconnect, mirroring Bitcoin
    ## Core's `DisconnectResult` (validation.h). OK = clean rewind; UNCLEAN =
    ## the rewind succeeded but a non-fatal inconsistency was observed (an
    ## absent/mismatched created output, or an overwrite while restoring a
    ## spent input) — Core continues and only flags it; FAILED = a fatal,
    ## irrecoverable inconsistency (undo/body tx-count or vin-count mismatch,
    ## or missing-metadata with no recoverable sibling) where the disconnect
    ## cannot proceed.
    drOk, drUnclean, drFailed

proc disconnectBlockIntoView*(
    blk: Block,
    height: int32,
    blockHash: BlockHash,
    undo: UndoData,
    viewGet: proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].},
    viewSet: proc(op: OutPoint, entry: Option[UtxoEntry]) {.gcsafe, raises: [].}
  ): DisconnectResult {.gcsafe, raises: [].} =
  ## Disconnect `blk` against an abstract UTXO view, restoring the fork-point
  ## coin set. This is the canonical coin-level rewind semantics extracted from
  ## the production `disconnectBlock` so that BOTH the on-disk reorg path AND
  ## the read-only `verifychain` sandbox replay the SAME machinery — there is
  ## no separate verifychain-only undo/disconnect copy.
  ##
  ## `viewGet`/`viewSet` abstract the coin store: the production reorg path
  ## could back them with the RocksDB batch + cache; `verifychain` backs them
  ## with an in-memory overlay layered over the live coins view (NEVER mutating
  ## live chainstate). `undo` is the already-converted `UndoData` (the SAME
  ## per-tx, per-vin aligned conversion the reorg path feeds to
  ## `disconnectBlock(cs, blk, height, undo)`), so the undo decoding/alignment
  ## lives in exactly one place too.
  ##
  ## Byte-for-byte Core parity (validation.cpp:2179-2248, DisconnectBlock):
  ##  - transactions are unwound in REVERSE order (i = vtx.size()-1 .. 0). This
  ##    is what makes intra-block spends correct: a later tx restores (via its
  ##    undo) the very output an earlier tx in the same block created, BEFORE
  ##    the earlier tx tries to remove it. The old verifychain copy walked
  ##    FORWARD and treated the (legitimately) absent intermediate output as a
  ##    fatal error — the live-mainnet L3 false (real blocks carry chained /
  ##    CPFP spends; coinbase-only regtest never exercised this).
  ##  - the created-output SpendCoin check (absent OR 4-field mismatch) is
  ##    NON-FATAL: it sets the result to UNCLEAN and CONTINUES, exactly as Core
  ##    sets `fClean = false` (validation.cpp:2218-2222). BIP-30 unspendable
  ##    coinbases (h=91722/91812) are exempt.
  ##  - inputs are restored in reverse vin order (validation.cpp:2233); an
  ##    overwrite of a still-live coin is UNCLEAN, not fatal (ApplyTxInUndo,
  ##    validation.cpp:2153). A tx-count or vin-count mismatch is FAILED
  ##    (validation.cpp:2190-2192, 2229-2231).
  var clean = true
  let fEnforceBip30 = not isBip30UnspendableForDisconnect(height, blockHash)

  # One TxUndo per non-coinbase tx (validation.cpp:2190-2193). The caller built
  # `undo` from the aligned conversion, so spentOutputs cover exactly the
  # non-coinbase inputs; we re-key them per-(tx,vin) below to honour reverse
  # restore order.
  if undo.spentOutputs.len != 0:
    # Count expected non-coinbase inputs for a defensive vin-count gate.
    var expectedInputs = 0
    for i in 1 ..< blk.txs.len:
      expectedInputs += blk.txs[i].inputs.len
    if undo.spentOutputs.len != expectedInputs:
      return drFailed  # block and undo data inconsistent (vin total mismatch)

  # Index the converted undo by outpoint for O(1) restore lookups (the
  # conversion preserved per-vin entries keyed by tx.inputs[j].prevOut).
  var undoByOp = initTable[OutPoint, UtxoEntry]()
  for (op, entry) in undo.spentOutputs:
    undoByOp[op] = entry

  # undo transactions in reverse order (validation.cpp:2205)
  for i in countdown(blk.txs.len - 1, 0):
    let tx = blk.txs[i]
    let txId = tx.txid()
    let isCoinbase = (i == 0)
    let isBip30Exception = isCoinbase and not fEnforceBip30

    # Check that all created outputs are available and match exactly; remove
    # them. SpendCoin parity (validation.cpp:2213-2224).
    for o in 0 ..< tx.outputs.len:
      if isUnspendable(tx.outputs[o].scriptPubKey):
        continue  # never stored on connect (validation.cpp:2214)
      let outp = OutPoint(txid: txId, vout: uint32(o))
      let cur = viewGet(outp)
      let isSpent = cur.isSome
      if not isSpent or
         cur.get().output.value != tx.outputs[o].value or
         cur.get().output.scriptPubKey != tx.outputs[o].scriptPubKey or
         cur.get().height != height or
         cur.get().isCoinbase != isCoinbase:
        if not isBip30Exception:
          clean = false  # transaction output mismatch (NON-FATAL, val:2218-2222)
      # Remove the created output from the view regardless (Core SpendCoin
      # erases the coin; a missing coin is a no-op).
      viewSet(outp, none(UtxoEntry))

    # restore inputs (validation.cpp:2226-2241), non-coinbase only
    if i > 0:
      # reverse vin order (validation.cpp:2233: for j = vin.size(); j > 0; --j)
      for jj in countdown(tx.inputs.len - 1, 0):
        let outp = tx.inputs[jj].prevOut
        if not undoByOp.hasKey(outp):
          # Undo data missing this input's prevout — block/undo inconsistent.
          return drFailed
        let restoreEntry =
          try: undoByOp[outp]
          except KeyError: return drFailed
        # ApplyTxInUndo HaveCoin overwrite check (validation.cpp:2153): an
        # already-live coin being restored is UNCLEAN, not fatal.
        if viewGet(outp).isSome:
          clean = false
        viewSet(outp, some(restoreEntry))

  if clean: drOk else: drUnclean

proc blockUndoToUndoData*(blk: Block, blockUndo: BlockUndo): ChainStateResult[UndoData] =
  ## Convert a decoded `BlockUndo` (one TxUndo per non-coinbase tx, prevOutputs
  ## in forward vin order) into the per-(tx,vin)-aligned `UndoData` the
  ## disconnect machinery consumes. Extracted so the on-disk reorg path and the
  ## read-only verifychain replay share ONE undo-alignment + consistency-gate
  ## implementation (no parallel copy that can drift).
  ##
  ## Gates mirror Bitcoin Core DisconnectBlock (validation.cpp:2190-2193 block/
  ## undo tx-count; 2229-2232 per-tx vin count). The tx-count gate is
  ## UNCONDITIONAL so a coinbase-only block carrying a stray txUndo is caught.
  if blockUndo.txUndo.len + 1 != blk.txs.len:
    return err(UndoData, "DisconnectBlock: block/undo tx count mismatch: block has " &
               $blk.txs.len & " txs but undo has " & $blockUndo.txUndo.len &
               " entries (expected " & $(blk.txs.len - 1) & ")")
  var undo = UndoData()
  for txIdx in 1 ..< blk.txs.len:  # Skip coinbase
    let tx = blk.txs[txIdx]
    let txUndo = blockUndo.txUndo[txIdx - 1]
    if txUndo.prevOutputs.len != tx.inputs.len:
      return err(UndoData, "DisconnectBlock: tx " & $txIdx &
                 " vin count (" & $tx.inputs.len &
                 ") != undo prevout count (" & $txUndo.prevOutputs.len & ")")
    for i, spent in txUndo.prevOutputs:
      let outpoint = tx.inputs[i].prevOut
      let entry = UtxoEntry(
        output: spent.output,
        height: spent.height,
        isCoinbase: spent.isCoinbase)
      undo.spentOutputs.add((outpoint, entry))
  ok(undo)

proc disconnectBlock*(cs: var ChainState, blk: Block, height: int32, undo: UndoData,
                      fClean: ptr bool = nil): ChainStateResult[void] =
  ## Disconnect a block: restore spent outputs, remove created outputs.
  ## Requires undo data to restore spent UTXOs.
  ##
  ## Gates mirroring Bitcoin Core validation.cpp DisconnectBlock:
  ##  Gate 1: Skip IsUnspendable outputs — they were never stored (validation.cpp:2214).
  ##  Gate 2: fEnforceBIP30 — relax output-mismatch for h=91722/91812 coinbases (val:2201-2202).
  ##  Gate 3: Restore inputs in reverse vin order (validation.cpp:2233).
  ##  Gate 4: SetBestBlock unconditionally (validation.cpp:2245).
  ##
  ## `fClean` (optional out-param, default nil → behavior unchanged): when
  ## non-nil, this tracks Bitcoin Core's `DISCONNECT_UNCLEAN` signal
  ## (validation.cpp:2185-2244). Core sets `fClean = false` (non-fatal, the
  ## disconnect still proceeds and the function still returns success/ok) on
  ## two conditions, both of which nimrod previously collapsed silently into
  ## "ok" because the writer is purely key-driven:
  ##   (a) SpendCoin output-side identity mismatch (validation.cpp:2218-2226):
  ##       the coin being removed for a created output is absent, or does not
  ##       match the block's output by the 4-field coin identity
  ##       (value + scriptPubKey + height + isCoinbase). BIP-30-unspendable
  ##       coinbases (h=91722/91812 with the matching hash) are EXEMPT.
  ##   (b) ApplyTxInUndo HaveCoin overwrite (validation.cpp:2153): the spent
  ##       input being restored is already present (unspent) in the view, so
  ##       the restore overwrites a live coin.
  ## This makes the real DisconnectBlock surface the same tri-valued
  ## ok/unclean distinction Core's caller (DisconnectTip) observes, without
  ## altering the default (nil) call path used everywhere in production.

  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  # Gate 2: BIP-30 unspendable exception for the two historical duplicate-coinbase
  # blocks (h=91722, h=91812).  Their coinbase outputs were overwritten by later
  # duplicates, so the SpendCoin check would fail; suppress it here.
  # Reference: validation.cpp:2201-2202, 2209-2221.
  let fEnforceBip30 = not isBip30UnspendableForDisconnect(height, blockHash)

  # Gate 6: after AbortNode nothing changes the active chain.
  if isFatal():
    return err(fatalRefusal())

  # Write-before-forget: the cache, work and tip below are mutated while the
  # batch is staged; any exit before the commit (a missing-metadata return, a
  # raise from a coin read, a write that fails twice) restores this snapshot.
  # Disconnects are rare (invalidateblock, rewind) and the non-IBD cache is
  # bounded (DefaultMaxCacheSize), so the copy is cheap.
  let savedCache = cs.utxoCache
  let savedCacheSize = cs.cacheSize
  let savedTotalWork = cs.totalWork
  let savedBestHash = cs.bestBlockHash
  let savedBestHeight = cs.bestHeight
  let savedIbdByHash = cs.db.ibdIndexByHash
  let savedIbdByHeight = cs.db.ibdIndexByHeight
  var committed = false
  defer:
    if not committed:
      cs.utxoCache = savedCache
      cs.cacheSize = savedCacheSize
      cs.totalWork = savedTotalWork
      cs.bestBlockHash = savedBestHash
      cs.bestHeight = savedBestHeight
      cs.db.bestBlockHash = savedBestHash
      cs.db.bestHeight = savedBestHeight
      cs.db.ibdIndexByHash = savedIbdByHash
      cs.db.ibdIndexByHeight = savedIbdByHeight

  let batch = cs.db.db.newWriteBatch()
  defer: batch.destroy()

  # Process transactions in reverse order (validation.cpp:2205)
  for txIdx in countdown(blk.txs.len - 1, 0):
    let tx = blk.txs[txIdx]
    let txId = tx.txid()
    let isCoinbase = (txIdx == 0)
    # is_bip30_exception: coinbase of an unspendable block — mismatch is tolerated.
    let isBip30Exception = isCoinbase and not fEnforceBip30

    # Gate 1: Remove created outputs, skipping IsUnspendable ones.
    # Unspendable outputs (OP_RETURN or >MAX_SCRIPT_SIZE) were never written to
    # the UTXO set on connect, so deleting them here is a harmless no-op on RocksDB,
    # but skipping them is the correct behavior matching Core (validation.cpp:2214).
    for voutIdx in 0 ..< tx.outputs.len:
      if isUnspendable(tx.outputs[voutIdx].scriptPubKey):
        continue  # Gate 1: never stored, never remove
      let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
      let key = utxoKey(array[32, byte](txId), uint32(voutIdx))
      # Gate 2: For the BIP-30 unspendable coinbases, the UTXO was overwritten;
      # skip the delete to avoid an inconsistency marker (equivalent to Core's
      # fClean=false path that still proceeds).
      if not isBip30Exception:
        # DISCONNECT_UNCLEAN (a): Core SpendCoin output-identity check
        # (validation.cpp:2218-2226). When fClean tracking is requested, verify
        # the coin we are about to remove is present AND matches the block's
        # output by the 4-field coin identity (value + scriptPubKey + height +
        # isCoinbase). Absent or mismatched => non-fatal unclean. The delete
        # still proceeds (key-driven), matching Core.
        if fClean != nil:
          let present = cs.getUtxo(outpoint)
          if present.isNone:
            fClean[] = false
          else:
            let cur = present.get()
            if cur.output.value != tx.outputs[voutIdx].value or
               cur.output.scriptPubKey != tx.outputs[voutIdx].scriptPubKey or
               cur.height != height or cur.isCoinbase != isCoinbase:
              fClean[] = false
        batch.delete(cfUtxo, key)
        cs.deleteUtxoCache(outpoint)

    # Remove tx index entry
    batch.delete(cfTxIndex, txIndexKey(array[32, byte](txId)))

  # Restore spent outputs from undo data — mirrors `ApplyTxInUndo`
  # (validation.cpp:2149-2175).
  #
  # Gate 3: Core restores inputs in reverse vin order within each tx
  # (validation.cpp:2233: for j = vin.size(); j > 0; --j).  The UndoData
  # flat list is already ordered per-tx forward, so we restore per-outpoint
  # by key — order is irrelevant for KV correctness.
  #
  # Gate 5 (ApplyTxInUndo: HaveCoin overwrite check, val:2153):
  #   If the outpoint we're about to restore is already in the UTXO set
  #   (alive), the restore is an "overwrite" — Core sets fClean=false but
  #   still proceeds (it's a non-fatal inconsistency).  We don't track an
  #   fClean flag, but we MUST still proceed with the put — the in-memory
  #   batch.put will overwrite the existing entry, matching Core's
  #   `view.AddCoin(out, std::move(undo), !fClean)` with possible_overwrite=true.
  #
  # Gate 6 (ApplyTxInUndo: missing-metadata sibling recovery, val:2155-2166):
  #   In legacy undo records, only the LAST spend of a transaction's outputs
  #   carried height/coinbase metadata.  When restoring an earlier-spent
  #   sibling, undo.nHeight == 0 and we recover the metadata from any other
  #   unspent output of the same tx (AccessByTxid).  Newer undo records
  #   always carry per-output metadata so this path is dormant on
  #   chains synced with modern code, but is required for correctness on
  #   legacy datadirs and crash-recovery from old undo files.
  # Intra-block chains: an input whose prevout was CREATED by an earlier tx of
  # this same block is in the undo (with this block's height) but did not exist
  # before the block. Core's per-tx reverse unwind restores it and then removes
  # it again when it reaches the creating tx (validation.cpp:2205-2240), so the
  # net effect is "absent". Restoring it after the whole-block output removal
  # above would resurrect a coin that never existed at the parent.
  var blockTxids = initHashSet[TxId]()
  for t in blk.txs: blockTxids.incl(t.txid())
  for (outpoint, entry) in undo.spentOutputs:
    if outpoint.txid in blockTxids:
      continue
    var restoreEntry = entry

    # DISCONNECT_UNCLEAN (b): ApplyTxInUndo HaveCoin overwrite check
    # (validation.cpp:2153). If the outpoint we are about to restore is already
    # present (unspent) in the view, the restore overwrites a live coin —
    # Core's `view.AddCoin(out, std::move(undo), !fClean)` with fClean=false.
    # Non-fatal: the put below proceeds and still overwrites.
    if fClean != nil:
      if cs.getUtxo(outpoint).isSome:
        fClean[] = false

    # Gate 6: missing-metadata sibling recovery.
    if restoreEntry.height == 0 and not restoreEntry.isCoinbase:
      # Look up any other output of the same tx that is still unspent and
      # copy its (height, isCoinbase) metadata into this restore entry.
      # Walk vout indices forward as Core does (AccessByTxid in coins.cpp).
      var foundMeta = false
      const MaxOutputsToProbe = 65535  # MAX_OUTPUTS_PER_BLOCK bound
      var probeVout: uint32 = 0
      while probeVout < uint32(MaxOutputsToProbe):
        if probeVout == outpoint.vout:
          inc probeVout
          continue
        let probeOp = OutPoint(txid: outpoint.txid, vout: probeVout)
        let alt = cs.getUtxo(probeOp)
        if alt.isSome:
          restoreEntry.height = alt.get().height
          restoreEntry.isCoinbase = alt.get().isCoinbase
          foundMeta = true
          break
        # If we've passed the rough limit and found nothing, stop.
        # Real coinbases are at vout=0; spends rarely exceed a few hundred outputs.
        if probeVout > 2000'u32 and not foundMeta:
          break
        inc probeVout
      if not foundMeta:
        # No sibling found — Core returns DISCONNECT_FAILED here
        # (validation.cpp:2164).  This indicates corrupted/orphan undo data.
        return err("DisconnectBlock: missing metadata for outpoint " &
                   $outpoint & " and no unspent sibling found in same tx " &
                   "(legacy undo record corruption)")

    let key = utxoKey(array[32, byte](outpoint.txid), outpoint.vout)
    batch.put(cfUtxo, key, serializeUtxoEntry(restoreEntry))
    cs.putUtxoCache(outpoint, restoreEntry)

  # Remove undo data for this block
  batch.delete(cfMeta, undoKey(blockHash))

  # Remove block index height mapping
  batch.delete(cfBlockIndex, blockIndexKey(height))

  # Keep the IBD unflushed shadow consistent: if this block is still in the
  # unflushed window (rare — disconnect during IBD is not a normal path, but
  # defense-in-depth), drop it so the contextual checks never see a block
  # that has been disconnected. The hash row is left as an orphan index
  # entry, mirroring Core which retains the CBlockIndex on disconnect.
  if cs.db.ibdIndexByHeight.getOrDefault(height, BlockHash(default(array[32, byte]))) == blockHash:
    cs.db.ibdIndexByHeight.del(height)
  cs.db.ibdIndexByHash.del(blockHash)

  # Subtract work (reverse the work addition)
  let blockWork = calculateBlockWork(blk.header.bits)
  var newTotalWork = cs.totalWork
  # Subtract: newTotal = total - blockWork
  var borrow: int32 = 0
  for i in 0 ..< 32:
    let diff = int32(newTotalWork[i]) - int32(blockWork[i]) - borrow
    if diff < 0:
      newTotalWork[i] = byte((diff + 256) and 0xff)
      borrow = 1
    else:
      newTotalWork[i] = byte(diff)
      borrow = 0
  cs.totalWork = newTotalWork

  # Gate 4: SetBestBlock unconditionally — Core always calls
  # view.SetBestBlock(pindex->pprev->GetBlockHash()) (validation.cpp:2245).
  # The old guard `if newBestHeight >= 0` was wrong: it skipped the update
  # when disconnecting block 0 (which should not happen in practice but is
  # still incorrect semantics).  We always update.
  let newBestHeight = height - 1
  batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](blk.header.prevBlock)))
  var w = BinaryWriter()
  w.writeInt32LE(newBestHeight)
  batch.put(cfMeta, metaKey("height"), w.data)
  batch.put(cfMeta, metaKey("totalwork"), @(cs.totalWork))

  cs.bestBlockHash = blk.header.prevBlock
  cs.bestHeight = newBestHeight
  cs.db.bestBlockHash = blk.header.prevBlock
  cs.db.bestHeight = newBestHeight

  let rawDb = cs.db.db
  if not retryOnceOrAbort("disconnectBlock chainstate write",
                          proc() {.gcsafe.} = rawDb.write(batch)):
    return err(fatalErrorToken & ": chainstate write failed disconnecting " &
               $blockHash & " (" & fatalMessage() & ")")
  committed = true

  # Core DisconnectTip -> disconnectpool->AddTransactionsFromBlock. The
  # caller (invalidateBlock) runs the mempool update after each disconnect.
  if cs.mempoolDisconnectHook != nil:
    cs.mempoolDisconnectHook(blk)

  # Fire the disconnect hook (BIP-157 filter-index rollback).  Runs AFTER
  # the chainstate batch commits so the filter index never observes a
  # state the chainstate has not yet committed.  Best-effort: the
  # disconnect has happened, so a hook raise is logged, not returned.
  try:
    if cs.disconnectHook != nil:
      cs.disconnectHook(blockHash, blk.header.prevBlock, height)
  except Exception as e:
    warn "disconnect hook failed (block stays disconnected)", error = e.msg

  ok()

proc disconnectBlock*(cs: var ChainState, blk: Block): ChainStateResult[void] =
  ## Disconnect a block by reading undo data from flat files
  ## This is the preferred method for disconnection as it reads from rev*.dat

  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  # Get block index to find undo position
  let idxOpt = cs.db.getBlockIndex(blockHash)
  if idxOpt.isNone:
    return err("block index not found for " & $blockHash)

  let idx = idxOpt.get()
  let height = idx.height

  # Try to read undo from flat files first
  if not idx.undoPos.isNull:
    let (blockUndo, ok) = cs.undoMgr.readBlockUndo(idx.undoPos, blk.header.prevBlock, cs.params)
    if ok:
      # Convert BlockUndo -> per-(tx,vin)-aligned UndoData via the SHARED helper
      # (block/undo tx-count + per-tx vin-count gates, validation.cpp:2190-2193,
      # 2229-2232). verifychain replays the same conversion.
      let undoRes = blockUndoToUndoData(blk, blockUndo)
      if not undoRes.isOk:
        return err(undoRes.error)
      return cs.disconnectBlock(blk, height, undoRes.value)

  # Fall back to RocksDB undo data
  let undoOpt = cs.db.getUndoData(blockHash)
  if undoOpt.isNone:
    return err("undo data not found for " & $blockHash)

  cs.disconnectBlock(blk, height, undoOpt.get())

# Handle a reorg

const
  ## Maximum reorg depth that nimrod will attempt to apply atomically.
  ## Implementation-specific memory-safety bound: the entire reorg is staged
  ## into ONE RocksDB WriteBatch, so an unbounded depth would exhaust memory
  ## or block the writer thread for seconds. Bitcoin Core has NO reorg-depth
  ## cap — it follows the most-work chain bounded only by prune/undo
  ## retention. 288 = Core's MIN_BLOCKS_TO_KEEP (the pruned-node floor),
  ## chosen so this limit aligns with Core's minimum undo-data retention
  ## rather than being an arbitrary divergence from consensus behavior.
  MAX_REORG_DEPTH* = 288

proc handleReorg*(cs: var ChainState, forkPoint: BlockHash, newChain: seq[Block],
                  disconnectedTxs: var seq[Transaction]): ChainStateResult[void] =
  ## Handle a chain reorganization atomically.
  ##
  ## Pattern D (single-batch disconnect+reconnect): every UTXO mutation,
  ## block-index update, undo deletion, txindex revert, txindex (re)insert,
  ## bestblock/height/totalwork pointer update, and block-body store for
  ## the entire N-block disconnect + M-block connect runs inside ONE
  ## RocksDB WriteBatch. The batch is committed exactly once at the end
  ## via `cs.db.db.write(batch)`.
  ##
  ## Crash semantics: a crash at any point before `db.write` returns
  ## leaves the on-disk chainstate fully on the OLD (pre-reorg) chain —
  ## RocksDB guarantees the WriteBatch either fully applies or not at
  ## all. A crash AFTER `db.write` returns leaves the on-disk chainstate
  ## fully on the NEW chain. There is no partial-reorg disk state.
  ##
  ## In-memory state (bestBlockHash / bestHeight / totalWork / utxoCache)
  ## is mutated tentatively as each block is staged onto the batch. On
  ## any error before commit, the snapshot taken at entry is restored —
  ## no torn state escapes this proc.
  ##
  ## Disconnect depth is capped at MAX_REORG_DEPTH (288) to bound the
  ## batch size and protect the writer thread.
  ##
  ## forkPoint: the last common ancestor block hash
  ## newChain: blocks to connect, in order from forkPoint+1 to new tip
  ##
  ## disconnectedTxs (out): every non-coinbase transaction found in the
  ## disconnected blocks, in the order Core uses for `MaybeUpdateMempoolForReorg`
  ## (oldest-first per block, fork+1 → old tip).  Caller is responsible for
  ## re-feeding these to the mempool via `mempool.blockDisconnected`.
  ## Mirrors camlcoin `lib/sync.ml:2295-2363` (`disconnected_txs` ref) and
  ## bitcoin-core `validation.cpp::DisconnectTip` →
  ## `disconnectpool.addForBlock` → `MaybeUpdateMempoolForReorg`
  ## (Pattern B closure for nimrod, see
  ## CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md).
  ## Pattern D closure: see
  ## CORE-PARITY-AUDIT/_post-reorg-consistency-fleet-result-2026-05-05.md.

  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  disconnectedTxs.setLen(0)
  cs.lastRejectedBlock = BlockHash(default(array[32, byte]))

  # Gate 6: after AbortNode nothing changes the active chain.
  if isFatal():
    return err(fatalRefusal())

  # Guard against re-entrant or nested reorg attempts. The single shared
  # WriteBatch + reorgDeletedUtxos override only handles one reorg at a time.
  if cs.reorgDeletedUtxos != nil:
    return err("handleReorg called while another reorg is already in progress")

  # First, walk back from current tip to fork point, collecting blocks
  # and undo data we'll need. This pass does NOT mutate any state.
  var currentHash = cs.bestBlockHash
  var currentHeight = cs.bestHeight
  var disconnectedBlocks: seq[(Block, UndoData, int32)] = @[]

  while currentHash != forkPoint and currentHeight >= 0:
    # Reorg-depth cap — PRUNED nodes only. Bitcoin Core has NO reorg-depth
    # limit: ActivateBestChainStep walks back to the fork point unbounded
    # and follows the most-work valid chain to any depth. Core's
    # MIN_BLOCKS_TO_KEEP (288) is a PRUNING floor (the minimum undo-data a
    # pruned node retains), not a consensus reorg bound. On an archive node
    # (pruning off = default) every block's undo data is present, so
    # enforcing the cap would GRATUITOUSLY refuse a higher-work valid chain
    # and strand the node on the lower-work minority chain — a Class-A
    # consensus split. We therefore apply the cap ONLY when pruning is
    # enabled; there a reorg deeper than the retained undo window cannot
    # complete anyway and the missing-undo check below (`undoOpt.isNone`)
    # produces the controlled abort that mirrors Core's FatalError on
    # missing undo. Archive nodes reorg to any depth, exactly like Core.
    if cs.pruningEnabled and disconnectedBlocks.len >= MAX_REORG_DEPTH:
      return err("reorg depth exceeds MAX_REORG_DEPTH=" & $MAX_REORG_DEPTH &
                 " while pruning (retained undo window exhausted, current tip " &
                 $cs.bestBlockHash & " forkPoint " & $forkPoint & ")")

    # Get the block to disconnect
    let blkOpt = cs.db.getBlock(currentHash)
    if blkOpt.isNone:
      return err("cannot find block to disconnect: " & $currentHash)

    let blk = blkOpt.get()

    # Get undo data
    let undoOpt = cs.db.getUndoData(currentHash)
    if undoOpt.isNone:
      return err("missing undo data for block: " & $currentHash)

    disconnectedBlocks.add((blk, undoOpt.get(), currentHeight))

    # Move to previous block
    currentHash = blk.header.prevBlock
    dec currentHeight

  if currentHash != forkPoint:
    return err("failed to reach fork point: walked back to height " &
               $currentHeight & " hash " & $currentHash)

  # ---- Snapshot in-memory state for rollback on staging error ----
  let savedBestHash = cs.bestBlockHash
  let savedBestHeight = cs.bestHeight
  let savedTotalWork = cs.totalWork
  # Table assignment in Nim copies the table contents, giving us an
  # independent snapshot we can restore on error.
  let savedCache = cs.utxoCache
  let savedCacheSize = cs.cacheSize

  # ---- Open the single WriteBatch for the entire reorg ----
  let batch = cs.db.db.newWriteBatch()
  defer: batch.destroy()

  # Tentative-delete tracking so getUtxo() doesn't fall through to RocksDB
  # and return UTXOs that the in-flight batch has marked for deletion.
  cs.reorgDeletedUtxos = newTable[string, bool]()

  template rollbackInMemory() =
    cs.bestBlockHash = savedBestHash
    cs.bestHeight = savedBestHeight
    cs.totalWork = savedTotalWork
    cs.utxoCache = savedCache
    cs.cacheSize = savedCacheSize
    cs.db.bestBlockHash = savedBestHash
    cs.db.bestHeight = savedBestHeight
    cs.reorgDeletedUtxos = nil
    disconnectedTxs.setLen(0)

  # An EXCEPTION while staging (a UTXO / undo read that raises — e.g. a corrupt
  # coin record in generateUndoData or the input-spend loop below) used to
  # escape with the in-memory tip rolled back to the fork point, the cache
  # half-mutated and reorgDeletedUtxos left non-nil (every later reorg then
  # failed "another reorg is already in progress"). Restore the snapshot on
  # any exit before the commit; the exception still propagates, and
  # acceptSideBranchBlock reports it as a local (non-verdict) failure.
  var committed = false
  defer:
    if not committed:
      rollbackInMemory()

  # ---- Stage all disconnects onto the shared batch ----
  # Capture per-disconnect hash/prevHash/height tuples so the index
  # disconnect hook (BIP-157 filter-index rollback) can fire AFTER the
  # single batch commits.  Order is tip→fork (the natural disconnect
  # order); the hook receives them in the same order so the filter
  # index unwinds prevFilterHeader symmetrically.
  var disconnectedForHook: seq[(BlockHash, BlockHash, int32)] = @[]
  var height = cs.bestHeight
  for (blk, undo, blkHeight) in disconnectedBlocks:
    if blkHeight != height:
      rollbackInMemory()
      return err("internal: disconnect height mismatch (expected " &
                 $height & ", got " & $blkHeight & ")")

    # Collect non-coinbase txs for caller-side mempool refill (Pattern B).
    for txIdx, tx in blk.txs:
      if txIdx > 0:
        disconnectedTxs.add(tx)

    let headerBytes = serialize(blk.header)
    let blockHash = BlockHash(doubleSha256(headerBytes))
    disconnectedForHook.add((blockHash, blk.header.prevBlock, blkHeight))

    # Process transactions in reverse: remove created outputs, drop tx index.
    # Gate: skip IsUnspendable outputs — they were never added to the UTXO set
    # (validation.cpp:2214) so attempting to delete them is a no-op that also
    # pollutes the reorgDeletedUtxos tracking set.
    for txIdx in countdown(blk.txs.len - 1, 0):
      let tx = blk.txs[txIdx]
      let txId = tx.txid()
      for voutIdx in 0 ..< tx.outputs.len:
        if isUnspendable(tx.outputs[voutIdx].scriptPubKey):
          continue  # never stored, never remove (validation.cpp:2214)
        let key = utxoKey(array[32, byte](txId), uint32(voutIdx))
        batch.delete(cfUtxo, key)
        let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
        cs.deleteUtxoCache(outpoint)
        # Mark as tentatively deleted so a later in-batch read doesn't
        # surface this UTXO from RocksDB.
        cs.reorgDeletedUtxos[][outpointKey(outpoint)] = true
      batch.delete(cfTxIndex, txIndexKey(array[32, byte](txId)))

    # Restore spent outputs from undo data, skipping intra-block-created
    # prevouts (created and spent inside this block: absent at the parent,
    # Core validation.cpp:2205-2240 per-tx unwind order).
    var blockTxids = initHashSet[TxId]()
    for t in blk.txs: blockTxids.incl(t.txid())
    for (outpoint, entry) in undo.spentOutputs:
      if outpoint.txid in blockTxids:
        continue
      let key = utxoKey(array[32, byte](outpoint.txid), outpoint.vout)
      batch.put(cfUtxo, key, serializeUtxoEntry(entry))
      cs.putUtxoCache(outpoint, entry)
      # If we previously marked this outpoint for tentative delete in an
      # earlier disconnect (unlikely in a clean reorg, but possible if
      # an old-chain block both spent and re-created the same outpoint),
      # the put here supersedes that delete — clear the tentative flag.
      cs.reorgDeletedUtxos[].del(outpointKey(outpoint))

    # Drop legacy RocksDB undo data for this block.
    batch.delete(cfMeta, undoKey(blockHash))

    # Remove block index height mapping (the height slot will be reclaimed
    # by the new chain's connect step).
    batch.delete(cfBlockIndex, blockIndexKey(blkHeight))

    # Subtract this block's work from the running total. Mirrors the
    # arithmetic in the legacy disconnectBlock proc.
    let blockWork = calculateBlockWork(blk.header.bits)
    var newTotalWork = cs.totalWork
    var borrow: int32 = 0
    for i in 0 ..< 32:
      let diff = int32(newTotalWork[i]) - int32(blockWork[i]) - borrow
      if diff < 0:
        newTotalWork[i] = byte((diff + 256) and 0xff)
        borrow = 1
      else:
        newTotalWork[i] = byte(diff)
        borrow = 0
    cs.totalWork = newTotalWork

    # Tentatively roll the tip pointer back one slot.
    cs.bestBlockHash = blk.header.prevBlock
    cs.bestHeight = blkHeight - 1
    cs.db.bestBlockHash = blk.header.prevBlock
    cs.db.bestHeight = blkHeight - 1

    dec height

  if cs.bestBlockHash != forkPoint:
    rollbackInMemory()
    return err("failed to reach fork point after staging disconnects")

  # ---- Stage all connects onto the same batch ----
  var newHeight = cs.bestHeight + 1
  for blk in newChain:
    let headerBytes = serialize(blk.header)
    let blockHash = BlockHash(doubleSha256(headerBytes))
    # Every error returned from here on names THIS block (Core ConnectTip ->
    # InvalidBlockFound(pindexNew)); see ChainState.lastRejectedBlock.
    cs.lastRejectedBlock = blockHash

    # Generate undo data BEFORE mutating UTXO state.
    let undo = cs.generateUndoData(blk)
    let blockUndo = cs.generateBlockUndo(blk)

    # ---- Script verification on the promoted side-branch block ----
    # Bitcoin Core re-runs full per-input script verification on EVERY block
    # connected during a reorg (ConnectTip -> ConnectBlock, validation.cpp),
    # using the UTXO view rebuilt to the fork point plus the already-connected
    # earlier side-branch blocks. nimrod's main-chain path runs the same check
    # via acceptBlock -> verifyScripts; the reorg path previously inlined the
    # UTXO mutation WITHOUT this check, so a higher-work side-branch block with
    # forged signatures could be promoted onto the active chain unverified
    # (chain-split-class false-accept). We close that here by invoking the
    # injected verify hook against the live UTXO view at this exact point:
    #   * all earlier `newChain` blocks have already been staged into
    #     cs.utxoCache + cs.reorgDeletedUtxos (this loop processes them in
    #     order, fork+1 -> tip), and
    #   * THIS block's inputs are not yet spent,
    # which is precisely the view Core's ConnectBlock sees. Intra-block spends
    # within `blk` are resolved by verifyScripts' own intra-block UTXO tracking,
    # so cs.getUtxo (which honours reorgDeletedUtxos / cache / DB) is the
    # correct source.
    #
    # The skip gate is computed HERE (not in the hook) and mirrors the
    # main-chain assume-valid logic — `acceptBlock` skips verifyScripts when
    # shouldSkipScripts == ssrSkip; the per-input coinbase-maturity bypass
    # below uses the identical computation. Keeping the gate in chainstate.nim
    # (where buildAssumeValidContext / shouldSkipScripts are already in scope)
    # means we never OVER-flag a block the main path would have skipped, and
    # the hook stays a pure "verify scripts for this block" callback (so
    # server.nim's wiring needs no assume-valid plumbing).
    #
    # ---- ConnectBlock consensus checks (BIP-68 seqlocks + BIP-30) ----
    # Core runs these in ConnectBlock for EVERY connected block, reorg-promoted
    # ones included (ActivateBestChainStep -> ConnectTip -> ConnectBlock; no
    # reorg-specific skip). nimrod's side-branch STORE path deferred them
    # (validateForStorage skipConnectChecks=true), and the reorg loop never
    # re-added them — so a strictly-heavier branch carrying a v2 tx with an
    # UNMET BIP-68 relative timelock (Core: "bad-txns-nonfinal") or a BIP-30 dup
    # coinbase ("bad-txns-BIP30") was promoted here where Core rejects it
    # (nimrod#4, chain-split class). Fired at the SAME point as the script-verify
    # hook and against the SAME live UTXO view (fork-point + already-connected
    # earlier side-branch blocks; THIS block not yet applied), but UNCONDITIONALLY
    # — assume-valid gates only script verification, never BIP-68/BIP-30. Run
    # BEFORE the script hook so a multi-fault block's reject token matches Core's
    # precedence (seqlock/BIP-30 return before the script-check queue is waited on).
    # On failure the reorg aborts: rollbackInMemory() restores the pre-reorg state,
    # the WriteBatch is never committed, and the original tip is left intact.
    if cs.reorgConnectChecksHook != nil:
      let connectRes = cs.reorgConnectChecksHook(blk, newHeight)
      if not connectRes.ok:
        rollbackInMemory()
        return err(connectRes.err & ": reorg connect rejected block " &
                   $blockHash & " at height " & $newHeight)

    # On the first script failure the reorg is aborted: rollbackInMemory()
    # restores the pre-reorg in-memory state, the WriteBatch is never
    # committed (defer destroy), and the original tip is left intact.
    if cs.reorgVerifyHook != nil:
      let avCtxV = buildAssumeValidContext(cs, blockHash, newHeight)
      if shouldSkipScripts(avCtxV, cs.params) != ssrSkip:
        let verifyRes = cs.reorgVerifyHook(blk, newHeight)
        if not verifyRes.ok:
          rollbackInMemory()
          # Lead with the canonical BIP-22 script-verify token (verifyRes.err is
          # block-/mandatory-script-verify-flag-failed) so a failed heavier-branch
          # reorg maps to a hard rejection, not "inconclusive" (bip22RejectToken).
          return err(verifyRes.err & ": reorg connect rejected block " &
                     $blockHash & " at height " & $newHeight)

    # Write undo to flat file (rev*.dat). This is durable independent of
    # the RocksDB batch, but committing it early is fine: on a mid-reorg
    # crash, the rev*.dat entries become unreferenced (nothing in the
    # block index points to them) and are inert until reclaimed.
    var undoPos = FlatFilePos(fileNum: -1, pos: -1)
    if blk.txs.len > 1:
      var (pos, ok) = cs.undoMgr.writeBlockUndo(blockUndo, blk.header.prevBlock, cs.params)
      if not ok:
        (pos, ok) = cs.undoMgr.writeBlockUndo(blockUndo, blk.header.prevBlock, cs.params)
      if not ok:
        # Core WriteUndoDataForBlock failure -> FatalError (AbortNode). Not a
        # statement about the block: the reorg is abandoned and the node halts.
        rollbackInMemory()
        cs.lastRejectedBlock = BlockHash(default(array[32, byte]))
        abortNode("failed to write undo data for block " & $blockHash & " (reorg)")
        return err(fatalErrorToken & ": failed to write undo data for block " &
                   $blockHash)
      undoPos = pos

    # Store full block body in flat blk*.dat (idempotent if already stored on side-branch).
    var blkDataPos = FlatFilePos(fileNum: -1, pos: -1)
    if cs.db.blockMgr != nil:
      var posOpt = bstore.storeBlock(cs.db.blockMgr, blk, newHeight, batch)
      if posOpt.isNone:
        posOpt = bstore.storeBlock(cs.db.blockMgr, blk, newHeight, batch)
        if posOpt.isNone:
          rollbackInMemory()
          cs.lastRejectedBlock = BlockHash(default(array[32, byte]))
          abortNode("failed to write block data for block " & $blockHash & " (reorg)")
          return err(fatalErrorToken & ": failed to write block data for block " &
                     $blockHash)
      blkDataPos = FlatFilePos(fileNum: posOpt.get().fileNum, pos: posOpt.get().dataPos)

    # Accumulate this block's transaction fees so the coinbase-value ceiling
    # (bad-cb-amount) can be enforced below, exactly as Bitcoin Core does in
    # ConnectBlock (validation.cpp:2520-2613).  The main-chain extension path
    # enforces this in validateBlock (skipConnectChecks=false); the side-branch
    # store path runs with skipConnectChecks=true, so a reorg-promoted block's
    # coinbase value is otherwise NEVER checked here — a heavier fork whose
    # coinbase claims more than subsidy+fees would inflate the money supply.
    # nFees = sum over non-coinbase txs of (sum(spent input values) -
    # sum(output values)); mirrors CheckTxInputs' per-tx txfee accumulation.
    #
    # The fee is accumulated PER TX, with Core's CheckTxInputs value checks
    # (consensus/tx_verify.cpp:164-211) and ConnectBlock's accumulated-fee
    # MoneyRange check (validation.cpp:2543-2547) applied to each tx before it
    # is counted. An aggregate-only sum let one tx's negative fee be absorbed
    # by the block total: a heavier side branch whose tx spent 1 sat into
    # 1 BTC, with a coinbase paying less than the subsidy, passed the ceiling
    # below and was reorged onto where Core rejects "bad-txns-in-belowout".
    # All sums are int64 and each term is range-checked against MAX_MONEY
    # before it is added, so no accumulator can overflow.
    var blockFees: int64 = 0

    # Process each transaction.
    for txIdx, tx in blk.txs:
      let txId = tx.txid()

      # Spend inputs (skip coinbase).
      if txIdx > 0:
        var txValueIn: int64 = 0
        for input in tx.inputs:
          let utxoOpt = cs.getUtxo(input.prevOut)
          if utxoOpt.isNone:
            rollbackInMemory()
            return err("bad-txns-inputs-missingorspent: missing input during " &
                       "connect at height " & $newHeight & ": " & $input.prevOut.txid)

          let entry = utxoOpt.get()

          # Coinbase maturity check.  Assume-valid only gates script
          # verification, never maturity (consensus/tx_verify.cpp:179).
          if entry.isCoinbase:
            let age = newHeight - entry.height
            if age < int32(cs.params.coinbaseMaturity):
              rollbackInMemory()
              return err("bad-txns-premature-spend-of-coinbase: immature " &
                         "coinbase spend during reorg at height " &
                         $newHeight & ", coinbase height " & $entry.height &
                         ", age " & $age & " < " & $cs.params.coinbaseMaturity)

          # Core CheckTxInputs: each spent coin's value and the running
          # input total must stay in MoneyRange
          # ("bad-txns-inputvalues-outofrange").
          let coinValue = int64(entry.output.value)
          if coinValue < 0 or coinValue > int64(MaxMoney) or
             txValueIn > int64(MaxMoney) - coinValue:
            rollbackInMemory()
            return err("bad-txns-inputvalues-outofrange: input values out " &
                       "of range during reorg at height " & $newHeight &
                       " in tx " & $txId)
          txValueIn += coinValue

          let key = utxoKey(array[32, byte](input.prevOut.txid), input.prevOut.vout)
          batch.delete(cfUtxo, key)
          cs.deleteUtxoCache(input.prevOut)
          cs.reorgDeletedUtxos[][outpointKey(input.prevOut)] = true

        # Sum ALL outputs of this non-coinbase tx (spendable or not — Core's
        # GetValueOut counts every output). CheckBlock at store time already
        # bounds each output and the total by MAX_MONEY; re-checked here so
        # the subtraction below can never wrap.
        var txValueOut: int64 = 0
        for output in tx.outputs:
          let v = int64(output.value)
          if v < 0 or v > int64(MaxMoney) or txValueOut > int64(MaxMoney) - v:
            rollbackInMemory()
            return err("bad-txns-txouttotal-toolarge: output total out of " &
                       "range during reorg at height " & $newHeight &
                       " in tx " & $txId)
          txValueOut += v

        # Core CheckTxInputs: value_in < value_out -> "bad-txns-in-belowout".
        if txValueIn < txValueOut:
          rollbackInMemory()
          return err("bad-txns-in-belowout: value in (" & $txValueIn &
                     ") < value out (" & $txValueOut & ") during reorg at " &
                     "height " & $newHeight & " in tx " & $txId)
        # Core CheckTxInputs: txfee must be in MoneyRange
        # ("bad-txns-fee-outofrange"); unreachable once both sides are in
        # range and in >= out, kept for parity.
        let txFee = txValueIn - txValueOut
        if txFee > int64(MaxMoney):
          rollbackInMemory()
          return err("bad-txns-fee-outofrange: fee out of range during " &
                     "reorg at height " & $newHeight & " in tx " & $txId)
        # Core ConnectBlock: nFees += txfee; !MoneyRange(nFees) ->
        # "bad-txns-accumulated-fee-outofrange".
        if blockFees > int64(MaxMoney) - txFee:
          rollbackInMemory()
          return err("bad-txns-accumulated-fee-outofrange: accumulated fee " &
                     "in the block out of range during reorg at height " &
                     $newHeight)
        blockFees += txFee

      # Create outputs.
      for voutIdx, output in tx.outputs:
        if isUnspendable(output.scriptPubKey):
          continue
        let entry = UtxoEntry(
          output: output,
          height: newHeight,
          isCoinbase: txIdx == 0
        )
        let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
        let key = utxoKey(array[32, byte](txId), uint32(voutIdx))
        batch.put(cfUtxo, key, serializeUtxoEntry(entry))
        cs.putUtxoCache(outpoint, entry)
        # A connect creates a fresh UTXO; clear any earlier tentative-delete.
        cs.reorgDeletedUtxos[].del(outpointKey(outpoint))

      # Index transaction.
      let loc = TxLocation(blockHash: blockHash, txIndex: uint32(txIdx))
      batch.put(cfTxIndex, txIndexKey(array[32, byte](txId)), serializeTxLocation(loc))

    # Coinbase-value ceiling (bad-cb-amount).  Bitcoin Core ConnectBlock
    # (validation.cpp:2610-2613):
    #   blockReward = nFees + GetBlockSubsidy(height)
    #   if (block.vtx[0]->GetValueOut() > blockReward) -> "bad-cb-amount"
    # Enforced here on EVERY reorg-promoted block (this loop is nimrod's
    # ConnectBlock equivalent); without it a heavier side branch could claim a
    # coinbase larger than subsidy+fees and inflate the money supply.
    let subsidy = int64(getBlockSubsidy(int(newHeight), cs.params))
    let blockReward = subsidy + blockFees
    var coinbaseValueOut: int64 = 0
    for output in blk.txs[0].outputs:
      coinbaseValueOut += int64(output.value)
    if coinbaseValueOut > blockReward:
      rollbackInMemory()
      return err("bad-cb-amount: coinbase pays too much during reorg at height " &
                 $newHeight & " (actual=" & $coinbaseValueOut &
                 " vs limit=" & $blockReward & ")")

    # Add this block's work to the running total.
    let blockWork = calculateBlockWork(blk.header.bits)
    addWork(cs.totalWork, blockWork)

    # Block index entry (with undo and flat-file body positions) + height -> hash mapping.
    let idx = BlockIndex(
      hash: blockHash,
      height: newHeight,
      status: bsValidated,
      prevHash: blk.header.prevBlock,
      header: blk.header,
      totalWork: cs.totalWork,
      undoPos: undoPos,
      nTx: int32(blk.txs.len),
      dataPos: blkDataPos
    )
    batch.put(cfBlockIndex, blockKey(array[32, byte](blockHash)), serializeBlockIndex(idx))
    batch.put(cfBlockIndex, blockIndexKey(newHeight), @(array[32, byte](blockHash)))

    # Legacy RocksDB undo (kept for backward compatibility with disconnectBlock paths).
    batch.put(cfMeta, undoKey(blockHash), serializeUndoData(undo))

    # Tentatively advance the tip pointer.
    cs.bestBlockHash = blockHash
    cs.bestHeight = newHeight
    cs.db.bestBlockHash = blockHash
    cs.db.bestHeight = newHeight

    inc newHeight

  # Final tip pointers and totalwork live in cfMeta — write them ONCE,
  # last, after all per-block writes are staged. On commit, RocksDB
  # applies the whole batch atomically.
  batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](cs.bestBlockHash)))
  var w = BinaryWriter()
  w.writeInt32LE(cs.bestHeight)
  batch.put(cfMeta, metaKey("height"), w.data)
  batch.put(cfMeta, metaKey("totalwork"), @(cs.totalWork))

  # ---- Single atomic commit ----
  # Retry once, then AbortNode. On failure the deferred rollbackInMemory()
  # restores the pre-reorg tip/cache/work (nothing was forgotten), and the
  # fatal-error token is local in every classifier: the branch is neither
  # marked nor is its sender punished.
  if cs.db.blockMgr != nil:
    bstore.stageMetaToBatch(cs.db.blockMgr, batch)
  let rawDb = cs.db.db
  if not retryOnceOrAbort("reorg chainstate write",
                          proc() {.gcsafe.} = rawDb.write(batch)):
    bstore.clearStagedAfterCommit(cs.db.blockMgr)
    cs.lastRejectedBlock = BlockHash(default(array[32, byte]))
    return err(fatalErrorToken & ": reorg chainstate write failed (" &
               fatalMessage() & ")")
  committed = true
  bstore.clearStagedAfterCommit(cs.db.blockMgr)

  # Clear the tentative-delete override; from here on getUtxo can read
  # straight from RocksDB and see the post-reorg state.
  cs.reorgDeletedUtxos = nil

  # Fire the disconnect hook for every disconnected block, in tip→fork
  # order (same order they were staged onto the batch).  Used by the
  # BIP-157 BlockFilterIndex to roll back its filter-header chain
  # symmetrically with chainstate.  Mirrors Bitcoin Core's per-block
  # BaseIndex::BlockDisconnected fan-out from validation.cpp::DisconnectTip.
  # Runs AFTER the chainstate batch commits — the index never observes
  # a state the chainstate has not yet committed.
  # Everything below runs after the commit: the reorg HAS happened, so a
  # raise here must not be reported as a failed reorg (the caller would
  # leave its own cursor on the old chain). Hooks are best-effort; the cache
  # flush is retry-once-then-AbortNode.
  try:
    if cs.disconnectHook != nil:
      for (bh, ph, h) in disconnectedForHook:
        cs.disconnectHook(bh, ph, h)
  except Exception as e:
    warn "disconnect hook failed after reorg commit", error = e.msg

  # Flush cache if it grew above threshold during the reorg.
  if cs.shouldFlush():
    let csRef = cs
    discard retryOnceOrAbort("UTXO cache flush (reorg)",
                             proc() {.gcsafe.} =
                               {.cast(gcsafe).}:
                                 var c = csRef
                                 c.flushCache())

  # Mempool (Core ActivateBestChainStep): every disconnected block's txs go
  # to the disconnect pool (tip -> fork), every connected block runs
  # removeForBlock (fork+1 -> new tip), then MaybeUpdateMempoolForReorg once.
  # Under the chain lock, before the tip-changed wake-up below.
  if cs.mempoolDisconnectHook != nil:
    for (dblk, _, _) in disconnectedBlocks:
      cs.mempoolDisconnectHook(dblk)
  if cs.mempoolConnectHook != nil:
    for cblk in newChain:
      cs.mempoolConnectHook(cblk)
  if cs.mempoolUpdateHook != nil:
    cs.mempoolUpdateHook()

  # Wake the wait-family RPCs on this reorg tip advance. A reorg is a tip
  # change (Core KernelNotifications blockTip / WaitTipChanged fires on reorg
  # too); this single atomic commit advanced the tip across BOTH halves
  # (disconnect-to-fork then connect-new-branch), so one fire covers it.
  # Best-effort.
  try:
    if cs.tipChangedHook != nil:
      cs.tipChangedHook()
  except Exception as e:
    warn "tip-changed hook failed after reorg commit", error = e.msg
  # Credit wallets for every promoted block (Core BlockConnected per ConnectTip).
  # Heights run fork+1 .. new tip; newChain is oldest-first.
  if cs.connectHook != nil and newChain.len > 0:
    var h = cs.bestHeight - int32(newChain.len) + 1
    for blk in newChain:
      try:
        cs.connectHook(blk, h)
      except Exception as e:
        warn "connect hook failed after reorg commit", height = h, error = e.msg
      inc h

  ok()

proc handleReorg*(cs: var ChainState, forkPoint: BlockHash,
                  newChain: seq[Block]): ChainStateResult[void] =
  ## Backwards-compatible thin wrapper that drops the disconnected-tx list.
  ## New code paths that need mempool refill on reorg should call the
  ## three-arg overload above and feed the result to
  ## `mempool.blockDisconnected`.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  var disconnectedTxs: seq[Transaction] = @[]
  cs.handleReorg(forkPoint, newChain, disconnectedTxs)

# ============================================================================
# Side-branch block acceptance (submitblock + P2P reorg-drop fix, Part 2)
# ============================================================================
#
# `acceptSideBranchBlock` is the JSON-free, RPC-independent core of the
# submitblock side-branch arm (was inlined in rpc/server.nim:5463-5680). It is
# nimrod's `BlockManager::AcceptBlock` analog for a block whose prevHash is NOT
# the active tip: validate-for-storage, persist a hash-only side row with its
# own cumulative work, and — when that work STRICTLY exceeds the active chain —
# drive `handleReorg` to promote the heavier branch.  Decoupling it from the
# RPC layer lets BOTH callers reach the SAME reorg machinery:
#   * rpc/server.nim handleSubmitBlock (maps the outcome -> BIP-22 tokens), and
#   * network/sync.nim processBlock (the P2P body path — the reorg-drop blocker).
#
# chainstate.nim cannot import consensus/validation (cycle) nor crypto, so the
# two consensus dependencies are injected as callbacks (same pattern as the
# existing reorgVerifyHook field):
#   * `validateFn`  wraps validateForStorage; returns (ok, bip22-token) so the
#                   caller need not re-map a ValidationError it cannot see here.
#   * `verifyHook`  is the per-promoted-block script-verify closure that
#                   handleReorg fires; identical to the submitblock hook.
# The work path is the ONE canonical chainstate path
# (calculateBlockWork/addWork/compareWork256), byte-identical to the arithmetic
# the submitblock arm hand-inlined, and self-consistent with cs.totalWork.

type
  SideBranchOutcome* = enum
    ## Result of routing a non-active-extension block through the side-branch
    ## path.  `token` (returned alongside) carries the exact BIP-22 string for
    ## the non-success arms so handleSubmitBlock stays byte-identical.
    sboSideBranch   ## stored as a side branch; active tip unchanged
                    ## (BIP-22 "inconclusive": stored, not — or not yet — best)
    sboReorged      ## stored AND promoted: a reorg switched the active tip to
                    ## this branch (BIP-22 success / JSON null)
    sboRejected     ## not stored: unknown parent or validate-for-storage failed
                    ## (`token` = "prev-blk-not-found" or the bip22String of
                    ## the error)

proc bip22RejectToken(reason: string): string =
  ## Return the leading BIP-22 reject token of `reason` — the substring before
  ## the first ": " — iff it is a recognised consensus reject code, else "".
  ## Used by the failed-heavier-reorg arm to tell a HARD consensus rejection
  ## (map to sboRejected, matching Bitcoin Core, which never stores an invalid
  ## block that a heavier fork tried to activate) apart from a transient/internal
  ## failure (missing ancestor body, undo-write failure, reorg-in-progress),
  ## which must stay "inconclusive".
  let sep = reason.find(": ")
  let tok = if sep >= 0: reason[0 ..< sep] else: reason
  if tok.startsWith("bad-") or tok.startsWith("high-") or
     tok.startsWith("non-") or tok.startsWith("time-") or
     tok.startsWith("unexpected-") or
     tok == "too-little-chainwork" or
     tok == "block-script-verify-flag-failed" or
     tok == "mandatory-script-verify-flag-failed":
    tok
  else:
    ""

proc reorgToStoredBranch*(
    cs: var ChainState,
    forkPoint: BlockHash,
    newChainBlocks: seq[Block],
    verifyHook: proc(blk: Block, height: int32): tuple[ok: bool, err: string]
                 {.gcsafe, raises: [].},
    connectChecksHook: proc(blk: Block, height: int32): tuple[ok: bool, err: string]
                 {.gcsafe, raises: [].},
    disconnectedTxs: var seq[Transaction],
    connectedBlocks: var seq[Block]
  ): tuple[outcome: SideBranchOutcome, token: string] =
  ## Reorg from the active tip onto stored blocks `newChainBlocks`
  ## (fork point + 1 .. new tip, every body already on disk), with the same
  ## per-block ConnectBlock checks and outcome mapping as a heavier side branch
  ## arriving through acceptSideBranchBlock, which calls this. Also called by
  ## the invalidateblock / reconsiderblock ActivateBestChain loop
  ## (rpc/server.nim activateBestChain). Does not compare work: the caller
  ## has already chosen the branch.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  disconnectedTxs.setLen(0)
  connectedBlocks.setLen(0)
  cs.lastRejectedBlock = BlockHash(default(array[32, byte]))

  # Wire the per-block script-verification hook so handleReorg re-runs full
  # per-input script verification on each promoted block (Core ConnectTip ->
  # ConnectBlock parity); validateFn deliberately skipped verifyScripts at store
  # time.  Set/clear in try/finally so it can never leak into a later,
  # unrelated handleReorg call with a stale captured crypto/params.
  # connectChecksHook re-runs the deferred ConnectBlock consensus checks (BIP-68
  # sequence locks + BIP-30) on each promoted block, fired unconditionally
  # (assume-valid gates only scripts). Set/clear alongside reorgVerifyHook in the
  # SAME try/finally so neither can leak a stale captured crypto/params/db into a
  # later, unrelated handleReorg.
  cs.reorgVerifyHook = verifyHook
  cs.reorgConnectChecksHook = connectChecksHook
  var reorgRes: ChainStateResult[void]
  try:
    reorgRes = cs.handleReorg(forkPoint, newChainBlocks, disconnectedTxs)
  except CatchableError as e:
    # A raise inside the reorg (UTXO / undo / block read failure) is a LOCAL
    # error, not a verdict on the branch: no BIP-22 token, so it lands in the
    # "inconclusive" arm below (no mark, no punishment). handleReorg has
    # already restored its in-memory snapshot. Core: a coins-DB read failure
    # aborts the node; it never marks the block.
    reorgRes = err("local error during reorg (not a block verdict): " & e.msg)
  finally:
    cs.reorgVerifyHook = nil
    cs.reorgConnectChecksHook = nil
  if not reorgRes.isOk:
    # Storage of the side-branch block already succeeded; the reorg failure
    # leaves the original tip intact.  Surface as a side branch (same shape
    # Core uses when AcceptBlock succeeds but ActivateBestChain later finds a
    # problem).  disconnectedTxs was reset by handleReorg's rollback.
    disconnectedTxs.setLen(0)
    # If the reorg failed because the heavier branch is CONSENSUS-INVALID
    # (bad-cb-amount, bad-txns-premature-spend-of-coinbase, missing/spent
    # inputs, script-verify failure) reject it outright — Bitcoin Core never
    # leaves such a block as an "inconclusive" side branch.  Only a
    # transient/internal failure (missing ancestor body, undo-write failure,
    # reorg-in-progress — none of which carry a BIP-22 token) stays inconclusive.
    let tok = bip22RejectToken(reorgRes.error)
    if tok.len > 0:
      # cs.lastRejectedBlock was set by handleReorg to the promoted block whose
      # connect failed (zero if the failure was in the disconnect phase).
      return (sboRejected, tok)
    else:
      cs.lastRejectedBlock = BlockHash(default(array[32, byte]))
      return (sboSideBranch, "inconclusive")

  # Reorg succeeded — this branch is now the active tip.  Surface the connected
  # blocks for the caller's post-reorg mempool/fee/wallet refresh.
  connectedBlocks = newChainBlocks
  (sboReorged, "")

proc sideBlockHasTipWork*(cs: ChainState, blk: Block): bool =
  ## Core AcceptBlock fHasMoreOrSameWork: the chain work this block would have
  ## (parent's totalWork + its own) is at least the active tip's. Same
  ## arithmetic acceptSideBranchBlock stores and compares. False when the
  ## parent is unknown (no work to measure).
  let prevIdxOpt = cs.db.getBlockIndex(blk.header.prevBlock)
  if prevIdxOpt.isNone:
    return false
  var work = prevIdxOpt.get().totalWork
  addWork(work, calculateBlockWork(blk.header.bits))
  compareWork256(work, cs.totalWork) >= 0

proc acceptSideBranchBlock*(
    cs: var ChainState,
    blk: Block,
    validateFn: proc(blk: Block, prevIdx: BlockIndex): tuple[ok: bool, err: string]
                 {.gcsafe, raises: [].},
    verifyHook: proc(blk: Block, height: int32): tuple[ok: bool, err: string]
                 {.gcsafe, raises: [].},
    connectChecksHook: proc(blk: Block, height: int32): tuple[ok: bool, err: string]
                 {.gcsafe, raises: [].},
    disconnectedTxs: var seq[Transaction],
    connectedBlocks: var seq[Block]
  ): tuple[outcome: SideBranchOutcome, token: string] =
  ## Store a side-branch block and, if it is heavier than the active chain,
  ## reorg onto it.  PRECONDITION: blk.header.prevBlock != cs.bestBlockHash
  ## (the caller routes active extensions through connectBlock/applyBlock).
  ## See the block comment above for the contract; behaviour is verbatim with
  ## the former rpc/server.nim:5463-5680 inline arm.
  ##
  ## On `sboReorged`, `connectedBlocks` holds the fork-point+1 .. new-tip blocks
  ## (in connect order) and `disconnectedTxs` the non-coinbase txs from the
  ## disconnected old-chain blocks — both for the caller's post-reorg mempool /
  ## fee-estimator / wallet refresh.  Empty for every non-reorg outcome.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  disconnectedTxs.setLen(0)
  connectedBlocks.setLen(0)
  cs.lastRejectedBlock = BlockHash(default(array[32, byte]))

  # Mirrors Bitcoin Core's BlockManager::AcceptBlock (validation.cpp): every
  # accepted block, active-chain or side-branch, gets a CBlockIndex entry with
  # cumulative chain_work and BLOCK_HAVE_DATA.  Storage and best-chain
  # selection are decoupled.
  let prevHash = blk.header.prevBlock
  let prevIdxOpt = cs.db.getBlockIndex(prevHash)
  if prevIdxOpt.isNone:
    # Previous block truly unknown. Core AcceptBlockHeader (validation.cpp)
    # fails it BLOCK_MISSING_PREV "prev-blk-not-found", and submitblock reports
    # that reason. Not a verdict on the block: blockFailureKindOfToken reads
    # this token as undecided, the same as the "rejected" it replaces.
    return (sboRejected, "prev-blk-not-found")

  let prevIdx = prevIdxOpt.get()
  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))
  let newHeight = prevIdx.height + 1

  # W155 BUG-17: validate side-branch blocks (full CheckBlock +
  # ContextualCheckBlock, scripts deferred to connect-time) BEFORE persisting
  # the body.  validateFn wraps consensus/validation.validateForStorage,
  # returning the bip22-mapped error token on failure.
  let sideValidation = validateFn(blk, prevIdx)
  if not sideValidation.ok:
    cs.lastRejectedBlock = blockHash
    return (sboRejected, sideValidation.err)

  # Work for this block from its nBits target, on the canonical chainstate work
  # path (calculateBlockWork/addWork) — the SAME arithmetic the submitblock arm
  # hand-inlined, so the persisted side row's totalWork and the compareWork256
  # decision are self-consistent with cs.totalWork (one work universe).
  let blockWork = calculateBlockWork(blk.header.bits)
  var newTotalWork = prevIdx.totalWork
  addWork(newTotalWork, blockWork)

  # Persist the side-branch block: body + hash-only block-index entry.  We
  # deliberately do NOT update the height -> hash mapping (that belongs to the
  # active chain) and do NOT touch the UTXO set yet (that happens during reorg).
  # Status bsDataStored (Core BLOCK_HAVE_DATA + BLOCK_VALID_TRANSACTIONS):
  # the body passed the storage checks but has not been connected. Only a
  # connect writes bsValidated (Core BLOCK_VALID_SCRIPTS), which is what
  # getchaintips reports as valid-fork once the block is reorged out; a block
  # that already connected once keeps that status if its body comes back.
  let priorIdx = cs.db.getBlockIndex(blockHash)
  let sideStatus =
    if priorIdx.isSome and priorIdx.get().status == bsValidated: bsValidated
    else: bsDataStored
  cs.db.storeBlock(blk)
  var sideDataPos = FlatFilePos(fileNum: -1, pos: -1)
  if cs.db.blockMgr != nil:
    let bfeOpt = bstore.getBlockIndex(cs.db.blockMgr, blockHash)
    if bfeOpt.isSome:
      sideDataPos = FlatFilePos(fileNum: bfeOpt.get().fileNum, pos: bfeOpt.get().dataPos)
  let sideIdx = BlockIndex(
    hash: blockHash,
    height: newHeight,
    status: sideStatus,
    prevHash: blk.header.prevBlock,
    header: blk.header,
    totalWork: newTotalWork,
    undoPos: FlatFilePos(fileNum: -1, pos: -1),
    failureFlags: BLOCK_NO_FAILURE,
    sequenceId: 0,
    nTx: int32(blk.txs.len),
    dataPos: sideDataPos
  )
  cs.db.putBlockIndexHashOnly(sideIdx)
  cs.noteBlockReceived(blockHash, newHeight)

  # Same or less work than the active chain — accepted as a side branch
  # (BIP-22 "inconclusive": stored but not on the best chain).
  if compareWork256(newTotalWork, cs.totalWork) <= 0:
    return (sboSideBranch, "inconclusive")

  # Strictly more work → reorg.  Walk back from the new tip's parent collecting
  # blocks until we hit a hash the active chain owns at that height (the fork
  # point), then hand the fork-point-exclusive .. new-tip-inclusive list to
  # handleReorg.
  var newChainBlocks: seq[Block] = @[blk]
  var walkHash = blk.header.prevBlock
  var walkHeight = prevIdx.height
  var forkPoint: BlockHash = BlockHash(default(array[32, byte]))
  var foundFork = false
  while walkHeight >= 0:
    # Only slots at or below the validated tip are the active chain: sync
    # writes header slots ahead of it, and a fork point above the tip would
    # send handleReorg looking for a block it can never walk back to.
    let activeAtHeight = cs.db.getBlockHashByHeight(walkHeight)
    if walkHeight <= cs.bestHeight and activeAtHeight.isSome and
       activeAtHeight.get() == walkHash:
      forkPoint = walkHash
      foundFork = true
      break
    let walkBlkOpt = cs.db.getBlock(walkHash)
    if walkBlkOpt.isNone:
      # Side-branch is missing an ancestor body — cannot reorg yet. Block is
      # already stored; surface as a side branch (reconsiderblock / a later
      # body fill can retrigger).
      return (sboSideBranch, "inconclusive")
    let walkBlk = walkBlkOpt.get()
    newChainBlocks.add(walkBlk)
    walkHash = walkBlk.header.prevBlock
    dec walkHeight
  if not foundFork:
    # No common ancestor (e.g. side-branch rooted before genesis). Bail.
    return (sboSideBranch, "inconclusive")

  # newChainBlocks was built tip..fork; reverse to get fork+1..tip order.
  newChainBlocks.reverse()

  cs.reorgToStoredBranch(forkPoint, newChainBlocks, verifyHook,
                        connectChecksHook, disconnectedTxs, connectedBlocks)

proc storeRejectedTipExtension*(cs: var ChainState, blk: Block,
                                prevIdx: BlockIndex): BlockHash =
  ## Keep a block that extends the active tip but failed to connect in the
  ## block index, the way acceptSideBranchBlock keeps a side-branch block:
  ## body + hash-only index entry (bsDataStored), never the height -> hash
  ## slot or the UTXO set. Core has already added the block to m_block_index
  ## (AcceptBlockHeader) and written it to disk (AcceptBlock) before
  ## ConnectTip runs ConnectBlock, so a block that fails there is still in the
  ## index; the caller marks it BLOCK_FAILED_VALID (InvalidBlockFound).
  ## Returns the block's hash.
  lockChainScope(cs)  # cs_main: see storage/chain_lock.nim
  let blockHash = BlockHash(doubleSha256(serialize(blk.header)))
  var totalWork = prevIdx.totalWork
  addWork(totalWork, calculateBlockWork(blk.header.bits))
  cs.db.storeBlock(blk)
  var rejDataPos = FlatFilePos(fileNum: -1, pos: -1)
  if cs.db.blockMgr != nil:
    let bfeOpt = bstore.getBlockIndex(cs.db.blockMgr, blockHash)
    if bfeOpt.isSome:
      rejDataPos = FlatFilePos(fileNum: bfeOpt.get().fileNum, pos: bfeOpt.get().dataPos)
  cs.db.putBlockIndexHashOnly(BlockIndex(
    hash: blockHash,
    height: prevIdx.height + 1,
    status: bsDataStored,
    prevHash: blk.header.prevBlock,
    header: blk.header,
    totalWork: totalWork,
    undoPos: FlatFilePos(fileNum: -1, pos: -1),
    failureFlags: BLOCK_NO_FAILURE,
    sequenceId: 0,
    nTx: int32(blk.txs.len),
    dataPos: rejDataPos
  ))
  cs.noteBlockReceived(blockHash, prevIdx.height + 1)
  blockHash

# ============================================================================
# Legacy compatibility functions (operate on ChainDb directly)
# ============================================================================

proc applyBlock*(cdb: ChainDb, blk: Block, height: int32) =
  ## Atomically apply a block: spend inputs, create outputs, update index
  ## Legacy function - use ChainState.connectBlock for new code
  let batch = cdb.db.newWriteBatch()
  defer: batch.destroy()

  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  # W93 Gate (Core val:2333): precondition that the existing best block hash
  # matches the candidate's parent.  Defensive check — sync.nim's outer loop
  # already enforces this, but applyBlock is exposed for legacy callers and
  # silently corrupting the DB on a wrong-parent block would be much worse
  # than a logged warning.  Skip for genesis (height==0) where bestBlockHash
  # is the all-zero default.
  if height > 0 and cdb.bestBlockHash != blk.header.prevBlock:
    warn "applyBlock precondition violated, skipping",
         expectedPrev = $cdb.bestBlockHash, gotPrev = $blk.header.prevBlock,
         height = height
    return

  # Gate 6: after AbortNode nothing advances the chain.
  if isFatal():
    return

  # Store full block body once in flat blk*.dat before committing the index/tip
  # batch. Mirror connectBlock: retry once on transient I/O failure, then
  # abortNode and return without committing the UTXO/index/tip batch or clearing
  # any uncommitted staged overlay as committed.
  var applyDataPos = FlatFilePos(fileNum: -1, pos: -1)
  if cdb.blockMgr != nil:
    var posOpt = bstore.storeBlock(cdb.blockMgr, blk, height, batch)
    if posOpt.isNone:
      posOpt = bstore.storeBlock(cdb.blockMgr, blk, height, batch)
      if posOpt.isNone:
        abortNode("failed to write block data for block " & $blockHash)
        return
    applyDataPos = FlatFilePos(fileNum: posOpt.get().fileNum, pos: posOpt.get().dataPos)
    bstore.stageMetaToBatch(cdb.blockMgr, batch)

  # Genesis block: skip transaction connection — see `connectBlock` (above)
  # for the full rationale and Bitcoin Core reference
  # (`validation.cpp:2337-2343`). Without this guard, the legacy applyBlock
  # path (still used from network/sync.nim:1162) would write the genesis
  # coinbase into cfUtxo and re-introduce the W12/W14 divergence.
  if height == 0:
    discard
  else:
    # Process each transaction
    for txIdx, tx in blk.txs:
      let txId = tx.txid()

      # Spend inputs (skip coinbase which has no inputs to spend)
      if txIdx > 0:
        for input in tx.inputs:
          let key = utxoKey(array[32, byte](input.prevOut.txid), input.prevOut.vout)
          batch.delete(cfUtxo, key)
          discard  # Cache removed — ChainState layer handles caching

      # Create outputs
      for voutIdx, output in tx.outputs:
        # Skip provably unspendable outputs (OP_RETURN, oversized scripts) —
        # mirrors AddCoins in bitcoin-core/src/coins.cpp.
        if isUnspendable(output.scriptPubKey):
          continue
        let entry = UtxoEntry(
          output: output,
          height: height,
          isCoinbase: txIdx == 0
        )
        let key = utxoKey(array[32, byte](txId), uint32(voutIdx))
        batch.put(cfUtxo, key, serializeUtxoEntry(entry))

        let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
        discard  # Cache removed — ChainState layer handles caching

      # Index transaction
      let loc = TxLocation(blockHash: blockHash, txIndex: uint32(txIdx))
      batch.put(cfTxIndex, txIndexKey(array[32, byte](txId)), serializeTxLocation(loc))

  # W93: derive totalWork from the parent index instead of writing default(0).
  # Storing zero work on every applyBlock-path block index entry would corrupt
  # any future chain-selection logic that ranks by totalWork.  Falls back to a
  # genesis sentinel (all-zero) only for height==0.
  var totalWork: array[32, byte] = default(array[32, byte])
  if height > 0:
    let prevIdxOpt = cdb.getBlockIndex(blk.header.prevBlock)
    if prevIdxOpt.isSome:
      totalWork = prevIdxOpt.get().totalWork
  let blockWork = calculateBlockWork(blk.header.bits)
  addWork(totalWork, blockWork)

  # Create block index entry
  let idx = BlockIndex(
    hash: blockHash,
    height: height,
    status: bsValidated,
    prevHash: blk.header.prevBlock,
    header: blk.header,
    totalWork: totalWork,
    nTx: int32(blk.txs.len),
    dataPos: applyDataPos
  )
  batch.put(cfBlockIndex, blockKey(array[32, byte](blockHash)), serializeBlockIndex(idx))
  batch.put(cfBlockIndex, blockIndexKey(height), @(array[32, byte](blockHash)))

  # Update best block
  batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](blockHash)))
  var w = BinaryWriter()
  w.writeInt32LE(height)
  batch.put(cfMeta, metaKey("height"), w.data)
  # W93: persist totalWork in cfMeta for crash-recovery consistency.
  batch.put(cfMeta, metaKey("totalwork"), @totalWork)

  # Commit atomically (same retry-once + AbortNode discipline as connectBlock)
  let rawDb = cdb.db
  if not retryOnceOrAbort("applyBlock chainstate write",
                          proc() {.gcsafe.} = rawDb.write(batch)):
    bstore.discardStagedBlock(cdb.blockMgr, blockHash)
    return
  bstore.clearStagedAfterCommit(cdb.blockMgr)

  # Update in-memory state
  cdb.bestBlockHash = blockHash
  cdb.bestHeight = height

proc disconnectBlock*(cdb: ChainDb, blk: Block, height: int32) =
  ## Atomically disconnect a block: restore spent outputs, remove created outputs
  ## Legacy function - use ChainState.disconnectBlock for new code
  let batch = cdb.db.newWriteBatch()
  defer: batch.destroy()

  let headerBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(headerBytes))

  # Process transactions in reverse order (validation.cpp:2205)
  for txIdx in countdown(blk.txs.len - 1, 0):
    let tx = blk.txs[txIdx]
    let txId = tx.txid()

    # Remove created outputs.
    # Gate: skip IsUnspendable outputs — they were never stored
    # (validation.cpp:2214 + Core's CCoinsViewCache::AddCoin in coins.cpp:91
    # which short-circuits for IsUnspendable scripts).
    for voutIdx in 0 ..< tx.outputs.len:
      if isUnspendable(tx.outputs[voutIdx].scriptPubKey):
        continue
      let key = utxoKey(array[32, byte](txId), uint32(voutIdx))
      batch.delete(cfUtxo, key)
      let outpoint = OutPoint(txid: txId, vout: uint32(voutIdx))
      discard  # Cache removed

    # Remove tx index entry
    batch.delete(cfTxIndex, txIndexKey(array[32, byte](txId)))

    # Note: Restoring spent inputs requires having the previous UTXO data
    # which would typically be stored in an undo file. For now we skip this.

  # Remove block index height mapping
  batch.delete(cfBlockIndex, blockIndexKey(height))

  # Keep the IBD unflushed shadow consistent (defense-in-depth — see the
  # ChainState-level disconnectBlock for rationale).
  if cdb.ibdIndexByHeight.getOrDefault(height, BlockHash(default(array[32, byte]))) == blockHash:
    cdb.ibdIndexByHeight.del(height)
  cdb.ibdIndexByHash.del(blockHash)

  # Update best block to previous
  let newBestHeight = height - 1
  if newBestHeight >= 0:
    let prevHashOpt = cdb.getBlockHashByHeight(newBestHeight)
    if prevHashOpt.isSome:
      batch.put(cfMeta, metaKey("bestblock"), @(array[32, byte](prevHashOpt.get())))
      var w = BinaryWriter()
      w.writeInt32LE(newBestHeight)
      batch.put(cfMeta, metaKey("height"), w.data)

      cdb.bestBlockHash = prevHashOpt.get()
      cdb.bestHeight = newBestHeight

  cdb.db.write(batch)
