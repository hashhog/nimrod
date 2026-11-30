## Headers-first block synchronization
## Download and validate all headers before block data
## Most-work chain wins (not longest chain)
## Phase 13: Parallel block download with sliding window for IBD
## Phase 13+: PRESYNC/REDOWNLOAD anti-DoS header sync protection

import std/[options, deques, tables, algorithm, sequtils, sets, strutils, cpuinfo]
import std/[times, threadpool]
from std/os import getEnv
import chronos
import chronicles
import ./peer
import ./peermanager
import ./messages
import ./headerssync
import ../primitives/[types, serialize, uint256]
# The `assumevalid` module is no longer imported here: applyBlock and
# processReceivedBlocks were migrated to the unified `acceptAndConnectBlock`
# envelope, which computes the assumevalid skip-scripts decision internally
# (validation.nim) instead of this path hand-rolling an AssumeValidContext.
import ../consensus/[params, pow, validation]
import ../storage/chainstate
import ../storage/indexes/blockfilterindex
import ../storage/indexes/coinstatsindex
import ../storage/indexes/txospenderindex
import ../crypto/[hashing, secp256k1]
import ../perf/parallel_verify
import ../util/fatal
import ../util/shutdown

# Use std/times for Time and Duration (not chronos/timer)
type
  SyncTime = times.Time
  SyncDuration = times.Duration

type
  SyncState* = enum
    ssIdle              ## Not syncing
    ssSyncingHeaders    ## Downloading and validating headers
    ssDownloadingBlocks ## Downloading full block data
    ssSynced            ## Fully synchronized

  SideHeader* = object
    ## A header that does NOT extend the active header chain — a competing
    ## fork that branches off at some KNOWN below-tip ancestor.  Bitcoin Core
    ## keeps every such header in the single CBlockIndex map (m_block_index)
    ## with its own nHeight/nChainWork; nimrod's active chain is a flat linear
    ## seq, so fork headers live here in a parallel by-hash map until (and if)
    ## one of them wins a reorg.  `height` is the absolute chain height of this
    ## fork header (forkPointHeight + offset), and `totalWork` is the fork's
    ## OWN cumulative work walked from genesis through its own ancestors — NOT
    ## derived from the active chain's totalWork (Core nChainWork parity).
    header*: BlockHeader
    height*: int32
    totalWork*: array[32, byte]

  HeaderChain* = object
    headers*: seq[BlockHeader]
    hashes*: seq[BlockHash]        ## Index -> hash mapping
    byHash*: Table[BlockHash, int] ## Hash -> index mapping
    tip*: BlockHash
    tipHeight*: int32
    totalWork*: array[32, byte]    ## Cumulative work of the chain
    # Cumulative work THROUGH each active height — Core's
    # CBlockIndex::nChainWork, kept per height so the work at a non-tip active
    # ancestor is an O(1) read instead of a walk from genesis. It holds exactly
    # what that walk returned: on a dense chain the calculateWork sum over
    # 0..i (never a stored block-index row's totalWork, which pre-0be5041
    # rows carry quantised and too LOW — chainstate.nim calculateWork note);
    # on a snapshot-grafted chain the tip's totalWork minus the filled
    # headers above i. Each append adds the new header's work to the previous
    # slot. Trusted only while `cumWork.len == headers.len`; a chain built by
    # hand without it (or left inconsistent) falls back to summing.
    cumWork*: seq[array[32, byte]]
    # Competing-fork headers that branch BELOW the active tip.  Keyed by the
    # fork header's own hash.  Populated by handleHeaders' fork arm (does NOT
    # ban the peer); read by requestBlocks to walk the fork's ancestry and
    # request its missing bodies.  Empty in the steady-state single-chain
    # case, so the normal IBD/extension path is untouched.
    sideHeaders*: Table[BlockHash, SideHeader]

  HeaderBatchRouting* = enum
    ## Outcome of classifying an incoming `headers` batch — mirrors the
    ## branching of Bitcoin Core's ProcessHeadersMessage (net_processing.cpp).
    hbrUnconnecting ## headers[0].prevBlock not in our header chain (BIP-130
                      ## announcement / transient reorg) — re-request, count
    hbrAntiDoS ## headers connect, but claimed work < anti-DoS
                 ## threshold — must go through the PRESYNC pipeline
    hbrDirect ## headers connect AND already carry enough work
                ## (or threshold is zero / regtest) — validate directly

  ## Statistics for header presync (anti-DoS tracking)
  HeadersPresyncStats* = object
    work*: UInt256     ## Total verified work accumulated
    height*: int64     ## Height reached (only valid in PRESYNC)
    timestamp*: uint32 ## Block timestamp of last header (only valid in PRESYNC)
    inPresync*: bool   ## True if in PRESYNC phase, false if in REDOWNLOAD

  InFlightRequest* = object
    ## One block body in flight: who we asked and since when.  Core's
    ## mapBlocksInFlight entry (QueuedBlock) + the peer's m_downloading_since.
    peer*: Peer
    since*: SyncTime

  SyncManager* = ref object
    state*: SyncState
    headerChain*: HeaderChain
    peerManager*: PeerManager
    chainDb*: ChainDb
    chainState*: ChainState ## Full chain state for block connection
    params*: ConsensusParams
    syncPeer*: Peer
    lastInvHeadersTrigger*: BlockHash ## Core m_last_block_inv_triggering_headers_sync
    # Block download state
    blockQueue*: Deque[BlockHash]
    pendingBlocks*: int
    lastSyncTime*: SyncTime
    # Separate tracking for header tip vs chain tip (CRITICAL pitfall)
    headerTip*: BlockHash                                   ## Tip of validated headers
    headerTipHeight*: int32                                 ## Height of header tip
    # The validated (active) chain tip is NOT stored here when a ChainState
    # is attached: `chainTip` / `chainTipHeight` below read ChainState's tip
    # (Core m_chain.Tip()). These two fields are the tip only for a
    # SyncManager without a ChainState (offline replay, header-only tests).
    chainTipNoState*: BlockHash   ## validated tip when chainState == nil
    chainTipHeightNoState*: int32 ## its height when chainState == nil
    # Anti-DoS header sync state (per-peer PRESYNC/REDOWNLOAD)
    peerHeadersSync*: Table[int64, HeadersSyncState]        ## peerId -> sync state
    headersPresyncStats*: Table[int64, HeadersPresyncStats] ## Per-peer stats
    presyncBestPeer*: int64                                 ## Peer with most work in presync
    presyncBestWork*: UInt256                               ## Best work seen in presync
    minimumChainWork*: UInt256                              ## Anti-DoS work threshold
    # Block failure tracking
    failedBlockHeight*: int32                               ## Height of last failed block
    failedBlockRetries*: int ## Number of retries for the same block
    maxBlockRetries*: int ## Max retries before skipping script check (default 3)
    # Parallel script verification
    numVerifyWorkers*: int ## Thread pool size for parallel script verify (0 = auto)
    # Out-of-order block buffer (blocks received ahead of chainTip)
    receivedBlocks*: Table[int32, Block]                    ## height -> block buffer
    receivedBlockSizes*: Table[int32, int]                  ## height -> serialized byte size
    receivedBlockBytes*: int                                ## total buffered serialized bytes
    maxReceivedBlockBytes*: int                             ## byte ceiling on receivedBlocks
    requestedHashes*: HashSet[BlockHash]                    ## hashes currently in-flight
    fetchRequested*: HashSet[BlockHash]  ## getblockfrompeer getdata sent, body not yet seen
    # Per-peer counter of consecutive unconnecting-headers messages.
    # Mirrors Bitcoin Core's `nUnconnectingHeaders` accounting in
    # net_processing.cpp::ProcessHeadersMessage.  When the count exceeds
    # MaxNumUnconnectingHeadersMsgs (=10), the peer is banned.  Reset to
    # 0 on every successful connecting batch.  Pre-fix, nimrod called
    # banPeer immediately on the first orphan, which is stricter than
    # Core and discards honest peers caught in transient reorgs.  See
    # CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part1.md
    # (Pattern B).
    unconnectingHeaders*: Table[int64, int] ## peerId -> count
    # Chain height at which the last header-tip repair was ATTEMPTED.  Guards
    # reconcileHeaderTip from re-running the O(bestHeight) block-index walk on
    # every sync-loop iteration when the persisted index cannot close the gap
    # (a truncated/corrupt index prefix).  A successful repair makes the cheap
    # invariant check short-circuit, so this only bounds the failing case.
    headerTipRepairAt*: int32 ## chainTipHeight of last repair attempt
    # Peers that just hit a headers-sync timeout. selectSyncPeer skips these
    # so a mute high-startHeight peer cannot be re-picked every 60s (mainnet
    # 2026-09-17: same IPv6 peer, 966301, Core loopback never asked).
    stalledSyncPeerKeys*: HashSet[string]
    # Optional BIP-157 basic block-filter index — populated alongside each
    # connectBlock/connectBlockIBD when --blockfilterindex is set.  nil
    # when disabled.  Mirrors Core's `g_indexes` BaseIndex hook list:
    # bitcoin-core/src/index/base.cpp::ConnectBlock fans out to every
    # registered index after each successful block connect.
    filterIndex*: BlockFilterIndex
    # Optional per-height UTXO-set statistics index (coinstatsindex) —
    # maintained alongside each connectBlock/connectBlockIBD when
    # --coinstatsindex is set.  nil when disabled.  Same fan-out rationale as
    # filterIndex above.
    coinStatsIndex*: CoinStatsIndex
    # Optional spent-outpoint -> spending-tx index (txospenderindex) —
    # maintained alongside each connectBlock/connectBlockIBD when
    # --txospenderindex is set.  nil when disabled.  Same fan-out rationale as
    # filterIndex above.  Folded forward here on connect; rolled back via the
    # chainstate disconnectHook on reorg/invalidateblock.
    txoSpenderIndex*: TxoSpenderIndex
    # Reorg-drop fix (Part 2): when processBlock's side-branch arm promotes a
    # heavier competing fork via acceptSideBranchBlock, the disconnected old-
    # chain non-coinbase txs + the newly-connected fork blocks are stashed here
    # for the P2P caller (nimrod.nim mkBlock arm) to drain into the mempool /
    # fee-estimator AFTER processBlock returns.  The SyncManager does not own the
    # Mempool (it lives on NodeState), so the refresh is split exactly like the
    # existing post-block removeForBlock split.  Both are cleared at the start of
    # every processBlock and only the reorg arm fills them.
    pendingReorgDisconnectedTxs*: seq[Transaction]
    pendingReorgConnectedBlocks*: seq[Block]
    # Last time planRepairInventory was allowed to retry in-flight hole
    # fetches. A mute peer must not pin a retained-range hole forever.
    lastRepairRequest*: SyncTime
    # Memo for reliableChainWorkAt's dense GetBlockProof sum: the work through
    # header-chain height `chainWorkMemoHeight` (hash `chainWorkMemoHash`).
    # Lets the tip-extend anti-DoS check extend the previous sum instead of
    # re-walking from genesis on every headers message. -1 = empty.
    chainWorkMemoHeight*: int
    chainWorkMemoHash*: BlockHash
    chainWorkMemo*: UInt256
    # Blocks known to be consensus-invalid (BLOCK_FAILED_VALID) and their
    # descendants — Core InvalidBlockFound / InvalidChainFound. Mirrors the
    # persisted BlockIndex.failureFlags (the authority; see isKnownInvalid) so
    # a failed block is never fetched again and an announcement of it is
    # BLOCK_CACHED_INVALID instead of a fresh download.
    failedBlocks*: HashSet[BlockHash]
    # Peer that delivered a body we STORED without connecting (side branch or
    # out-of-order buffer) — Core mapBlockSource, so a later connect failure
    # (BlockChecked) punishes the peer that actually sent the bad block, not
    # whoever delivered the block that triggered the reorg attempt.
    blockSource*: Table[BlockHash, Peer]
    # Error string of the last failed applyBlock (acceptAndConnectBlock),
    # classified by processBlock to tell a consensus verdict from a mutated
    # body or a local / cannot-decide failure.
    lastApplyError*: string
    # Per-block in-flight accounting (Core mapBlocksInFlight). requestedHashes
    # alone has no owner and no age, so a getdata to a peer that never answers
    # (or disconnects) left the hash "in flight" until some unrelated global
    # reset — mainnet 2026-10-04: 969889..969894 asked of one peer, never
    # delivered, never re-asked, 35+ min. Entries whose hash has left
    # requestedHashes are stale and dropped lazily by expireBlockRequests.
    blocksInFlight*: Table[BlockHash, InFlightRequest]
    # Peers that timed out a block delivery (peerSyncKey). Never picked to
    # fetch again while connected; cleared when one delivers a block.
    stalledBlockPeers*: HashSet[string]
    lastInFlightCheck*: SyncTime

const
  MaxHeadersPerRequest* = 2000
  MaxBlocksInFlight* = 512
  MaxReceivedBlockBytes* = 256 * 1024 * 1024  ## 256 MiB ceiling on buffered out-of-order block bytes
  SyncTimeoutSeconds* = 60

  ## Bitcoin Core's MAX_NUM_UNCONNECTING_HEADERS_MSGS
  ## (net_processing.cpp).  A peer that delivers more than this many
  ## successive unconnecting-headers messages is disconnected and
  ## banned.  Tolerates up to 10 transient unlinked batches before
  ## taking action — matches Core, looser than the pre-fix immediate
  ## banPeer behavior.
  MaxNumUnconnectingHeadersMsgs* = 10

  # Block download constants
  DownloadWindow* = 1024 ## Sliding window size for block requests
  MaxBlocksPerPeer* = 16 ## Per-peer in-flight cap (avoid one slow peer blocking others)
  BaseRequestTimeout* = 5 ## Base timeout in seconds
  MaxRequestTimeout* = 64 ## Max timeout after adaptive scaling
  BatchGetDataSize* = 64 ## Blocks per getdata message (batched for IBD throughput)
  UtxoFlushInterval* = 500 ## Flush UTXO set every N blocks during IBD
  InvWitnessBlockType* = 0x40000002'u32 ## Segwit block inv type
  MaxRepairGetData* = 16 ## Hole-repair getdata items per round (Core per-peer cap)
  RepairRetrySeconds* = 15 ## Re-ask a still-missing hole after this many seconds

type
  BlockRequest* = object
    hash*: BlockHash
    height*: int32
    peer*: Peer
    requestTime*: SyncTime
    timeout*: SyncDuration ## Adaptive timeout per request

  PeerBlockState* = object
    inFlight*: int           ## Blocks currently in-flight for this peer
    lastStall*: SyncTime     ## Last time this peer stalled
    currentTimeout*: int     ## Current timeout in seconds (adaptive)
    consecutiveSuccess*: int ## Consecutive successful block receipts

  BlockDownloader* = ref object
    syncManager*: SyncManager
    pendingRequests*: Table[BlockHash, BlockRequest]
    downloadWindow*: int                       ## 1024 blocks
    nextDownloadHeight*: int32                 ## Next height to request
    nextProcessHeight*: int32                  ## Next height to process (in-order)
    receivedBlocks*: Table[int32, Block]       ## Out-of-order buffer
    requestTimeout*: SyncDuration              ## Base timeout (30s default)
    peerStates*: Table[string, PeerBlockState] ## Per-peer tracking
    ibdActive*: bool                           ## True during initial block download
    lastUtxoFlush*: int32                      ## Height of last UTXO flush
    blocksProcessed*: int                      ## Total blocks processed
    startTime*: SyncTime                       ## IBD start time for stats

# =============================================================================
# The active chain tip — ONE source of truth
# =============================================================================
#
# Bitcoin Core keeps the active chain in exactly one place (`m_chain`), moves it
# only by ConnectTip / DisconnectTip under cs_main, and net_processing reads it
# from chainman on every message (`m_chainman.ActiveChain().Tip()`); nothing
# caches it. nimrod's SyncManager used to keep its own copy, written only by
# sync's own connects, so an RPC connect (submitblock / generate*) left it stale
# (the next P2P block "did not connect"), and the syncLoop "tip mismatch" arm
# wrote that stale view BACK into ChainState without disconnecting anything.
# With a ChainState attached the tip is now read from it, under the chain lock
# (the main thread holds it outside chronos hand-offs). The setters only apply
# to a SyncManager without one; with one, the tip moves by connect/disconnect.

proc chainTip*(sm: SyncManager): BlockHash {.inline.} =
  if sm.chainState != nil: sm.chainState.bestBlockHash
  else: sm.chainTipNoState

proc chainTipHeight*(sm: SyncManager): int32 {.inline.} =
  if sm.chainState != nil: sm.chainState.bestHeight
  else: sm.chainTipHeightNoState

proc `chainTip=`*(sm: SyncManager, h: BlockHash) {.inline.} =
  if sm.chainState == nil: sm.chainTipNoState = h

proc `chainTipHeight=`*(sm: SyncManager, h: int32) {.inline.} =
  if sm.chainState == nil: sm.chainTipHeightNoState = h

proc reconcileActiveChain*(sm: SyncManager): bool {.gcsafe, raises: [].}

# =============================================================================
# Out-of-order block buffer byte accounting
# =============================================================================

proc compactSizeLen(v: uint64): int {.inline, gcsafe, raises: [].} =
  if v < 0xFD'u64: 1
  elif v <= 0xFFFF'u64: 3
  elif v <= 0xFFFFFFFF'u64: 5
  else: 9

proc serializedBlockBytes*(blk: Block): int {.gcsafe, raises: [].} =
  ## Exact wire-serialized byte size of `blk` (including witness data),
  ## matching `serialize(blk).len` without allocating a temporary buffer.
  result = 80 + compactSizeLen(uint64(blk.txs.len))
  for tx in blk.txs:
    let hasWitness = tx.isSegwit()
    result += 4 # version
    if hasWitness:
      result += 2 # segwit marker + flag
    result += compactSizeLen(uint64(tx.inputs.len))
    for inp in tx.inputs:
      result += 40 + compactSizeLen(uint64(inp.scriptSig.len)) + inp.scriptSig.len
    result += compactSizeLen(uint64(tx.outputs.len))
    for outp in tx.outputs:
      result += 8 + compactSizeLen(uint64(outp.scriptPubKey.len)) + outp.scriptPubKey.len
    if hasWitness:
      for i in 0 ..< tx.inputs.len:
        if i < tx.witnesses.len:
          result += compactSizeLen(uint64(tx.witnesses[i].len))
          for item in tx.witnesses[i]:
            result += compactSizeLen(uint64(item.len)) + item.len
        else:
          result += 1 # compactSize(0)
    result += 4 # lockTime

proc receivedBlocksBudget*(sm: SyncManager): int {.inline, gcsafe, raises: [].} =
  if sm.maxReceivedBlockBytes > 0: sm.maxReceivedBlockBytes
  else: MaxReceivedBlockBytes

proc receivedBlocksAtCap*(sm: SyncManager): bool {.inline, gcsafe, raises: [].} =
  sm.receivedBlockBytes >= sm.receivedBlocksBudget()

proc addReceivedBlock(sm: SyncManager, height: int32, blk: Block,
                      sizeBytes: int) {.gcsafe, raises: [].} =
  let prev = sm.receivedBlockSizes.getOrDefault(height, 0)
  if prev > 0:
    sm.receivedBlockBytes = max(0, sm.receivedBlockBytes - prev)
  sm.receivedBlocks[height] = blk
  sm.receivedBlockSizes[height] = sizeBytes
  sm.receivedBlockBytes += sizeBytes

proc delReceivedBlock(sm: SyncManager, height: int32) {.gcsafe, raises: [].} =
  let prev = sm.receivedBlockSizes.getOrDefault(height, 0)
  if prev > 0:
    sm.receivedBlockBytes = max(0, sm.receivedBlockBytes - prev)
  sm.receivedBlockSizes.del(height)
  sm.receivedBlocks.del(height)

proc clearReceivedBlocks(sm: SyncManager) {.gcsafe, raises: [].} =
  sm.receivedBlocks.clear()
  sm.receivedBlockSizes.clear()
  sm.receivedBlockBytes = 0

# =============================================================================
# 256-bit arithmetic for proof of work calculations
# =============================================================================

var headerWorkEvals* {.threadvar.}: int
  ## Count of per-header work evaluations (calculateWork, and the
  ## getBlockProof sums in classifyHeaderBatch). Test instrument only: lets a
  ## test assert that the work at an active ancestor is read, not recomputed
  ## from genesis (tests/test_cffix_header_work_cache.nim).

proc calculateWork*(bits: uint32): array[32, byte] =
  ## Calculate work for a block: 2^256 / (target+1)
  ## This represents the expected number of hashes to find this block
  inc headerWorkEvals
  let target = compactToTarget(bits)

  # Check for zero target (invalid)
  var isZero = true
  for b in target:
    if b != 0:
      isZero = false
      break
  if isZero:
    return default(array[32, byte])

  # We need to compute 2^256 / (target + 1)
  # Since we're dealing with 256-bit numbers, we use long division

  # First, compute target + 1
  var targetPlusOne: array[32, byte]
  var carry: uint16 = 1
  for i in 0 ..< 32:
    let sum = uint16(target[i]) + carry
    targetPlusOne[i] = byte(sum and 0xFF)
    carry = sum shr 8

  # If carry overflowed (target was 2^256-1), result is 1
  if carry != 0:
    result[0] = 1
    return result

  # Now divide 2^256 by targetPlusOne
  # We represent 2^256 as [0, 0, ..., 0, 1] (256 zeros followed by a 1)
  # This is equivalent to having the dividend be a 33-byte number where
  # the first 32 bytes are 0 and the 33rd byte is 1

  # Long division algorithm
  var dividend: array[33, byte]
  dividend[32] = 1 # This represents 2^256

  # Result will be 32 bytes
  var remainder: array[33, byte]

  # Process from most significant byte
  for i in countdown(32, 0):
    # Shift remainder left by 8 bits and add next byte of dividend
    for j in countdown(32, 1):
      remainder[j] = remainder[j - 1]
    remainder[0] = dividend[i]

    if i < 32: # Result bytes are for indices 0..31
      # Find how many times targetPlusOne fits into remainder
      var quotient: byte = 0
      while true:
        # Check if remainder >= targetPlusOne
        var ge = true
        for k in countdown(32, 0):
          let rByte = if k < 33: remainder[k] else: 0'u8
          let tByte = if k < 32: targetPlusOne[k] else: 0'u8
          if rByte < tByte:
            ge = false
            break
          elif rByte > tByte:
            break

        if not ge:
          break

        # Subtract targetPlusOne from remainder
        var borrow: int16 = 0
        for k in 0 ..< 32:
          let diff = int16(remainder[k]) - int16(targetPlusOne[k]) - borrow
          if diff < 0:
            remainder[k] = byte((diff + 256) and 0xFF)
            borrow = 1
          else:
            remainder[k] = byte(diff)
            borrow = 0
        if borrow != 0:
          remainder[32] = byte(int16(remainder[32]) - 1)

        quotient += 1
        if quotient == 255:
          break # Prevent infinite loop

      result[i] = quotient

proc addWork*(a, b: array[32, byte]): array[32, byte] =
  ## Add two 256-bit work values
  var carry: uint16 = 0
  for i in 0 ..< 32:
    let sum = uint16(a[i]) + uint16(b[i]) + carry
    result[i] = byte(sum and 0xFF)
    carry = sum shr 8

proc subtractWork*(a, b: array[32, byte]): array[32, byte] =
  ## Subtract two 256-bit work values (a - b). Caller must ensure a >= b.
  var borrow: int16 = 0
  for i in 0 ..< 32:
    let diff = int16(a[i]) - int16(b[i]) - borrow
    if diff < 0:
      result[i] = byte(diff + 256)
      borrow = 1
    else:
      result[i] = byte(diff)
      borrow = 0

proc compareWork*(a, b: array[32, byte]): int =
  ## Compare two 256-bit work values
  ## Returns: -1 if a < b, 0 if a == b, 1 if a > b
  for i in countdown(31, 0):
    if a[i] < b[i]:
      return -1
    elif a[i] > b[i]:
      return 1
  0

proc isZeroWork*(w: array[32, byte]): bool =
  for b in w:
    if b != 0:
      return false
  true

# =============================================================================
# HeaderChain management
# =============================================================================

proc initHeaderChain*(): HeaderChain =
  HeaderChain(
    headers: @[],
    byHash: initTable[BlockHash, int](),
    tip: BlockHash(default(array[32, byte])),
    tipHeight: -1,
    totalWork: default(array[32, byte]),
    sideHeaders: initTable[BlockHash, SideHeader]()
  )

proc initHeaderChain*(genesisHeader: BlockHeader,
    genesisHash: BlockHash): HeaderChain =
  ## Initialize header chain with genesis block
  result = initHeaderChain()
  result.headers.add(genesisHeader)
  result.hashes.add(genesisHash)
  result.byHash[genesisHash] = 0
  result.tip = genesisHash
  result.tipHeight = 0
  result.totalWork = calculateWork(genesisHeader.bits)
  result.cumWork.add(result.totalWork)

proc cachedWorkAt(hc: HeaderChain, idx: int): Option[array[32, byte]] =
  ## Cumulative work through active slot `idx`, if the per-height cache is
  ## consistent with the header seq. none -> caller must compute it.
  if hc.cumWork.len == hc.headers.len and idx >= 0 and idx < hc.cumWork.len:
    some(hc.cumWork[idx])
  else:
    none(array[32, byte])

proc appendActiveHeader*(hc: var HeaderChain, header: BlockHeader,
                         hash: BlockHash, height: int32) =
  ## Extend the active header chain by one header: seq slot, hash index,
  ## cumulative work and the per-height work cache move together.
  let idx = hc.headers.len
  let cacheOk = hc.cumWork.len == idx
  hc.headers.add(header)
  hc.hashes.add(hash)
  hc.byHash[hash] = idx
  let hw = calculateWork(header.bits)
  hc.totalWork = addWork(hc.totalWork, hw)
  if cacheOk:
    hc.cumWork.add(if idx == 0: hw else: addWork(hc.cumWork[idx - 1], hw))
  hc.tip = hash
  hc.tipHeight = height

proc hasHeader*(hc: HeaderChain, hash: BlockHash): bool =
  hash in hc.byHash

proc getHeader*(hc: HeaderChain, hash: BlockHash): Option[BlockHeader] =
  if hash in hc.byHash:
    some(hc.headers[hc.byHash[hash]])
  else:
    none(BlockHeader)

proc getHeaderByHeight*(hc: HeaderChain, height: int32): Option[BlockHeader] =
  ## Height-index lookup that treats snapshot-graft holes as missing.
  ## After assumeUTXO boot the seq is pre-sized to tipHeight+1 so index==height
  ## still holds for the grafted suffix, but the gap below the tail is empty
  ## and must not be returned as a real header.
  if height < 0 or height >= int32(hc.headers.len) or
      height >= int32(hc.hashes.len):
    return none(BlockHeader)
  let h = hc.hashes[height]
  if hc.byHash.getOrDefault(h, -1) != int(height):
    return none(BlockHeader)
  some(hc.headers[height])

proc getHashByHeight*(hc: HeaderChain, height: int32): Option[BlockHash] =
  if height < 0 or height >= int32(hc.hashes.len):
    return none(BlockHash)
  let h = hc.hashes[height]
  if hc.byHash.getOrDefault(h, -1) != int(height):
    return none(BlockHash)
  some(h)

proc getHeight*(hc: HeaderChain, hash: BlockHash): Option[int32] =
  ## Look up the height of a block by its hash
  if hash in hc.byHash:
    some(int32(hc.byHash[hash]))
  else:
    none(int32)

# -----------------------------------------------------------------------------
# Fork-aware resolution (Part 1: competing-branch / reorg support)
#
# A header that branches BELOW the active tip cannot be resolved by the linear
# active-chain helpers above (they only walk `headers`/`hashes` by height).
# These helpers resolve a parent against BOTH the active chain and the
# `sideHeaders` fork map, mirroring how Bitcoin Core's single CBlockIndex map
# holds active + fork headers together.
# -----------------------------------------------------------------------------

proc hasAnyHeader*(hc: HeaderChain, hash: BlockHash): bool =
  ## True if `hash` is known either on the active chain or as a fork header.
  hash in hc.byHash or hash in hc.sideHeaders

proc resolveParentWork*(hc: HeaderChain,
                        prevHash: BlockHash): Option[tuple[height: int32,
                                                           totalWork: array[32, byte]]] =
  ## Resolve the parent of an incoming fork header to its (height, cumulative
  ## work) using either the active chain or the sideHeaders map.  Returns none
  ## if the parent is not known at all (genuine orphan).
  ##
  ## For an active-chain parent the cumulative work is summed from genesis with
  ## the SAME canonical work path (`calculateWork`/`addWork`) that builds
  ## `headerChain.totalWork`, so a fork's totalWork is directly comparable to
  ## the active chain's totalWork (Core nChainWork parity, one work path).
  if prevHash in hc.byHash:
    let idx = hc.byHash[prevHash]
    if idx == int(hc.tipHeight):
      return some((height: int32(idx), totalWork: hc.totalWork))
    # Core reads pindexPrev->nChainWork; the per-height cache is that read.
    let cached = hc.cachedWorkAt(idx)
    if cached.isSome:
      return some((height: int32(idx), totalWork: cached.get()))
    if len(hc.byHash) == hc.headers.len:
      var w: array[32, byte]
      for i in 0 .. idx:
        w = addWork(w, calculateWork(hc.headers[i].bits))
      return some((height: int32(idx), totalWork: w))
    # Snapshot-grafted chain: do not sum through the hole. Walk back from
    # the tip, subtracting filled headers' work.
    var w = hc.totalWork
    var i = int(hc.tipHeight)
    while i > idx:
      if i < hc.hashes.len and hc.byHash.getOrDefault(hc.hashes[i], -1) == i:
        w = subtractWork(w, calculateWork(hc.headers[i].bits))
      dec i
    return some((height: int32(idx), totalWork: w))
  if prevHash in hc.sideHeaders:
    let sh = hc.sideHeaders[prevHash]
    return some((height: sh.height, totalWork: sh.totalWork))
  none(tuple[height: int32, totalWork: array[32, byte]])

proc heaviestSideTip*(hc: HeaderChain): Option[SideHeader] =
  ## Return the fork header (if any) whose cumulative work is the greatest
  ## among all sideHeaders.  This is the candidate competing-chain tip that
  ## requestBlocks walks down to discover the bodies it must fetch.
  var best: Option[SideHeader] = none(SideHeader)
  for sh in hc.sideHeaders.values:
    if best.isNone or compareWork(sh.totalWork, best.get().totalWork) > 0:
      best = some(sh)
  best

# =============================================================================
# bad-diffbits AT HEADER ADMISSION  (Bitcoin Core validation.cpp:4083-4089)
#
# THE RULE.  ContextualCheckBlockHeader's FIRST check — before time-too-old,
# before the BIP94 timewarp floor, before bad-version:
#
#     assert(pindexPrev != nullptr);                              // :4083
#     const int nHeight = pindexPrev->nHeight + 1;                // :4084
#     if (block.nBits != GetNextWorkRequired(pindexPrev, &block, consensusParams))
#         return state.Invalid(..., "bad-diffbits", ...);         // :4088-4089
#
# and Core runs it for EVERY header, active-extension or competing fork, on
# EVERY network, from AcceptBlockHeader (validation.cpp:4224).
#
# This is NOT the high-hash check.  CheckBlockHeader (validation.cpp:3832 ->
# CheckProofOfWork) only proves the hash meets the target the header ITSELF
# declares — for a difficulty-1 claim that is almost no work at all.  The gate
# here compares the DECLARED nBits against the REQUIRED nBits.  Without it a
# peer can hand us an arbitrarily long difficulty-1 header chain, which is
# exactly the unbounded block-index growth Core documents at
# validation.cpp:4076-4078 (bitcoincore.org/en/2024/07/03/disclose-header-spam).
#
# WHAT WAS WRONG HERE (pre-fix):
#   * the FORK arm (acceptForkHeader) ran no nBits check at all, on any
#     network — a below-tip branch of difficulty-1 headers was admitted 2000
#     at a time into an unbounded `sideHeaders` Table and persisted to RocksDB;
#   * the ACTIVE arm delegated the non-retarget case on testnet3/testnet4 to
#     `permittedDifficultyTransition`, which returns `true` UNCONDITIONALLY
#     when powAllowMinDifficultyBlocks (pow.nim:216-217).  That proc is a
#     faithful port of Core pow.cpp:89-91, but Core only uses it as the
#     PRESYNC commitment heuristic (headerssync.cpp:189,237) and NEVER as the
#     admission gate — so any nBits was accepted at any non-retarget height;
#   * the whole retarget check was skipped when `params.network == Regtest`,
#     while Core enforces bad-diffbits on regtest too.
#
# ANCESTOR RESOLUTION — POINTER WALK ONLY.  Core resolves retarget ancestors
# with CBlockIndex::GetAncestor / pprev (pow.cpp:33, pow.cpp:44), i.e. by
# following parent POINTERS.  The resolution below does the same: every hop is
# `lookupHeaderByHash(cur.header.prevBlock)`.  It NEVER indexes by a height
# number.  A height->hash / height->header index (`hc.headers[h]`,
# `hc.hashes[h]`, `chainDb.getBlockHashByHeight`) describes OUR ACTIVE CHAIN,
# not the candidate's ancestry, and does not contain entries above the
# validated tip — consulting it at a boundary hands back an unrelated block,
# so the honest header is rejected and an attacker who matched the poisoned
# answer is ADMITTED.  (The pre-fix `validateDifficultyRetarget` read
# `hc.headers[prevHeight]` / `hc.headers[intervalStart]`; it was sound only by
# accident of its caller having already proved active-tip extension.)
#
# "INVALID" vs "WE CANNOT EVALUATE".  Core has no unresolvable case: a header
# whose parent is absent is rejected as "prev-blk-not-found"
# (validation.cpp:4215-4217) BEFORE ContextualCheckBlockHeader, which then
# asserts pindexPrev != nullptr.  nimrod's in-memory index CAN be short of an
# ancestor the rule needs (a fork header stored before a restart, a
# snapshot-truncated header chain).  That is OUR gap, not evidence of peer
# misbehaviour, so it gets its own outcome: drop the header, ask for the
# bridging headers, apply NO peer penalty.
# =============================================================================

type
  DiffbitsOutcome* = enum
    ## Verdict of the Core validation.cpp:4088 gate for a single header.
    dboOk          ## header.nBits == GetNextWorkRequired -> gate passed
    dboBadDiffbits ## header.nBits != GetNextWorkRequired -> header is
                   ## INVALID; rejecting it (and penalising the sender) is
                   ## fair.  Core token: "bad-diffbits".
    dboUnevaluable ## an ancestor the rule needs is not in OUR index, so we
                   ## cannot compute the required nBits.  The header is NOT
                   ## known-invalid — drop it, request the bridging headers,
                   ## and do NOT penalise the peer.

const HeaderErrCannotEvaluate* = "cannot-evaluate-diffbits"
  ## `validateHeader` error token for dboUnevaluable.  Callers MUST treat this
  ## as "our gap", never as peer misbehaviour (see `isUnevaluableHeaderError`).

proc isUnevaluableHeaderError*(err: string): bool {.inline.} =
  ## True when `validateHeader`'s rejection means "we could not evaluate the
  ## rule", not "the header is invalid".  Never ban/penalise on this.
  err == HeaderErrCannotEvaluate

proc lookupHeaderByHash*(hc: HeaderChain, hash: BlockHash):
    Option[tuple[header: BlockHeader, height: int32]] =
  ## Resolve a header BY HASH across the active chain and the competing-fork
  ## map — nimrod's equivalent of Core's single CBlockIndex map lookup
  ## (m_block_index.find(hash), validation.cpp:4214).
  ##
  ## The active chain is a flat seq whose position IS the height, so the index
  ## returned by `byHash` doubles as the height.  Note the direction: the array
  ## slot is derived FROM THE HASH.  This is a hash lookup, not a height
  ## lookup; no caller passes a height number in.
  if hash in hc.byHash:
    let idx = hc.byHash[hash]
    if idx >= 0 and idx < hc.headers.len:
      return some((header: hc.headers[idx], height: int32(idx)))
  if hash in hc.sideHeaders:
    let sh = hc.sideHeaders[hash]
    return some((header: sh.header, height: sh.height))
  none(tuple[header: BlockHeader, height: int32])

proc requiredBitsForHeader*(hc: HeaderChain, header: BlockHeader,
                            params: ConsensusParams):
    tuple[outcome: DiffbitsOutcome, required: uint32] =
  ## Compute GetNextWorkRequired for `header` against ITS OWN parent chain.
  ##
  ## Reuses `pow.getNextWorkRequired` (pow.nim:124-183) — the existing,
  ## Core-faithful, separately-tested retarget implementation (min-difficulty
  ## rule, walk-back to the last non-powLimit ancestor, BIP94 first-block-bits
  ## anchoring).  No consensus math is re-implemented here; this proc only
  ## supplies the parent and the ancestor walk.
  ##
  ## Height comes from the RESOLVED PARENT (`parent.height + 1` inside
  ## pow.getNextWorkRequired via `lastIndex.height + 1`, mirroring
  ## validation.cpp:4084) — never from a batch counter or queue position.
  let parentOpt = hc.lookupHeaderByHash(header.prevBlock)
  if parentOpt.isNone:
    # Core would already have rejected this as "prev-blk-not-found"; for us it
    # may simply be an ancestor we have not stored.  Not our call to make here.
    return (dboUnevaluable, 0'u32)
  let parent = parentOpt.get()

  # `hc` is captured through a pointer so the closure environment does not copy
  # the whole header chain (seq + tables) on every header.  The closure never
  # escapes this proc — getNextWorkRequired calls it synchronously.
  let hcp = unsafeAddr hc
  var resolveFailed = false

  proc getAncestor(idx: pow.BlockIndex, targetHeight: int32): pow.BlockIndex =
    ## Core CBlockIndex::GetAncestor, done by PREV-POINTER hops.
    ## Each step follows `cur.header.prevBlock`; nothing is looked up by
    ## height.  A missing link sets `resolveFailed` (checked by the caller)
    ## and returns a stub AT the requested height purely so the callers' loops
    ## terminate — the stub value is never trusted, because any resolveFailed
    ## forces dboUnevaluable below.
    var cur = idx
    while cur.height > targetHeight:
      let up = hcp[].lookupHeaderByHash(cur.header.prevBlock)
      if up.isNone or up.get().height >= cur.height:
        resolveFailed = true
        return pow.BlockIndex(height: targetHeight,
                              header: default(BlockHeader),
                              hash: default(BlockHash))
      let p = up.get()
      cur = pow.BlockIndex(height: p.height, header: p.header,
                           hash: cur.header.prevBlock)
    cur

  let powPrev = pow.BlockIndex(height: parent.height, header: parent.header,
                               hash: header.prevBlock)
  let powParams = headerssync.toPowParams(params)

  # `pow.GetAncestorFn` carries no `raises` annotation, so the compiler cannot
  # prove this call is exception-free and the effect would leak all the way up
  # into the async `handleHeaders`.  The walk itself is pure seq/Table reads and
  # arithmetic; if anything ever did escape, the only safe reading is "we could
  # not evaluate the rule" — fail closed on the header, never on the peer.
  # The `cast(gcsafe)` is for the same reason: an unannotated `proc` type is
  # assumed neither gcsafe nor raises-free.  `getAncestor` touches only the
  # header chain handed in and its own locals — no globals, no thread-shared
  # state — so the cast asserts something the walk genuinely satisfies.
  var required = 0'u32
  {.cast(gcsafe).}:
    try:
      required = pow.getNextWorkRequired(powPrev, header.timestamp, powParams,
                                         getAncestor)
    except Exception:
      resolveFailed = true

  if resolveFailed:
    return (dboUnevaluable, 0'u32)
  (dboOk, required)

proc checkHeaderDiffbits*(hc: HeaderChain, header: BlockHeader,
                          params: ConsensusParams): DiffbitsOutcome =
  ## Bitcoin Core validation.cpp:4086-4089 — the bad-diffbits gate.
  ## `if (block.nBits != GetNextWorkRequired(pindexPrev, &block, params))`.
  let r = hc.requiredBitsForHeader(header, params)
  if r.outcome != dboOk:
    return r.outcome
  if header.bits != r.required:
    return dboBadDiffbits
  dboOk

# =============================================================================
# Header validation
# =============================================================================

proc validateHeaderPoW*(header: BlockHeader): bool =
  ## Check that the header hash meets its difficulty target
  let headerBytes = serialize(header)
  let hash = BlockHash(doubleSha256(headerBytes))
  hashMeetsTarget(hash, header.bits)

proc checkHeadersBatchPoW*(headers: seq[BlockHeader],
                           params: ConsensusParams): string =
  ## Core PeerManagerImpl::CheckHeadersPoW (net_processing.cpp:2617-2681):
  ## HasValidProofOfWork (CheckProofOfWork per header: target in range and
  ## <= powLimit, hash <= target), then CheckHeadersAreContinuous (each
  ## header's prevBlock is the previous header's hash).  Returns "" when the
  ## batch passes, else Core's Misbehaving message.
  let powParams = headerssync.toPowParams(params)
  var hashes = newSeqOfCap[BlockHash](headers.len)
  for h in headers:
    let hash = BlockHash(doubleSha256(serialize(h)))
    if not checkProofOfWork(hash, h.bits, powParams):
      return "header with invalid proof of work"
    hashes.add(hash)
  for i in 1 ..< headers.len:
    if headers[i].prevBlock != hashes[i - 1]:
      return "non-continuous headers sequence"
  ""

proc validateHeaderChainLink*(header: BlockHeader,
    prevHeader: BlockHeader): bool =
  ## Check that header links correctly to previous header (recomputes hash)
  let prevBytes = serialize(prevHeader)
  let prevHash = BlockHash(doubleSha256(prevBytes))
  header.prevBlock == prevHash

proc validateHeaderChainLinkByHash*(header: BlockHeader,
    prevHash: BlockHash): bool =
  ## Check that header links correctly to previous header using stored hash
  header.prevBlock == prevHash

proc getMedianTimePastFromChain*(hc: HeaderChain, height: int32): uint32 =
  ## BIP113 MTP of the header at `height` — Core CBlockIndex::GetMedianTimePast
  ## (chain.h:233-245): last min(MedianTimeSpan=11, n) timestamps, sorted,
  ## return index len/2.
  ##
  ## Snapshot-grafted chains pre-size `headers`/`hashes` with holes below the
  ## tail; `getHeaderByHeight` skips those. When `hashes` does not cover `h`
  ## (a headers-only HeaderChain), read `headers[h]` directly. 22a60b8 routed
  ## every lookup through getHeaderByHeight, so a dense 11-header window with
  ## empty hashes returned MTP 0 instead of the median.
  var window: seq[BlockHeader]
  if height < 0:
    return 0
  let startHeight = max(0, height - MedianTimeSpan + 1)
  for h in startHeight .. height:
    if h >= int32(hc.headers.len):
      continue
    if h < int32(hc.hashes.len):
      let hdr = hc.getHeaderByHeight(h)
      if hdr.isSome:
        window.add(hdr.get())
    else:
      window.add(hc.headers[h])
  getMedianTimePast(window)

proc validateHeaderMTP*(header: BlockHeader, hc: HeaderChain,
    height: int32): bool =
  ## Validate that header timestamp is greater than MTP of previous 11 blocks
  if height == 0:
    return true # Genesis has no MTP requirement

  let mtp = getMedianTimePastFromChain(hc, height - 1)
  header.timestamp > mtp

proc validateDifficultyRetarget*(header: BlockHeader, hc: HeaderChain,
                                  height: int32,
                                      params: ConsensusParams): bool =
  ## DEPRECATED — kept only so out-of-tree callers keep compiling.
  ##
  ## This used to be the header path's difficulty check, and it was wrong twice
  ## over:  (a) it resolved the retarget base through the HEIGHT INDEX
  ## (`hc.headers[prevHeight]`, `hc.headers[intervalStart]`), which describes
  ## our ACTIVE chain rather than the candidate header's own ancestry, and
  ## (b) on powAllowMinDifficultyBlocks networks it delegated the non-retarget
  ## case to `permittedDifficultyTransition`, which returns `true`
  ## unconditionally there (pow.nim:216-217) — Core uses that proc only as the
  ## PRESYNC heuristic (headerssync.cpp:189,237), never as the admission gate.
  ##
  ## It now forwards to the single pointer-walk implementation so there is only
  ## one copy of the rule.  Note the collapse of dboUnevaluable to `false`:
  ## that is why this wrapper must NOT be used for admission decisions — the
  ## admission path needs to tell "invalid header" apart from "we cannot
  ## evaluate the rule".  Use `checkHeaderDiffbits` instead.
  if height == 0:
    return true # Genesis has no parent to measure against.
  checkHeaderDiffbits(hc, header, params) == dboOk

# =============================================================================
# ContextualCheckBlockHeader gates 2-5 AT HEADER ADMISSION
# (Bitcoin Core validation.cpp:4091-4118)
#
# Core runs ContextualCheckBlockHeader from AcceptBlockHeader for EVERY header,
# active-tip extension and competing fork alike.  After bad-diffbits (above)
# come time-too-old (:4092), the BIP94 timewarp floor (:4102), time-too-new
# (:4108) and bad-version (:4113).  The fork arm used to run none of them and
# the active arm skipped timewarp and bad-version, so such headers were stored
# in `sideHeaders`/`byHash` and written to RocksDB as header-only rows.
#
# The rules themselves are not re-implemented here: they are
# validation.contextualCheckBlockHeaderEx, which takes the chain-derived
# inputs (parent header, MTP) explicitly.  This file supplies those inputs
# from THE CANDIDATE'S OWN ANCESTRY (prev-pointer hops), and pins Ex's nBits
# gate to the header's own nBits because bad-diffbits has already been
# decided by `checkHeaderDiffbits` over the real pointer walk (Ex's own
# ancestor model is a synthetic one meant for the differential shim).
# =============================================================================

type
  HeaderContextOutcome* = enum
    hcoOk          ## gates 2-5 passed
    hcoTimeTooOld  ## nTime <= parent's MTP — Core "time-too-old"
    hcoTimewarp    ## BIP94 floor — Core "time-timewarp-attack"
    hcoTimeTooNew  ## nTime > now + 2h — Core "time-too-new" (BLOCK_TIME_FUTURE:
                   ## not punished by Core, net_processing.cpp:1943)
    hcoBadVersion  ## obsolete nVersion — Core "bad-version"

const
  HeaderErrTimeTooOld* = "timestamp not greater than MTP"
  HeaderErrTimewarp* = "time-timewarp-attack"
  HeaderErrTimeTooNew* = "time-too-new"
    ## `validateHeader` error token for a header whose nTime is more than
    ## MAX_FUTURE_BLOCK_TIME ahead of our clock — Core's BLOCK_TIME_FUTURE
    ## "time-too-new" (validation.cpp:4108).  The header is not known-invalid:
    ## it may become acceptable once our clock catches up, and our clock may be
    ## the wrong one.  Core's MaybePunishNodeForBlock therefore does not punish
    ## it (net_processing.cpp:1943, `case BLOCK_TIME_FUTURE: break;`).
  HeaderErrBadVersion* = "bad-version"

proc isNoPunishHeaderError*(err: string): bool {.inline.} =
  ## True when `validateHeader`'s rejection must drop the header WITHOUT a
  ## misbehaviour penalty.  Covers time-too-new only; the unevaluable-diffbits
  ## case has its own handling (`isUnevaluableHeaderError`, it also asks for
  ## the bridging headers).
  err == HeaderErrTimeTooNew

proc medianTimePastByAncestry*(hc: HeaderChain, hash: BlockHash): Option[uint32] =
  ## Core CBlockIndex::GetMedianTimePast (chain.h) of the header `hash`:
  ## the median of it and up to 10 of its ancestors, reached by following
  ## prev POINTERS across the active chain and `sideHeaders` — never by
  ## height, which at a fork describes a different branch.  `none` when an
  ## ancestor the window needs is not in our index (our gap, not the peer's).
  var window: seq[BlockHeader]
  var cur = hc.lookupHeaderByHash(hash)
  while window.len < MedianTimeSpan:
    if cur.isNone:
      return none(uint32)
    let c = cur.get()
    window.add(c.header)
    if c.height == 0:
      break
    let up = hc.lookupHeaderByHash(c.header.prevBlock)
    if up.isSome and up.get().height >= c.height:
      return none(uint32)
    cur = up
  some(getMedianTimePast(window))

proc checkHeaderContext*(header: BlockHeader, height: int32,
                         prevHeader: BlockHeader, prevHash: BlockHash,
                         mtp: uint32, params: ConsensusParams,
                         nowSec: int64 = 0): HeaderContextOutcome =
  ## ContextualCheckBlockHeader gates 2-5 in Core's order.  `prevHeader`,
  ## `prevHash` and `mtp` must describe the candidate's OWN parent.
  ## `nowSec` = 0 means the wall clock.
  # Ex's synthetic getAncestor closure can raise, and its effect is inferred
  # into this proc even though the pinned nBits means it is never called; the
  # async handleHeaders cannot carry an unlisted raise.  If anything did
  # escape, fail closed on the header (same reasoning as requiredBitsForHeader).
  var r: ValidationResult[void]
  {.cast(gcsafe).}:
    try:
      r = contextualCheckBlockHeaderEx(header, height, prevHeader, prevHash,
                                       mtp, params,
                                       expectedBitsOverride = int64(header.bits))
    except Exception:
      return hcoBadVersion
  var badVersion = false
  if not r.isOk:
    case r.error
    of veBadTimestamp:
      return hcoTimeTooOld
    of veTimeWarpAttack:
      return hcoTimewarp
    of veBadBlockVersion:
      # Core checks time-too-new (:4108) BEFORE bad-version (:4113).
      badVersion = true
    else:
      # Gate 1 was pinned to the header's own nBits, so Ex cannot return
      # anything else; treat a surprise as invalid rather than admit it.
      return hcoBadVersion
  let now = if nowSec != 0: nowSec else: getTime().toUnix()
  if int64(header.timestamp) > now + int64(MaxFutureBlockTime):
    return hcoTimeTooNew
  if badVersion:
    return hcoBadVersion
  hcoOk

proc validateHeader*(header: BlockHeader, hc: HeaderChain, height: int32,
                     params: ConsensusParams,
                     minPowChecked: bool = true): tuple[valid: bool,
                         error: string] =
  ## Full header validation
  ##
  ## minPowChecked: true if the PRESYNC anti-DoS pipeline has already
  ##   confirmed that the claimed chain work meets params.minimumChainWork.
  ##   Pass false for headers from random peers before PRESYNC completes.
  ##   Reference: validation.cpp:4229 — `if (!min_pow_checked)`.

  # G8 (W97): too-little-chainwork gate.
  # Reject if PRESYNC has not validated the work AND the network has a
  # non-zero minimumChainWork threshold (regtest sets it to all-zeros).
  if not minPowChecked:
    var isZeroMinWork = true
    for b in params.minimumChainWork:
      if b != 0:
        isZeroMinWork = false
        break
    if not isZeroMinWork:
      return (false, "too-little-chainwork")

  # Check proof of work
  if not validateHeaderPoW(header):
    return (false, "invalid proof of work")

  # Check chain linkage for non-genesis.
  # Core's "prev-blk-not-found" (validation.cpp:4215-4217) — the lookup that
  # runs BEFORE ContextualCheckBlockHeader and is what lets Core assert
  # pindexPrev != nullptr at validation.cpp:4083.  This is the ACTIVE-arm
  # variant: the header must extend our current tip.  (The height index is
  # used here only to name "our tip"; it plays no part in resolving the
  # candidate's retarget ancestors below.)
  if height > 0:
    let prevHashOpt = hc.getHashByHeight(height - 1)
    if prevHashOpt.isNone:
      return (false, "previous header not found")

    let prevHash = prevHashOpt.get()
    if not validateHeaderChainLinkByHash(header, prevHash):
      return (false, "header does not link to previous")

    # ------------------------------------------------------------------
    # ContextualCheckBlockHeader, in Bitcoin Core's order.
    # ------------------------------------------------------------------

    # Gate 1 — bad-diffbits.  THE FIRST contextual check, validation.cpp:4086-4089,
    # ahead of time-too-old / BIP94 timewarp / time-too-new / bad-version.
    # Ancestors resolved by prev-pointer hops, never by height (see
    # `requiredBitsForHeader`).
    case checkHeaderDiffbits(hc, header, params)
    of dboOk:
      discard
    of dboBadDiffbits:
      # The header IS invalid — Core's "bad-diffbits" / BLOCK_INVALID_HEADER.
      return (false, "bad-diffbits")
    of dboUnevaluable:
      # WE cannot evaluate the rule (an ancestor is missing from our index).
      # Not a peer offence: the caller must drop without penalty.
      return (false, HeaderErrCannotEvaluate)

    # Gates 2-5 — time-too-old (:4092), BIP94 timewarp (:4102), time-too-new
    # (:4108), bad-version (:4113).  This arm only admits a header that
    # extends our tip, so the tip IS the candidate's parent and the height
    # index up to it IS the candidate's ancestry (the MTP read below is the
    # one this arm has always used, which also copes with snapshot-grafted
    # chains whose lower heights are holes).
    let parentOpt = hc.lookupHeaderByHash(prevHash)
    if parentOpt.isNone:
      return (false, HeaderErrCannotEvaluate)
    let mtp = getMedianTimePastFromChain(hc, height - 1)
    case checkHeaderContext(header, height, parentOpt.get().header, prevHash,
                            mtp, params)
    of hcoOk: discard
    of hcoTimeTooOld: return (false, HeaderErrTimeTooOld)
    of hcoTimewarp: return (false, HeaderErrTimewarp)
    of hcoTimeTooNew: return (false, HeaderErrTimeTooNew)
    of hcoBadVersion: return (false, HeaderErrBadVersion)
    return (true, "")

  # Height 0 (genesis) has no parent: only time-too-new applies.
  let now = getTime().toUnix().uint32
  if header.timestamp > now + uint32(MaxFutureBlockTime):
    return (false, HeaderErrTimeTooNew)

  (true, "")

# =============================================================================
# SyncManager
# =============================================================================

proc loadHeaderChainFromDb*(chainDb: ChainDb,
                            params: ConsensusParams): HeaderChain =
  ## Reconstruct the in-memory header chain from the persisted block index.
  ##
  ## The header chain is otherwise NOT persisted: every restart re-initialised
  ## it to genesis only (`tipHeight == 0`) even though the block chainstate was
  ## hundreds of thousands of blocks ahead.  nimrod then had to re-sync every
  ## header from genesis on each restart — a multi-hour operation that, on
  ## mainnet, also tripped the W97/W162 anti-DoS path.  (See the long-standing
  ## "TODO: Load header chain from database" this proc replaces.)
  ##
  ## The block index already stores, for every block on the active chain, the
  ## full `BlockHeader` and the cumulative `totalWork` (see `BlockIndex` in
  ## storage/chainstate.nim).  Walking height 0..bestHeight and copying those
  ## headers in rebuilds the header chain exactly — no network round-trips, no
  ## re-validation, and consistent with the block index by construction.
  ##
  ## Bitcoin Core does the equivalent in `BlockManager::LoadBlockIndex` /
  ## `CChainState::LoadChainTip`: the block-tree (CBlockIndex map, headers
  ## included) is loaded from disk on startup, never re-downloaded.
  ##
  ## On any inconsistency (a missing height->hash row, a missing BlockIndex, a
  ## prevHash that does not link) the reload stops and returns whatever prefix
  ## linked cleanly; the caller treats a short result as "re-sync the rest"
  ## rather than failing startup.  A genesis-only chain is always a valid
  ## fallback because the live header-sync path can rebuild forward from it.
  let genesis = buildGenesisBlock(params)
  let genesisHash = params.genesisBlockHash
  result = initHeaderChain(genesis.header, genesisHash)

  let bestHeight = chainDb.bestHeight
  if bestHeight <= 0:
    # Nothing beyond genesis to load.
    return

  var prevHash = genesisHash
  var loaded: int32 = 0
  var height = 1'i32
  # Exact per-height work for the cumWork cache. nBits changes once per
  # retarget period on mainnet, so the 256-bit division runs a few hundred
  # times for the whole chain, not once per header.
  var bitsWork = initTable[uint32, array[32, byte]]()
  proc workOf(bits: uint32): array[32, byte] =
    if bits in bitsWork:
      return bitsWork.getOrDefault(bits)
    result = calculateWork(bits)
    bitsWork[bits] = result
  while height <= bestHeight:
    let hashOpt = chainDb.getBlockHashByHeight(height)
    if hashOpt.isNone:
      warn "header-chain reload: missing height->hash, stopping",
           height = height, loaded = loaded
      break
    let hash = hashOpt.get()

    let idxOpt = chainDb.getBlockIndex(hash)
    if idxOpt.isNone:
      warn "header-chain reload: missing block index, stopping",
           height = height, hash = $hash, loaded = loaded
      break
    let idx = idxOpt.get()

    # The header must link onto the prefix we have already accepted.  A break
    # in the chain means the index is inconsistent; stop and let the live
    # header sync rebuild from the clean prefix.
    if idx.header.prevBlock != prevHash:
      warn "header-chain reload: prevHash mismatch, stopping",
           height = height, hash = $hash, loaded = loaded
      break

    let arrayIdx = result.headers.len
    result.headers.add(idx.header)
    result.hashes.add(hash)
    result.byHash[hash] = arrayIdx
    result.tip = hash
    result.tipHeight = height
    # Use the cumulative work the block index already cached for this block
    # (kept consistent with connectBlock); no need to re-sum per header.
    result.totalWork = idx.totalWork
    result.cumWork.add(addWork(result.cumWork[^1], workOf(idx.header.bits)))
    prevHash = hash
    inc loaded
    inc height

  if height > bestHeight:
    info "reloaded header chain from block index",
         tipHeight = result.tipHeight, bestHeight = bestHeight, loaded = loaded
    return

  # Gap in the genesis-rooted prefix. A truncated IBD index (missing a
  # middle height) keeps the clean prefix — live header sync rebuilds the
  # rest. The assumeUTXO snapshot case is different: nothing after genesis
  # (height still 1) but bestHeight has a contiguous suffix of BlockIndex
  # rows (the persisted base_tail_headers band). Graft that suffix at its
  # real heights so the header chain presents the snapshot base, not 0.
  if height > 1:
    info "reloaded header chain from block index",
         tipHeight = result.tipHeight, bestHeight = bestHeight, loaded = loaded
    return

  let tipHashOpt = chainDb.getBlockHashByHeight(bestHeight)
  if tipHashOpt.isNone:
    info "reloaded header chain from block index",
         tipHeight = result.tipHeight, bestHeight = bestHeight, loaded = loaded
    return
  let tipIdxOpt = chainDb.getBlockIndex(tipHashOpt.get())
  if tipIdxOpt.isNone:
    info "reloaded header chain from block index",
         tipHeight = result.tipHeight, bestHeight = bestHeight, loaded = loaded
    return

  var suffix: seq[chainstate.BlockIndex] = @[tipIdxOpt.get()]
  var cursor = tipIdxOpt.get()
  while int32(suffix.len) < bestHeight:
    let parentOpt = chainDb.getBlockIndex(cursor.prevHash)
    if parentOpt.isNone:
      break
    let parent = parentOpt.get()
    if parent.hash == genesisHash:
      break
    suffix.add(parent)
    cursor = parent
  suffix.reverse()

  if suffix.len == 0 or suffix[^1].height != bestHeight:
    info "reloaded header chain from block index",
         tipHeight = result.tipHeight, bestHeight = bestHeight, loaded = loaded
    return
  var linked = true
  for i in 1 ..< suffix.len:
    if suffix[i].header.prevBlock != suffix[i - 1].hash or
        suffix[i].height != suffix[i - 1].height + 1:
      linked = false
      break
  if not linked:
    warn "header-chain reload: snapshot suffix not contiguous, leaving genesis"
    return

  result.headers.setLen(int(bestHeight) + 1)
  result.hashes.setLen(int(bestHeight) + 1)
  # Hole slots stay zero; they have no byHash entry, so no lookup reads them.
  result.cumWork.setLen(int(bestHeight) + 1)
  for idx in suffix:
    let i = int(idx.height)
    if i <= 0 or i > int(bestHeight):
      continue
    result.headers[i] = idx.header
    result.hashes[i] = idx.hash
    result.byHash[idx.hash] = i
  result.tip = suffix[^1].hash
  result.tipHeight = bestHeight
  result.totalWork = suffix[^1].totalWork
  # Filled slots: tip work minus the filled headers above (the walk
  # resolveParentWork does on a grafted chain), so the cache answers the same.
  block:
    var w = result.totalWork
    var i = int(bestHeight)
    while i >= 1:
      if result.byHash.getOrDefault(result.hashes[i], -1) == i:
        result.cumWork[i] = w
        w = subtractWork(w, workOf(result.headers[i].bits))
      dec i
    result.cumWork[0] = w
  loaded = int32(suffix.len)
  info "reloaded header chain from snapshot suffix",
       tipHeight = result.tipHeight, bestHeight = bestHeight,
       firstHeight = suffix[0].height, loaded = loaded

const MaxFetchRequested = 1000

proc noteBlockFetchRequested*(sm: SyncManager, hash: BlockHash) =
  ## getblockfrompeer asked a peer for `hash` (Core FetchBlock marks it
  ## requested). Its body may be a stale block with less work than the tip,
  ## which the side-branch gate in processBlock would otherwise drop. An RPC
  ## loop cannot grow this without bound: at the cap it starts over.
  if sm.fetchRequested.len >= MaxFetchRequested:
    sm.fetchRequested.clear()
  sm.fetchRequested.incl(hash)

# Forward declaration: newSyncManager installs it as PeerManager's
# peerRemovedHook; it is defined next to cleanupPeerHeadersSync.
proc onPeerDisconnected*(sm: SyncManager, peer: Peer) {.gcsafe, raises: [].}

proc newSyncManager*(pm: PeerManager, chainDb: ChainDb,
                     params: ConsensusParams,
                     chainState: ChainState = nil,
                     numVerifyWorkers: int = 0,
                     filterIndex: BlockFilterIndex = nil,
                     coinStatsIndex: CoinStatsIndex = nil,
                     txoSpenderIndex: TxoSpenderIndex = nil): SyncManager =
  result = SyncManager(
    state: ssIdle,
    headerChain: initHeaderChain(),
    peerManager: pm,
    chainDb: chainDb,
    chainState: chainState,
    params: params,
    syncPeer: nil,
    blockQueue: initDeque[BlockHash](),
    pendingBlocks: 0,
    lastSyncTime: getTime(),
    headerTip: BlockHash(default(array[32, byte])),
    headerTipHeight: -1,
    chainTipNoState: BlockHash(default(array[32, byte])),
    chainTipHeightNoState: -1,
    # Anti-DoS header sync state
    peerHeadersSync: initTable[int64, HeadersSyncState](),
    headersPresyncStats: initTable[int64, HeadersPresyncStats](),
    presyncBestPeer: -1,
    presyncBestWork: initUInt256(),
    # Anti-DoS work threshold.  Core's GetAntiDoSWorkThreshold() returns
    # max(near_chaintip_work, m_chainman.MinimumChainWork()), and
    # MinimumChainWork() defaults to GetConsensus().nMinimumChainWork
    # (validation.cpp:6130).  Wiring this from params is REQUIRED: with a
    # zero threshold, tryLowWorkHeadersSync() always sees
    # totalWork >= threshold and never starts a PRESYNC sync, so the entire
    # anti-DoS pipeline is dead code and a from-genesis batch falls through
    # to direct validation with minPowChecked=false → "too-little-chainwork"
    # → honest peer banned.  (W97-followup: this field was left zero with a
    # stale "Will be set from chainstate" comment but nothing ever set it.)
    minimumChainWork: initUInt256(params.minimumChainWork),
    receivedBlocks: initTable[int32, Block](),
    receivedBlockSizes: initTable[int32, int](),
    receivedBlockBytes: 0,
    maxReceivedBlockBytes: MaxReceivedBlockBytes,
    requestedHashes: initHashSet[BlockHash](),
    unconnectingHeaders: initTable[int64, int](),
    headerTipRepairAt: -1'i32,
    stalledSyncPeerKeys: initHashSet[string](),
    blocksInFlight: initTable[BlockHash, InFlightRequest](),
    stalledBlockPeers: initHashSet[string](),
    lastInFlightCheck: getTime(),
    numVerifyWorkers: numVerifyWorkers,
    filterIndex: filterIndex,
    coinStatsIndex: coinStatsIndex,
    txoSpenderIndex: txoSpenderIndex,
    lastRepairRequest: getTime(),
    chainWorkMemoHeight: -1
  )
  if pm != nil:
    let sm = result
    pm.blockFetchHook = proc(hash: BlockHash) {.gcsafe, raises: [].} =
      sm.noteBlockFetchRequested(hash)
    pm.peerRemovedHook = proc(peer: Peer) {.gcsafe, raises: [].} =
      sm.onPeerDisconnected(peer)

  # Initialize with genesis if chain is empty
  if chainDb.bestHeight < 0:
    let genesis = buildGenesisBlock(params)
    # Use the canonical genesis hash from params (buildGenesisBlock may not
    # produce a byte-identical coinbase for all networks)
    let genesisHash = params.genesisBlockHash
    result.headerChain = initHeaderChain(genesis.header, genesisHash)
    result.headerTip = genesisHash
    result.headerTipHeight = 0
    result.chainTip = genesisHash
    result.chainTipHeight = 0
  else:
    # Load existing chain tip
    result.chainTip = chainDb.bestBlockHash
    result.chainTipHeight = chainDb.bestHeight
    result.headerTip = chainDb.bestBlockHash
    result.headerTipHeight = chainDb.bestHeight

    # At genesis height, use the canonical hash from params to avoid mismatch
    # between buildGenesisBlock's computed hash and the well-known genesis hash
    if chainDb.bestHeight == 0:
      result.chainTip = params.genesisBlockHash
      result.headerTip = params.genesisBlockHash

    # Reload the header chain from the persisted block index instead of
    # starting fresh at genesis.  Previously this was a "TODO: Load header
    # chain from database" that left headerChain at tipHeight==0 — forcing a
    # full from-genesis header re-sync on every restart and (on mainnet)
    # tripping the W97/W162 anti-DoS path.  The block index already holds
    # every header on the active chain, so this is a pure local reload.
    result.headerChain = loadHeaderChainFromDb(chainDb, params)
    # Keep the cheap headerTip/headerTipHeight summary fields consistent with
    # whatever prefix actually linked (loadHeaderChainFromDb stops early on a
    # corrupt index and returns the clean prefix; the live header sync then
    # rebuilds forward from there).
    result.headerTip = result.headerChain.tip
    result.headerTipHeight = result.headerChain.tipHeight
    # Seed best-header info on ChainState from the loaded header chain so
    # the assumevalid skip gate has real values from the first block connect
    # (before any live header messages arrive).
    if chainState != nil and result.headerChain.headers.len > 0:
      chainState.updateBestHeaderInfo(
        result.headerChain.totalWork,
        result.headerChain.tipHeight,
        result.headerChain.headers[^1].bits
      )

proc reconcileHeaderTip*(sm: SyncManager): bool =
  ## LIVENESS FIX (A), self-heal half.  `headerChain.tipHeight < chainTipHeight`
  ## is an INVARIANT VIOLATION: the validated chain cannot legitimately be ahead
  ## of the header index, because a block can only be connected after its header
  ## was accepted.  Bitcoin Core cannot even express this state — AcceptBlock's
  ## first act is AcceptBlockHeader (validation.cpp:4308), which inserts the
  ## CBlockIndex that IS the header index, so headers and connected blocks are
  ## the same objects in the same `m_block_index`.  nimrod keeps two structures,
  ## and its side-branch/reorg arm writes only one of them.
  ##
  ## When the violation is observed, re-seed the header chain from the persisted
  ## block index — exactly what boot does (`newSyncManager` ->
  ## `loadHeaderChainFromDb`), which is why a restart cleared the mainnet wedge
  ## instantly ("first batch accepted=9 tipHeight=963741").  Doing it at runtime
  ## is the whole fix: the recovery already existed, it was just unreachable
  ## without a process restart.
  ##
  ## Returns true if a repair was performed.  Cheap to call: the guard is an
  ## int comparison, and the O(bestHeight) walk only runs on a real violation.
  if sm.chainTipHeight <= sm.headerChain.tipHeight:
    return false
  if sm.chainDb == nil:
    return false
  # A repair that could not close the gap (truncated/corrupt index prefix) must
  # not be retried until the chain moves, or we would walk the whole index on
  # every sync-loop iteration.
  if sm.headerTipRepairAt == sm.chainTipHeight:
    return false
  sm.headerTipRepairAt = sm.chainTipHeight

  let staleHeight = sm.headerChain.tipHeight
  warn "INVARIANT VIOLATION: header tip is BEHIND the validated chain — " &
       "re-seeding header chain from the block index",
       headerTipHeight = staleHeight,
       chainTipHeight = sm.chainTipHeight,
       behindBy = sm.chainTipHeight - staleHeight,
       sideHeaders = sm.headerChain.sideHeaders.len

  var rebuilt = loadHeaderChainFromDb(sm.chainDb, sm.params)
  if rebuilt.tipHeight <= staleHeight:
    error "header-chain re-seed FAILED to advance the header tip — " &
          "block index cannot cover the validated chain",
          headerTipHeight = staleHeight,
          chainTipHeight = sm.chainTipHeight,
          reloadedTipHeight = rebuilt.tipHeight
    return false

  # Carry forward only GENUINE competing forks.  Any sideHeaders entry whose
  # hash is now on the rebuilt active chain was a real-chain header that the
  # fork arm mis-filed; leaving it would keep `hasAnyHeader` reporting "already
  # known" for headers we want to (re)connect, which is the poisoned state that
  # produced accepted=0 on every batch.
  for hash, sh in sm.headerChain.sideHeaders:
    if hash notin rebuilt.byHash:
      rebuilt.sideHeaders[hash] = sh

  let carried = rebuilt.sideHeaders.len
  let dropped = sm.headerChain.sideHeaders.len - carried

  sm.headerChain = rebuilt
  sm.headerTip = rebuilt.tip
  sm.headerTipHeight = rebuilt.tipHeight

  if sm.chainState != nil and rebuilt.headers.len > 0:
    sm.chainState.updateBestHeaderInfo(
      rebuilt.totalWork, rebuilt.tipHeight, rebuilt.headers[^1].bits)

  warn "header chain re-seeded from the validated chain (self-heal, no restart)",
       fromHeight = staleHeight, toHeight = rebuilt.tipHeight,
       sideHeadersDropped = dropped, sideHeadersKept = carried
  true

proc peerSyncKey(peer: Peer): string =
  peer.address & ":" & $peer.port

proc peerIsNoBan(sm: SyncManager, peer: Peer): bool =
  ## True for addnode / whitelist peers (Core NetPermissionFlags::NoBan).
  if sm.peerManager == nil:
    return false
  let key = peerSyncKey(peer)
  if key in sm.peerManager.extendedPeers:
    let ext = sm.peerManager.extendedPeers[key]
    return ext.noBan or ext.connType == pctManual
  false

proc countOtherReadyPeers(sm: SyncManager, exceptPeer: Peer): int =
  if sm.peerManager == nil:
    return 0
  for peer in sm.peerManager.peers.values:
    if peer == exceptPeer:
      continue
    if peer.state == psReady and not peer.shouldDisconnect:
      inc result

# =============================================================================
# Per-block in-flight accounting + download timeout (Core mapBlocksInFlight)
# =============================================================================

const
  BlockDownloadTimeoutBase* = 1.0
    ## Core BLOCK_DOWNLOAD_TIMEOUT_BASE (net_processing.cpp:148), in units of
    ## nPowTargetSpacing: 10 min on every network, regtest included.
  BlockDownloadTimeoutPerPeer* = 0.5
    ## Core BLOCK_DOWNLOAD_TIMEOUT_PER_PEER (net_processing.cpp:150).

proc blockDownloadTimeoutSecs*(sm: SyncManager, otherPeersDownloading: int): int =
  ## Core SendMessages (net_processing.cpp:6110-6120): a block in flight from
  ## a peer for nPowTargetSpacing * (BASE + PER_PEER * N) — N = the OTHER
  ## peers we are downloading from — disconnects that peer. Regtest only:
  ## NIMROD_BLOCK_DOWNLOAD_TIMEOUT_SECS overrides it so a P2P harness can see
  ## the timeout fire without waiting 10 minutes (ignored on every other
  ## network).
  if sm.params.network == Regtest:
    let ov = getEnv("NIMROD_BLOCK_DOWNLOAD_TIMEOUT_SECS")
    if ov.len > 0:
      try:
        return max(1, parseInt(ov))
      except ValueError:
        discard
  let spacing =
    if sm.params.powTargetSpacing > 0: sm.params.powTargetSpacing else: 600
  int(float(spacing) * (BlockDownloadTimeoutBase +
      BlockDownloadTimeoutPerPeer * float(max(0, otherPeersDownloading))))

proc peerCanFetch*(sm: SyncManager, peer: Peer): bool =
  ## A peer we may send a block getdata to right now: not being dropped, and
  ## not one that already timed out a block delivery to us.
  peer != nil and not peer.shouldDisconnect and
    peerSyncKey(peer) notin sm.stalledBlockPeers

proc noteBlockRequested*(sm: SyncManager, hash: BlockHash, peer: Peer,
                         now: SyncTime = getTime()) =
  ## Core BlockRequested: the hash is in flight from `peer` since `now`.
  sm.blocksInFlight[hash] = InFlightRequest(peer: peer, since: now)

proc releaseBlockRequest*(sm: SyncManager, hash: BlockHash) =
  ## Forget a request so the next requestBlocks pass asks again (Core
  ## RemoveBlockRequest on timeout / FinalizeNode).
  sm.blocksInFlight.del(hash)
  if hash in sm.requestedHashes:
    sm.requestedHashes.excl(hash)
    sm.pendingBlocks = max(0, sm.pendingBlocks - 1)

proc sendBlockGetData(sm: SyncManager, p: Peer,
                      inv: seq[InvVector]) {.async.} =
  ## Send a block getdata WITHOUT making the caller wait on the socket.
  ## Spawned (asyncSpawn) by requestBlocks after the requests are already
  ## recorded in flight, so syncLoop never parks behind one peer's send
  ## (Core: PushMessage only queues; the socket thread sends). If the send
  ## fails — including the send-stall bound dropping a peer that stopped
  ## reading — the requests still owned by `p` are released at once so the
  ## next pass re-requests them elsewhere. Never raises.
  try:
    await p.sendGetData(inv)
  except CatchableError as e:
    warn "failed to send getdata to peer", peer = $p, error = e.msg
    for item in inv:
      let h = BlockHash(item.hash)
      if h in sm.blocksInFlight and sm.blocksInFlight[h].peer == p:
        sm.releaseBlockRequest(h)
      elif h notin sm.blocksInFlight and h in sm.requestedHashes:
        sm.requestedHashes.excl(h)
        sm.pendingBlocks = max(0, sm.pendingBlocks - 1)

proc noteBlockDelivered*(sm: SyncManager, hash: BlockHash, peer: Peer,
                         now: SyncTime = getTime()) =
  ## Core RemoveBlockRequest: when the peer's OLDEST in-flight block arrives
  ## its download clock restarts (m_downloading_since = max(.., now)); a peer
  ## that serves later blocks but never the front one still times out.
  if hash notin sm.blocksInFlight:
    return
  let req = sm.blocksInFlight[hash]
  # Core RemoveBlockRequest(hash, from_peer): a copy from someone else does
  # not settle a request another peer still owes, or any peer could cancel
  # (and restart the stall clock of) an honest download by sending first.
  if peer != nil and req.peer != nil and peer != req.peer:
    return
  sm.blocksInFlight.del(hash)
  var wasFront = true
  for h2, r2 in sm.blocksInFlight:
    if r2.peer == req.peer and r2.since < req.since:
      wasFront = false
      break
  if wasFront:
    for h2, r2 in sm.blocksInFlight.mpairs:
      if r2.peer == req.peer and r2.since < now:
        r2.since = now
  if peer != nil and peer == req.peer:
    sm.stalledBlockPeers.excl(peerSyncKey(peer))

proc expireBlockRequests*(sm: SyncManager, now: SyncTime = getTime()): int =
  ## Release every in-flight block whose peer is gone (Core FinalizeNode) or
  ## whose peer has had its oldest block outstanding longer than the
  ## BLOCK_DOWNLOAD_TIMEOUT window (Core: disconnect it). Released hashes are
  ## re-requested — from another peer — on the next requestBlocks pass.
  ## Returns how many requests were released.
  var stale: seq[BlockHash]
  var gone: seq[BlockHash]
  var oldest = initTable[string, SyncTime]()
  var owner = initTable[string, Peer]()
  for h, r in sm.blocksInFlight:
    if h notin sm.requestedHashes:
      stale.add(h)
    elif r.peer == nil or r.peer.state != psReady:
      gone.add(h)
    else:
      let k = peerSyncKey(r.peer)
      owner[k] = r.peer
      if k notin oldest or r.since < oldest[k]:
        oldest[k] = r.since
  for h in stale:
    sm.blocksInFlight.del(h)
  for h in gone:
    sm.releaseBlockRequest(h)
  result = gone.len
  if oldest.len == 0:
    return
  let timeout = initDuration(seconds = sm.blockDownloadTimeoutSecs(oldest.len - 1))
  for k, since in oldest:
    if now - since <= timeout:
      continue
    let p = owner[k]
    var mine: seq[BlockHash]
    for h, r in sm.blocksInFlight:
      if r.peer == p:
        mine.add(h)
    let noban = sm.peerIsNoBan(p)
    warn "Timeout downloading block, releasing its requests",
         peer = $p, blocks = mine.len, first = $mine[0],
         waitedSecs = (now - since).inSeconds, timeoutSecs = timeout.inSeconds,
         disconnect = not noban
    if not noban:
      p.shouldDisconnect = true
    sm.stalledBlockPeers.incl(k)
    if sm.syncPeer == p:
      sm.syncPeer = nil
    for h in mine:
      sm.releaseBlockRequest(h)
    result += mine.len

proc selectSyncPeer*(sm: SyncManager): Peer =
  ## Best ready peer that is not the one we just timed out of header sync.
  ## Falls back to a recently-stalled peer only when nobody else is ready
  ## (sole-peer IBD, or every peer has stalled).
  if sm.peerManager == nil:
    return nil
  var best: Peer = nil
  var bestHeight: int32 = -1
  var fallback: Peer = nil
  var fallbackHeight: int32 = -1
  for peer in sm.peerManager.peers.values:
    if peer.state != psReady or peer.shouldDisconnect:
      continue
    let key = peerSyncKey(peer)
    # A peer on an invalid chain is only a last-resort sync peer: its start
    # height is the tip of a chain we rejected, and picking it would re-sync
    # headers from it every loop (each answer is BLOCK_CACHED_INVALID).
    # availableHeight, not the raw version start height: a peer whose own
    # headers have shown its chain ends below its claim (headersTipCeiling)
    # must not keep winning header sync on the strength of that claim.
    let h = peer.availableHeight()
    if key in sm.stalledSyncPeerKeys or peer.onInvalidChain:
      if h > fallbackHeight:
        fallback = peer
        fallbackHeight = h
      continue
    if h > bestHeight:
      best = peer
      bestHeight = h
  if best != nil:
    return best
  if fallback != nil:
    sm.stalledSyncPeerKeys.excl(peerSyncKey(fallback))
    return fallback
  nil

proc buildLocatorFromHeight*(sm: SyncManager, startHeight: int32):
    seq[array[32, byte]] =
  ## Build a block locator with exponential backoff starting from `startHeight`.
  ## Equivalent of Bitcoin Core's chain.cpp::LocatorEntries(index): collect
  ## hashes at heights startHeight, startHeight-1, ..., startHeight-9, then
  ## doubling step back to 0, always terminating with the genesis hash.
  ##
  ## Used by both buildBlockLocator (startHeight == headerChain.tipHeight) and
  ## the PRESYNC/REDOWNLOAD locator path (startHeight == chainStartHeight): the
  ## latter previously sent only two entries (lastHeaderHash + chainStartHash),
  ## so a peer that had pruned or simply did not recognise either would either
  ## return no headers or silently restart at chain_start, causing the next
  ## PRESYNC batch's continuity check to fail and the entire low-work pipeline
  ## to tear down — see CORE-PARITY-AUDIT/_nimrod-presync-part2-2026-05-27.md.
  result = @[]

  var step = 1
  var height = startHeight

  while height >= 0:
    # LIVENESS FIX (A).  Resolve the height against the header chain FIRST,
    # then fall back to the persisted block index.  Bitcoin Core has only one
    # index to resolve against: LocatorEntries walks CBlockIndex pointers via
    # GetAncestor (chain.cpp:26-44), and those same objects carry both the
    # header and the validation status.  nimrod's in-memory `headerChain` is a
    # PROJECTION of that index which can be short (a truncated reload prefix,
    # or a tip advanced through the side-branch/reorg arm), so a header-chain
    # miss must not silently drop the entry from the locator.
    var hashOpt = sm.headerChain.getHashByHeight(height)
    if hashOpt.isNone and sm.chainDb != nil and height <= sm.chainDb.bestHeight:
      hashOpt = sm.chainDb.getBlockHashByHeight(height)
    if hashOpt.isSome:
      result.add(array[32, byte](hashOpt.get()))

    # After 10 hashes, use exponential backoff
    if result.len > 10:
      step *= 2

    height -= int32(step)

  # Always include genesis
  let genesisHash = array[32, byte](sm.params.genesisBlockHash)
  if result.len == 0 or result[^1] != genesisHash:
    result.add(genesisHash)

proc locatorStartHeight*(sm: SyncManager): int32 =
  ## The height the getheaders locator is seeded from.
  ##
  ## LIVENESS FIX (A) — THE INVARIANT: the locator must NEVER be seeded BEHIND
  ## the validated chain.  Bitcoin Core states this literally in
  ## `ChainstateManager::RecalculateBestHeader` (validation.cpp:6256-6264):
  ##
  ##     m_best_header = ActiveChain().Tip();
  ##     for (auto& entry : m_blockman.m_block_index)
  ##         if (!(entry.second.nStatus & BLOCK_FAILED_VALID) &&
  ##             m_best_header->nChainWork < entry.second.nChainWork)
  ##             m_best_header = &entry.second;
  ##
  ## i.e. the header pointer that every getheaders locator is built from
  ## (net_processing.cpp:2657, :3106, :4110 — `GetLocator(m_best_header)`) is
  ## SEEDED FROM THE ACTIVE TIP and can only go up from there.  The same
  ## floor is re-applied defensively at net_processing.cpp:5771-5772.
  ##
  ## nimrod tracks `headerChain.tipHeight` separately from `chainTipHeight`,
  ## and the side-branch/reorg arm advances the chain tip WITHOUT extending the
  ## header chain (see the "Update chain tip (NOT header tip ...)" comment in
  ## applyBlock and the sboReorged arm of processSideBranchBody).  On mainnet
  ## 2026-08-16..23 that left headerTip=962722 while the chain reached 963732:
  ## every getheaders was seeded 1,010 blocks behind, so peers answered with
  ## headers the node already had, every batch graded accepted=0, and the node
  ## livelocked for a week.  max() is the cheap structural floor.
  max(sm.headerChain.tipHeight, sm.chainTipHeight)

proc buildBlockLocator*(sm: SyncManager): seq[array[32, byte]] =
  ## Build block locator with exponential backoff
  ## Returns hashes at heights: tip, tip-1, ..., tip-9, tip-11, tip-15, ..., 0
  sm.buildLocatorFromHeight(sm.locatorStartHeight())

# =============================================================================
# Anti-DoS Header Sync (PRESYNC/REDOWNLOAD)
# =============================================================================

proc getPeerId*(peer: Peer): int64 =
  ## Generate a stable peer ID from address and port
  ## Used for tracking per-peer header sync state
  ## Uses unsigned arithmetic to avoid overflow on long address strings
  var h: uint64 = 0
  for c in peer.address:
    h = h * 31 + uint64(ord(c))
  h = h * 31 + uint64(peer.port)
  cast[int64](h)

proc getAntiDoSWorkThreshold*(sm: SyncManager): UInt256 =
  ## Calculate the minimum chain work to accept headers without anti-DoS protection
  ## Returns max(near_chaintip_work, minimumChainWork)
  ## Reference: Bitcoin Core GetAntiDoSWorkThreshold() in net_processing.cpp

  # Start with the configured minimum chain work
  var threshold = sm.minimumChainWork

  # If we have a chain tip, use work within 144 blocks of tip
  if sm.chainTipHeight >= 0:
    # Get current tip work from header chain
    let tipWork = initUInt256(sm.headerChain.totalWork)

    # Calculate work for ~144 blocks (1 day)
    # Approximate: each block adds some work based on current difficulty
    # For simplicity, we use 144 times minimum block work
    # In practice, this should be calculated from actual difficulty
    let bufferBlocks = 144
    let tipHeader = sm.headerChain.getHeaderByHeight(sm.chainTipHeight)
    if tipHeader.isSome:
      let blockWork = headerssync.getBlockProof(tipHeader.get())
      let bufferWork = blockWork * uint64(bufferBlocks)

      # near_chaintip_work = tip_work - buffer_work (clamped to 0)
      var nearTipWork = initUInt256()
      if tipWork > bufferWork:
        nearTipWork = tipWork - bufferWork

      # Return max of near-tip work and configured minimum
      if nearTipWork > threshold:
        threshold = nearTipWork

  threshold

proc calculateClaimedHeadersWork*(headers: seq[BlockHeader]): UInt256 =
  ## Calculate the claimed work from a batch of headers
  result = initUInt256()
  for header in headers:
    result = result + headerssync.getBlockProof(header)

proc reliableChainWorkAt*(sm: SyncManager, idx: int,
                          hash: BlockHash): UInt256 =
  ## Cumulative chain work through header-chain entry `idx` (whose hash is
  ## `hash`), Core's CBlockIndex::nChainWork, taken from a source that does
  ## not depend on the incrementally cached `headerChain.totalWork` (that
  ## cache can be zero, quantised or use calculateWork; see the 967057 note
  ## in classifyHeaderBatch).
  ##
  ## * Dense genesis-rooted chain (every slot filled): GetBlockProof summed
  ##   from genesis through `idx`, exactly Core's nChainWork. The sum is
  ##   memoised and extended from the last answer when that answer is still
  ##   an ancestor (same hash at its height; a hash commits to its ancestry),
  ##   so a peer cannot make each headers message re-walk the whole chain.
  ## * Snapshot-grafted chain (holes below the tail): the persisted block
  ##   index row's totalWork for `hash`.
  ## * Neither available: zero, so the caller falls back to the anti-DoS
  ##   path (Core's behaviour for a chain_start without enough work).
  if idx < 0 or idx >= sm.headerChain.headers.len or
      idx >= sm.headerChain.hashes.len or sm.headerChain.hashes[idx] != hash:
    return initUInt256()
  if len(sm.headerChain.byHash) == sm.headerChain.headers.len:
    var start = 0
    var w = initUInt256()
    let m = sm.chainWorkMemoHeight
    if m >= 0 and m <= idx and m < sm.headerChain.hashes.len and
        sm.headerChain.hashes[m] == sm.chainWorkMemoHash:
      start = m + 1
      w = sm.chainWorkMemo
    for i in start .. idx:
      w = w + headerssync.getBlockProof(sm.headerChain.headers[i])
    sm.chainWorkMemoHeight = idx
    sm.chainWorkMemoHash = hash
    sm.chainWorkMemo = w
    return w
  if sm.chainDb != nil:
    let row = sm.chainDb.getBlockIndex(hash)
    if row.isSome:
      return initUInt256(row.get().totalWork)
  initUInt256()

proc tipExtendMeetsMinimumChainWork*(sm: SyncManager,
                                     headers: seq[BlockHeader]): bool =
  ## True when `headers` extends the header tip of a chain above genesis AND
  ## the tip's reliable chain work plus the batch's claimed work reaches
  ## minimumChainWork. This is the only case where a tip-extend may skip the
  ## PRESYNC pipeline despite the cached-work comparison saying "low work"
  ## (the 967057 livelock: cache wrong, chain fine).
  ##
  ## Core TryLowWorkHeadersSync (net_processing.cpp:2633) compares
  ## chain_start->nChainWork + claimed work against GetAntiDoSWorkThreshold()
  ## = max(near-tip work, MinimumChainWork()). With chain_start == the tip,
  ## near-tip work (tip work minus 144 blocks) is always below tip work +
  ## claimed work, so Core's test reduces to `>= MinimumChainWork()`. There
  ## is no tip shortcut: a chain below minimumChainWork (REDOWNLOAD releasing
  ## headers, restart mid-IBD) does not get its tip extended by cheap headers.
  if headers.len == 0 or sm.headerChain.tipHeight <= 0:
    return false
  if headers[0].prevBlock != sm.headerChain.tip:
    return false
  let tipIdx = sm.headerChain.byHash.getOrDefault(sm.headerChain.tip, -1)
  if tipIdx < 0:
    return false
  let work = sm.reliableChainWorkAt(tipIdx, sm.headerChain.tip) +
             calculateClaimedHeadersWork(headers)
  work >= sm.minimumChainWork

proc tryLowWorkHeadersSync*(sm: SyncManager, peer: Peer,
                             chainStartHeight: int32,
                             chainStartHash: BlockHash,
                             chainStartBits: uint32,
                             chainStartWork: UInt256,
                             headers: var seq[BlockHeader],
                             chainStartMtp: uint32 = 0,
                             chainStartTime: uint32 = 0): bool =
  ## Try to initiate low-work header sync for a peer
  ## Returns true if headers should be processed through anti-DoS sync
  ## Reference: Bitcoin Core TryLowWorkHeadersSync() in net_processing.cpp
  ##
  ## chainStartMtp: pass chain_start.GetMedianTimePast() for a tight
  ##   maxCommitments bound (headerssync.cpp:41-43). 0 = conservative fallback.
  ## chainStartTime: nTime of the chain_start block header; used to initialise
  ##   lastHeaderReceived.timestamp so getPresyncTime() returns meaningful data.

  let peerId = getPeerId(peer)

  # Calculate total claimed work
  let claimedWork = calculateClaimedHeadersWork(headers)
  let totalWork = chainStartWork + claimedWork

  # Get anti-DoS threshold
  let threshold = sm.getAntiDoSWorkThreshold()

  # If claimed work meets threshold, no need for anti-DoS sync
  if totalWork >= threshold:
    return false

  # Only trigger if message is full (peer has more headers)
  if headers.len < MaxHeadersPerRequest:
    # Core ignores an incomplete low-work message (net_processing.cpp
    # TryLowWorkHeadersSync: headers.size() != MAX_HEADERS_RESULTS).
    # That is correct for a from-genesis / far-below-tip batch. It is
    # NOT correct for a tip-extend on a node that already has height
    # H>0: 22a60b8's cached-totalWork classify can mis-route those as
    # hbrAntiDoS, and clearing them here is the silent drop that
    # livelocked mainnet at 967057 (301 headers, zero "processed
    # headers", 60s timeout on every peer). Let the caller process a
    # tip-extend directly -- but only when the tip's reliable chain work
    # plus the claimed work reaches minimumChainWork. Unconditionally, any
    # peer could extend a below-minimum chain with cheap headers (Core has
    # no tip shortcut).
    if sm.tipExtendMeetsMinimumChainWork(headers):
      return false
    warn "ignoring low-work headers (incomplete message)",
         peer = $peer, headers = headers.len, work = $totalWork,
         tipHeight = sm.headerChain.tipHeight
    headers = @[] # Clear headers to prevent normal processing
    return true

  # Initialize header sync state for this peer
  info "starting low-work header sync",
       peer = $peer, height = chainStartHeight, work = $totalWork

  let syncState = newHeadersSyncState(
    peerId = peerId,
    params = sm.params,
    chainStartHeight = chainStartHeight,
    chainStartHash = chainStartHash,
    chainStartBits = chainStartBits,
    chainStartWork = chainStartWork,
    minimumRequiredWork = threshold,
    chainStartMtp = chainStartMtp,
    chainStartTime = chainStartTime
  )

  sm.peerHeadersSync[peerId] = syncState

  # Process the initial batch of headers through the sync state
  let result = syncState.processNextHeaders(headers, headers.len >= MaxHeadersPerRequest)

  if result.success:
    # Update presync stats
    sm.headersPresyncStats[peerId] = HeadersPresyncStats(
      work: syncState.getPresyncWork(),
      height: syncState.getPresyncHeight(),
      timestamp: syncState.getPresyncTime(),
      inPresync: syncState.getState() == Presync
    )

    # Track best peer for presync
    if syncState.getPresyncWork() > sm.presyncBestWork:
      sm.presyncBestWork = syncState.getPresyncWork()
      sm.presyncBestPeer = peerId

  # Clear original headers (processed through sync state)
  headers = result.powValidatedHeaders
  true

proc isContinuationOfLowWorkHeadersSync*(sm: SyncManager, peer: Peer,
                                          headers: var seq[BlockHeader]): bool =
  ## Check if this peer has an active low-work header sync and process headers
  ## Returns true if headers were processed through anti-DoS sync
  ## Reference: Bitcoin Core IsContinuationOfLowWorkHeadersSync()

  let peerId = getPeerId(peer)

  if peerId notin sm.peerHeadersSync:
    return false

  let syncState = sm.peerHeadersSync[peerId]

  if syncState.getState() == Done:
    # Sync is complete, clean up
    sm.peerHeadersSync.del(peerId)
    sm.headersPresyncStats.del(peerId)
    return false

  # Process headers through the sync state
  let fullMessage = headers.len >= MaxHeadersPerRequest
  let result = syncState.processNextHeaders(headers, fullMessage)

  if not result.success:
    # Peer misbehaved during sync
    warn "low-work header sync failed",
         peer = $peer, state = $syncState.getState()
    sm.peerHeadersSync.del(peerId)
    sm.headersPresyncStats.del(peerId)
    headers = @[]
    return true

  # Update stats
  if syncState.getState() != Done:
    sm.headersPresyncStats[peerId] = HeadersPresyncStats(
      work: syncState.getPresyncWork(),
      height: syncState.getPresyncHeight(),
      timestamp: syncState.getPresyncTime(),
      inPresync: syncState.getState() == Presync
    )

    # Update best peer tracking
    if syncState.getPresyncWork() > sm.presyncBestWork:
      sm.presyncBestWork = syncState.getPresyncWork()
      sm.presyncBestPeer = peerId

    # Continuation getheaders for low-work sync are driven by the
    # requestHeaders flow using buildPresyncLocator (the full exponential
    # walk). The old code here computed headerssync's 2-hash locator and
    # THREW IT AWAY ("caller should send...") — deleted 2026-08-27 along
    # with that dead builder (meta #72).
  else:
    # Sync complete
    info "low-work header sync complete",
         peer = $peer, height = syncState.getRedownloadHeight()
    sm.peerHeadersSync.del(peerId)
    sm.headersPresyncStats.del(peerId)

  # Return validated headers for normal processing
  headers = result.powValidatedHeaders
  true

proc buildPresyncLocator*(sm: SyncManager,
                          syncState: HeadersSyncState):
    seq[array[32, byte]] =
  ## Build a full getheaders locator for an in-flight PRESYNC/REDOWNLOAD sync.
  ##
  ## Mirrors Bitcoin Core's HeadersSyncState::NextHeadersRequestLocator()
  ## (headerssync.cpp:296): the locator starts with the per-phase "where to
  ## continue from" hash (lastHeaderHash in PRESYNC, redownloadBufferLastHash
  ## in REDOWNLOAD) and is followed by the exponential-backoff locator built
  ## from chain_start back to genesis (Core's chain.cpp::LocatorEntries).
  ##
  ## Previously nimrod only sent two entries (continue-from-hash +
  ## chainStartHash).  When the chosen sync peer had not yet seen our most
  ## recent commitment-only header (the common case during PRESYNC, because
  ## those headers are never relayed — they only live in the PRESYNC state
  ## machine), the peer fell back to chainStartHash and replied with the SAME
  ## batch over and over.  The next PRESYNC continuity check
  ## (headers[0].prevBlock == state.lastHeaderHash) then failed because the
  ## peer was sending headers starting at chainStartHash+1, not at
  ## lastHeaderHash+1.  PRESYNC torn down, REDOWNLOAD never reached,
  ## headerChain advanced only via the eventual fall-through into the
  ## direct-acceptance loop (~782 headers per ~90-second cycle, observed
  ## 2026-05-27 — see CORE-PARITY-AUDIT/_nimrod-presync-part2-2026-05-27.md).
  result = @[]

  if syncState.getState() == Presync:
    result.add(array[32, byte](syncState.lastHeaderHash))
  elif syncState.getState() == Redownload:
    result.add(array[32, byte](syncState.redownloadBufferLastHash))
  else:
    # Done — nothing meaningful to request.
    return

  # Append the chain_start exponential-backoff locator.  Skip the first entry
  # if it duplicates the chainStartHash we'd otherwise emit twice.
  let chainStartLocator =
    sm.buildLocatorFromHeight(int32(syncState.chainStartHeight))
  for h in chainStartLocator:
    if result.len == 0 or result[^1] != h:
      result.add(h)

proc cleanupPeerHeadersSync*(sm: SyncManager, peerId: int64) =
  ## Clean up header sync state for a disconnected peer
  sm.peerHeadersSync.del(peerId)
  sm.headersPresyncStats.del(peerId)

  # Update best peer if this was the best
  if sm.presyncBestPeer == peerId:
    sm.presyncBestPeer = -1
    sm.presyncBestWork = initUInt256()

    # Find new best peer
    for pid, stats in sm.headersPresyncStats:
      if stats.work > sm.presyncBestWork:
        sm.presyncBestWork = stats.work
        sm.presyncBestPeer = pid

proc onPeerDisconnected*(sm: SyncManager, peer: Peer) {.gcsafe, raises: [].} =
  ## Free this peer's per-peer header-sync state when it leaves PeerManager.
  ## Mirrors Core PeerManagerImpl::FinalizeNode, which erases the Peer (and
  ## with it m_headers_sync and m_num_unconnecting_headers_msgs) and its
  ## m_headers_presync_stats entry, releasing m_headers_presync_bestpeer.
  ## Without it the PRESYNC state of a peer that left mid-sync stayed in
  ## memory for the life of the process: the keys hash address:port and
  ## inbound peers use ephemeral ports, so the key is never seen again.
  let peerId = getPeerId(peer)
  sm.cleanupPeerHeadersSync(peerId)
  sm.unconnectingHeaders.del(peerId)

proc classifyHeaderBatch*(sm: SyncManager,
                          headers: seq[BlockHeader]): tuple[
                            routing: HeaderBatchRouting,
                            connectHeight: int32,
                            connectHash: BlockHash,
                            connectBits: uint32,
                            connectWork: UInt256] =
  ## Decide how an incoming `headers` batch must be routed — the pure,
  ## synchronous core of `handleHeaders`' anti-DoS branching.
  ##
  ## Mirrors Bitcoin Core ProcessHeadersMessage / TryLowWorkHeadersSync
  ## (net_processing.cpp).  Core's structure is: look up
  ## `headers[0].hashPrevBlock` in the block index — call that
  ## `chain_start_header` — and if it exists, ALWAYS run TryLowWorkHeadersSync
  ## against it.  Crucially, Core does NOT special-case "headers connect to
  ## the tip": a from-genesis sync has `chain_start_header == genesis` and
  ## still goes through the anti-DoS pipeline.
  ##
  ## The pre-fix nimrod routing gated the whole anti-DoS path behind
  ## `headers[0].prevBlock != headerTip`, so a from-genesis batch (prevBlock
  ## == genesis == our only header) skipped PRESYNC entirely and was
  ## validated directly with minPowChecked=false → rejected with
  ## "too-little-chainwork" → honest peer banned.  This helper removes that
  ## special case: the connection point is found by a plain `byHash` lookup
  ## that works for the tip and for any earlier branch point alike.
  ##
  ## Returns the routing decision plus the connection point (`chain_start`)
  ## that the caller passes to `tryLowWorkHeadersSync`.
  result.connectHeight = -1
  if headers.len == 0:
    result.routing = hbrDirect
    return

  let firstPrev = headers[0].prevBlock

  # Core: chain_start_header = LookupBlockIndex(headers[0].hashPrevBlock).
  # The header chain's byHash map IS our in-memory block index for headers.
  let connectIdx = sm.headerChain.byHash.getOrDefault(firstPrev, -1)
  if connectIdx < 0:
    # headers_connect_blockindex == false — BIP-130 announcement or a
    # transient reorg.  Caller applies the unconnecting-headers counter.
    result.routing = hbrUnconnecting
    return

  result.connectHeight = int32(connectIdx)
  result.connectHash = firstPrev
  result.connectBits = sm.headerChain.headers[connectIdx].bits

  # Core ProcessHeadersMessage (net_processing.cpp:3043-3052): when the LAST
  # header of the message is already in our index as an ancestor of the best
  # header, skip the anti-DoS checks — those headers cost no memory. Without
  # this a peer re-sending headers we already hold was routed into PRESYNC
  # on a dense chain but straight to the direct path on a snapshot-grafted
  # one (the cached-work branch below), so the same peer behaved differently
  # on regtest and mainnet.
  if BlockHash(doubleSha256(serialize(headers[^1]))) in sm.headerChain.byHash:
    result.routing = hbrDirect
    return

  # Cumulative work up to (and including) the connection point.  Core reads
  # chain_start_header->nChainWork directly.  On a dense genesis-rooted chain
  # nimrod sums per-header proofs; on a snapshot-grafted chain (holes below
  # the tail) summing would count empty slots, so use the cached tip work
  # and subtract filled headers above the connect point.
  let cachedConnect = sm.headerChain.cachedWorkAt(connectIdx)
  if connectIdx == int(sm.headerChain.tipHeight):
    result.connectWork = initUInt256(sm.headerChain.totalWork)
  elif cachedConnect.isSome:
    # chain_start->nChainWork, O(1): no per-message walk from genesis.
    result.connectWork = initUInt256(cachedConnect.get())
  elif len(sm.headerChain.byHash) == sm.headerChain.headers.len:
    var startWork = initUInt256()
    for i in 0 .. connectIdx:
      inc headerWorkEvals
      startWork = startWork + headerssync.getBlockProof(sm.headerChain.headers[i])
    result.connectWork = startWork
  else:
    var w = initUInt256(sm.headerChain.totalWork)
    var i = int(sm.headerChain.tipHeight)
    while i > connectIdx:
      if i < sm.headerChain.hashes.len and
          sm.headerChain.byHash.getOrDefault(sm.headerChain.hashes[i], -1) == i:
        inc headerWorkEvals
        w = w - headerssync.getBlockProof(sm.headerChain.headers[i])
      dec i
    result.connectWork = w

  # Core TryLowWorkHeadersSync: total_work = chain_start.nChainWork +
  # CalculateClaimedHeadersWork(headers); if total_work < GetAntiDoSWorkThreshold()
  # the batch must go through the PRESYNC pipeline.
  let claimedWork = calculateClaimedHeadersWork(headers)
  let totalWork = result.connectWork + claimedWork
  let threshold = sm.getAntiDoSWorkThreshold()
  if totalWork >= threshold:
    # Enough work already (or threshold == 0 on regtest): validate directly.
    result.routing = hbrDirect
  elif sm.tipExtendMeetsMinimumChainWork(headers):
    # Tip-extending batch whose cached-work comparison above says "low
    # work" although the chain really has it. nimrod's in-memory totalWork
    # cache can be 0, quantised, or a different formula (calculateWork vs
    # getBlockProof); Core reads chain_start->nChainWork from CBlockIndex.
    # Live 2026-09-17: 0675bde at 967057 mis-routed 301 tip-extending
    # headers as hbrAntiDoS and tryLowWorkHeadersSync silently dropped them
    # (b89aba8 summed getBlockProof and accepted). Re-check against the
    # reliable work (dense GetBlockProof sum, or the persisted index row on
    # a grafted snapshot chain) and route direct only if it reaches
    # minimumChainWork. This used to be an unconditional tip shortcut taken
    # BEFORE the work test, which let any peer extend a below-minimum chain
    # (REDOWNLOAD releasing headers, restart mid-IBD) with cheap headers
    # that skipped validateHeader's too-little-chainwork gate. Core has no
    # tip shortcut (net_processing.cpp:2633). From-genesis (tipHeight==0)
    # never takes this branch (W162).
    result.routing = hbrDirect
  else:
    result.routing = hbrAntiDoS
    # The caller seeds PRESYNC (HeadersSyncState's starting chain work) with
    # connectWork; Core uses chain_start->nChainWork. At the tip connectWork
    # came from the cache above, which may be zero or low (the 967057
    # fault). A tip-extend reaching PRESYNC from a chain above genesis is
    # new with the gate above; seeding it from a low cache would make an
    # honest peer supply the whole minimum by itself and fail PRESYNC on
    # every attempt. Use the reliable work when one is available.
    if connectIdx == int(sm.headerChain.tipHeight):
      let reliable = sm.reliableChainWorkAt(connectIdx, firstPrev)
      if not reliable.isZero():
        result.connectWork = reliable

proc continuationLocator*(sm: SyncManager, lastHash: BlockHash):
    seq[array[32, byte]] =
  ## Locator for the getheaders that follows a FULL headers message: Core
  ## sends GetLocator(pindexLast) — the LAST header the peer just sent —
  ## (net_processing.cpp:3104-3109), so a peer whose answer started below
  ## our tip walks forward through its chain. Re-sending our own best-header
  ## locator instead makes such a peer repeat the identical 2000 headers
  ## forever: mainnet 2026-10-04, ~1,500 identical batches from 953496 in
  ## 47 min, every one accepted=0, each refreshing the 60 s sync timeout.
  let ho = sm.headerChain.getHeight(lastHash)
  if ho.isSome and ho.get() >= 0:
    return sm.buildLocatorFromHeight(ho.get())
  result = @[array[32, byte](lastHash)]
  for h in sm.buildBlockLocator():
    if h != array[32, byte](lastHash):
      result.add(h)

proc requestHeaders*(sm: SyncManager, peer: Peer,
                     locatorOverride: seq[array[32, byte]] = @[]) {.async.} =
  ## Request headers from peer using getheaders message.
  ##
  ## Catches PeerError + CatchableError so transport-level send failures
  ## (peer disconnected mid-write, malformed framing) do not propagate up
  ## through the async chain to syncLoop, where they would crash the
  ## entire nimrod process. Observed 2026-05-26 22:46 (#137): unhandled
  ## "transport write failed: Transport connection is already dropped!"
  ## from sendMessageV1 → sendGetHeaders → requestHeaders → startHeaderSync
  ## → syncLoop killed the node. Log + clear syncPeer to rotate on next
  ## iteration; do not re-raise.
  # LIVENESS FIX (A): never emit a getheaders whose locator is seeded behind
  # the validated chain.  This is the one choke point every header request
  # passes through, so the invariant is enforced here rather than sprinkled
  # over the call sites (Core enforces it at the source instead, by keeping
  # m_best_header >= ActiveChain().Tip() — validation.cpp:6256-6264).
  discard sm.reconcileActiveChain()
  discard sm.reconcileHeaderTip()

  let locator =
    if locatorOverride.len > 0: locatorOverride
    else: sm.buildBlockLocator()
  let hashStop = default(array[32, byte]) # Get as many as possible

  try:
    await peer.sendGetHeaders(
      @(locator.mapIt(BlockHash(it))),
      BlockHash(hashStop)
    )
  except CatchableError as e:
    warn "requestHeaders send failed, rotating peer",
         peer = $peer, error = e.msg
    if sm.syncPeer == peer:
      sm.syncPeer = nil
    return

  sm.lastSyncTime = getTime()
  var locatorEntries = newSeqOfCap[string](locator.len)
  for h in locator:
    let bh = BlockHash(h)
    var height = -1'i32
    let ho = sm.headerChain.getHeight(bh)
    if ho.isSome:
      height = ho.get()
    elif sm.chainDb != nil:
      let idx = sm.chainDb.getBlockIndex(bh)
      if idx.isSome:
        height = idx.get().height
    locatorEntries.add($height & ":" & $bh)
  let matchesActive =
    locator.len > 0 and BlockHash(locator[0]) == sm.chainTip
  info "requested headers", peer = $peer, locatorLen = locator.len,
       tipHeight = sm.headerChain.tipHeight,
       chainTipHeight = sm.chainTipHeight,
       version = ProtocolVersion, hashStop = $BlockHash(hashStop),
       locator0MatchesActiveTip = matchesActive,
       locator = locatorEntries.join(",")

const MaxTipAgeForHeadersSyncSecs* = 24'i64 * 60 * 60
  ## Core SendMessages: headers sync starts with EVERY peer once the best
  ## header is younger than 24h (net_processing.cpp "close to today").

proc headerTipIsRecent*(sm: SyncManager, nowSecs: int64): bool =
  let tipHdr = sm.headerChain.getHeaderByHeight(sm.headerChain.tipHeight)
  tipHdr.isSome and
    int64(tipHdr.get().timestamp) + MaxTipAgeForHeadersSyncSecs > nowSecs

proc invShouldTriggerGetHeaders*(syncingWithPeer, tipRecent,
                                 peerAlreadyTriggered: bool,
                                 hash, lastTrigger: BlockHash): bool =
  ## Core ProcessMessage(INV) net_processing.cpp:4097-4122: a block inv for
  ## an unknown hash sends getheaders to the ANNOUNCING peer when headers
  ## sync with it has started (fSyncStarted: our sync peer, or every peer
  ## once the best header is recent), else at most once per peer and one
  ## new peer per new block.
  syncingWithPeer or tipRecent or
    (not peerAlreadyTriggered and hash != lastTrigger)

# =============================================================================
# Invalid blocks delivered over P2P (Core InvalidBlockFound / InvalidChainFound
# / MaybePunishNodeForBlock).
#
# A block that fails CONSENSUS validation is a statement about its HASH: Core
# sets BLOCK_FAILED_VALID on it (validation.cpp InvalidBlockFound), every
# descendant is failed with it (InvalidChainFound -> SetBlockFailureFlags), the
# best header is recalculated off it (RecalculateBestHeader), the delivering
# peer is punished (BlockChecked -> MaybePunishNodeForBlock BLOCK_CONSENSUS),
# and the block is never requested again: a later header/inv for it is
# BLOCK_CACHED_INVALID (AcceptBlockHeader "duplicate-invalid"), which
# discourages an OUTBOUND announcer but not an inbound one.
#
# Before this, nimrod remembered nothing. The failed block stayed the tip of
# the active header chain, so every peer that (re)announced it caused another
# getdata, the punished peer's redial re-fetched it, and the valid sibling at
# the same height was never fetched until a heavier header arrived — and then
# only after the 60 s sync timeout.
#
# Non-verdicts stay unmarked (Core BLOCK_MUTATED, missing parent, future time,
# local errors): see BlockFailureKind in consensus/validation.nim.
# =============================================================================

proc isKnownInvalid*(sm: SyncManager, hash: BlockHash): bool =
  ## BLOCK_FAILED_VALID check. The persisted BlockIndex.failureFlags is the
  ## authority (invalidateblock / reconsiderblock write it, and it survives a
  ## restart); `failedBlocks` is the in-memory mirror.
  if hash in sm.failedBlocks:
    if sm.chainDb != nil:
      let idx = sm.chainDb.getBlockIndex(hash)
      if idx.isSome and not idx.get().failureFlags.isFailed():
        sm.failedBlocks.excl(hash)   # reconsiderblock cleared it
        return false
    return true
  if sm.chainDb != nil:
    let idx = sm.chainDb.getBlockIndex(hash)
    if idx.isSome and idx.get().failureFlags.isFailed():
      sm.failedBlocks.incl(hash)
      return true
  false

proc markBlockFailed(sm: SyncManager, hash: BlockHash) =
  ## Set BLOCK_FAILED_VALID on `hash` (memory + its persisted index row).
  ## Core marks descendants BLOCK_FAILED_VALID too (BLOCK_FAILED_CHILD is
  ## unused since v25, chain.h), as nimrod's own setBlockFailureFlags does.
  sm.failedBlocks.incl(hash)
  if sm.chainDb == nil:
    return
  let idxOpt = sm.chainDb.getBlockIndex(hash)
  if idxOpt.isSome:
    var idx = idxOpt.get()
    if not idx.failureFlags.isFailed():
      idx.failureFlags.setFlag(BLOCK_FAILED_VALID)
      sm.chainDb.putBlockIndexHashOnly(idx)

proc truncateActiveHeaders(sm: SyncManager, toHeight: int32) =
  ## Cut the active header chain back to `toHeight` (never below the
  ## validated tip — callers guarantee it). Height slots written ahead of the
  ## validated chain for the removed headers are dropped.
  var hc = addr sm.headerChain
  if toHeight < 0 or toHeight >= hc.tipHeight:
    return
  var w = hc.totalWork
  var i = hc.tipHeight
  while i > toHeight:
    if i < int32(hc.hashes.len):
      let h = hc.hashes[i]
      if hc.byHash.getOrDefault(h, -1) == int(i):
        w = subtractWork(w, calculateWork(hc.headers[i].bits))
        hc.byHash.del(h)
        if sm.chainDb != nil and i > sm.chainTipHeight:
          sm.chainDb.deleteHeightIndexIf(i, h)
    dec i
  if hc.cumWork.len == hc.headers.len:
    hc.cumWork.setLen(int(toHeight) + 1)
  else:
    hc.cumWork.setLen(0)  # was not trusted; never let a cut make it look so
  hc.headers.setLen(int(toHeight) + 1)
  hc.hashes.setLen(int(toHeight) + 1)
  hc.tip = hc.hashes[toHeight]
  hc.tipHeight = toHeight
  hc.totalWork = w
  sm.headerTip = hc.tip
  sm.headerTipHeight = toHeight

const MaxActiveChainReconcileDepth = 4032
  ## Longest active-chain suffix reconcileActiveChain grafts block by block
  ## (two retarget periods; MAX_REORG_DEPTH is 288). A longer divergence falls
  ## back to the full block-index re-seed reconcileHeaderTip / boot use.

proc reconcileActiveChain*(sm: SyncManager): bool {.gcsafe, raises: [].} =
  ## Make the active header chain contain the active (validated) chain.
  ##
  ## Core keeps one block index: the best-header chain and `m_chain` share
  ## CBlockIndex objects, and FindNextBlocksToDownload works from
  ## LastCommonAncestor(m_chain.Tip(), pindexBestKnownBlock). nimrod keeps a
  ## separate in-memory header chain that only sync extends, so a connect
  ## that sync did not make — submitblock / generate* on the RPC thread, or a
  ## side-branch reorg onto a fork whose headers sit in sideHeaders — leaves
  ## the header chain on a different branch from ChainState's tip.
  ##
  ## The pre-fix syncLoop "chain tip mismatch" arm resolved that by moving
  ## ChainState's tip POINTER to an ancestor without disconnecting a block, so
  ## the UTXO set and the tip diverged. Here the CHAINSTATE is authoritative
  ## and only the header chain moves: the header-chain branch above the fork
  ## point is demoted to sideHeaders (with its own cumulative work) and the
  ## active blocks are grafted on. If the demoted branch has more work, the
  ## fork-body walk fetches its bodies and acceptSideBranchBlock -> handleReorg
  ## switches to it the Core way: disconnect to the fork point, then connect.
  ##
  ## Returns true if the header chain changed. Cheap when consistent (one
  ## height lookup).
  if sm.chainState == nil or sm.chainDb == nil:
    return false
  try:
    {.gcsafe.}:
      lockChainScope(sm.chainState)  # cs_main: storage/chain_lock.nim
      let tipH = sm.chainTipHeight
      let tip = sm.chainTip
      if tipH < 0:
        return false
      let atTip = sm.headerChain.getHashByHeight(tipH)
      if atTip.isSome and atTip.get() == tip:
        return false

      # Walk the active chain back from the tip to the first block that is on
      # the header chain at its own height: the fork point.
      var path: seq[chainstate.BlockIndex]   # tip first
      var cur = tip
      var curH = tipH
      var walked = true
      while true:
        let onHc = sm.headerChain.getHashByHeight(curH)
        if onHc.isSome and onHc.get() == cur:
          break
        if curH <= 0 or path.len >= MaxActiveChainReconcileDepth:
          walked = false
          break
        let idxOpt = sm.chainDb.getBlockIndex(cur)
        if idxOpt.isNone or idxOpt.get().height != curH:
          walked = false
          break
        path.add idxOpt.get()
        cur = idxOpt.get().header.prevBlock
        dec curH
      if not walked:
        warn "active chain not on the header chain and not graftable — " &
             "re-seeding the header chain from the block index",
             chainTipHeight = tipH, headerTipHeight = sm.headerChain.tipHeight,
             walked = path.len
        sm.headerTipRepairAt = -1
        let rebuilt = loadHeaderChainFromDb(sm.chainDb, sm.params)
        var hc = rebuilt
        # Old active headers off the rebuilt chain are dropped (as boot does);
        # peers re-announce them. Genuine side branches are carried.
        for hash, sh in sm.headerChain.sideHeaders:
          if hash notin hc.byHash:
            hc.sideHeaders[hash] = sh
        sm.headerChain = hc
        sm.headerTip = hc.tip
        sm.headerTipHeight = hc.tipHeight
        return true

      let f = curH
      let oldTipHeight = sm.headerChain.tipHeight
      if sm.headerChain.headers.len != int(oldTipHeight) + 1 or
         sm.headerChain.hashes.len != int(oldTipHeight) + 1:
        warn "reconcileActiveChain: header chain arrays inconsistent, skipped",
             headerTipHeight = oldTipHeight, headers = sm.headerChain.headers.len
        return false
      # Demote the header-chain branch above the fork point. Work at f is the
      # header chain's total minus the headers above it (no genesis walk).
      var baseWork = sm.headerChain.totalWork
      var i = oldTipHeight
      while i > f:
        if i < int32(sm.headerChain.hashes.len) and
           sm.headerChain.byHash.getOrDefault(sm.headerChain.hashes[i], -1) == int(i):
          baseWork = subtractWork(baseWork,
                                  calculateWork(sm.headerChain.headers[i].bits))
        dec i
      var demoted = 0
      if f < oldTipHeight:
        var w = baseWork
        for j in (f + 1) .. oldTipHeight:
          w = addWork(w, calculateWork(sm.headerChain.headers[j].bits))
          sm.headerChain.sideHeaders[sm.headerChain.hashes[j]] = SideHeader(
            header: sm.headerChain.headers[j], height: j, totalWork: w)
          inc demoted
        sm.truncateActiveHeaders(f)
      # Graft the active blocks f+1 .. tip.
      var w = baseWork
      for k in countdown(path.high, 0):
        let idx = path[k]
        sm.headerChain.sideHeaders.del(idx.hash)
        let pos = sm.headerChain.headers.len
        let cacheOk = sm.headerChain.cumWork.len == pos
        sm.headerChain.headers.add(idx.header)
        sm.headerChain.hashes.add(idx.hash)
        sm.headerChain.byHash[idx.hash] = pos
        let hw = calculateWork(idx.header.bits)
        w = addWork(w, hw)
        if cacheOk:
          sm.headerChain.cumWork.add(addWork(sm.headerChain.cumWork[pos - 1], hw))
      if path.len > 0:
        sm.headerChain.tip = path[0].hash
        sm.headerChain.tipHeight = tipH
        sm.headerChain.totalWork = w
      sm.headerTip = sm.headerChain.tip
      sm.headerTipHeight = sm.headerChain.tipHeight
      # Buffered bodies were keyed by the OLD header heights above the fork.
      var drop: seq[int32]
      for ht in sm.receivedBlocks.keys:
        if ht > f:
          drop.add(ht)
      for ht in drop:
        sm.delReceivedBlock(ht)
        sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      if sm.headerChain.headers.len > 0:
        sm.chainState.updateBestHeaderInfo(
          sm.headerChain.totalWork, sm.headerChain.tipHeight,
          sm.headerChain.headers[^1].bits)
      warn "header chain moved onto the active chain (tip changed outside sync)",
           forkHeight = f, chainTipHeight = tipH, tip = $tip,
           grafted = path.len, demotedToSide = demoted,
           droppedBuffered = drop.len
      return true
  except CatchableError as e:
    warn "reconcileActiveChain failed", error = e.msg
    return false
  except Exception as e:
    warn "reconcileActiveChain failed", error = e.msg
    return false

proc promoteBestValidSideBranch(sm: SyncManager) =
  ## Core RecalculateBestHeader after InvalidChainFound: once the failed
  ## branch is gone, the most-work VALID header becomes the download target.
  ## Only branches forking at or above the validated tip are switched here
  ## (their bodies then download as plain active-chain extensions, e.g. the
  ## valid sibling at the failed block's height); a fork below the validated
  ## tip stays in sideHeaders, where the fork-body walk + acceptSideBranchBlock
  ## reorg path already owns it.
  let candOpt = sm.headerChain.heaviestSideTip()
  if candOpt.isNone:
    return
  let cand = candOpt.get()
  if compareWork(cand.totalWork, sm.headerChain.totalWork) <= 0:
    return
  var branch: seq[tuple[hash: BlockHash, sh: SideHeader]]
  var curHash = BlockHash(doubleSha256(serialize(cand.header)))
  var cur = cand
  while true:
    branch.add((hash: curHash, sh: cur))
    let prev = cur.header.prevBlock
    if prev in sm.headerChain.sideHeaders:
      curHash = prev
      cur = sm.headerChain.sideHeaders[prev]
    else:
      break
  let forkOpt = sm.headerChain.getHeight(branch[^1].sh.header.prevBlock)
  if forkOpt.isNone:
    return
  let f = forkOpt.get()
  if f < sm.chainTipHeight or branch[^1].sh.height != f + 1:
    return
  # Demote the (valid, unconnected) active headers above the fork point.
  if f < sm.headerChain.tipHeight:
    let base = sm.headerChain.resolveParentWork(sm.headerChain.hashes[f])
    if base.isNone:
      return
    var w = base.get().totalWork
    for i in (f + 1) .. sm.headerChain.tipHeight:
      w = addWork(w, calculateWork(sm.headerChain.headers[i].bits))
      sm.headerChain.sideHeaders[sm.headerChain.hashes[i]] = SideHeader(
        header: sm.headerChain.headers[i], height: i, totalWork: w)
    sm.truncateActiveHeaders(f)
  for j in countdown(branch.high, 0):
    let (h, sh) = branch[j]
    sm.headerChain.sideHeaders.del(h)
    let idx = sm.headerChain.headers.len
    let cacheOk = sm.headerChain.cumWork.len == idx
    sm.headerChain.headers.add(sh.header)
    sm.headerChain.hashes.add(h)
    sm.headerChain.byHash[h] = idx
    if cacheOk:
      sm.headerChain.cumWork.add(addWork(sm.headerChain.cumWork[idx - 1],
                                         calculateWork(sh.header.bits)))
  sm.headerChain.totalWork = cand.totalWork
  sm.headerChain.tip = branch[0].hash
  sm.headerChain.tipHeight = cand.height
  sm.headerTip = branch[0].hash
  sm.headerTipHeight = cand.height
  info "best header moved to the most-work valid branch",
       tip = $branch[0].hash, height = cand.height, forkHeight = f

proc invalidChainFound*(sm: SyncManager, hash: BlockHash) =
  ## Mark `hash` and every known descendant failed, drop them from the header
  ## chain / side headers / download state, and move the best header to the
  ## most-work valid branch (Core InvalidBlockFound + InvalidChainFound +
  ## RecalculateBestHeader). Never touches the validated chain.
  var dead = initHashSet[BlockHash]()
  dead.incl(hash)
  var truncateTo = -1'i32
  let hOpt = sm.headerChain.getHeight(hash)
  if hOpt.isSome and hOpt.get() > sm.chainTipHeight:
    let h = hOpt.get()
    for i in h .. sm.headerChain.tipHeight:
      let hh = sm.headerChain.getHashByHeight(i)
      if hh.isSome:
        dead.incl(hh.get())
    truncateTo = h - 1
  var changed = true
  while changed:
    changed = false
    for k, sh in sm.headerChain.sideHeaders:
      if k notin dead and sh.header.prevBlock in dead:
        dead.incl(k)
        changed = true
  for d in dead:
    sm.markBlockFailed(d)
    sm.headerChain.sideHeaders.del(d)
    if d in sm.requestedHashes:
      sm.requestedHashes.excl(d)
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    sm.blockSource.del(d)
  var drop: seq[int32]
  for ht, b in sm.receivedBlocks:
    if BlockHash(doubleSha256(serialize(b.header))) in dead:
      drop.add(ht)
  for ht in drop:
    sm.delReceivedBlock(ht)
    sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
  if truncateTo >= 0:
    sm.truncateActiveHeaders(max(truncateTo, sm.chainTipHeight))
  sm.promoteBestValidSideBranch()
  if sm.chainState != nil and sm.headerChain.headers.len > 0:
    sm.chainState.updateBestHeaderInfo(
      sm.headerChain.totalWork, sm.headerChain.tipHeight,
      sm.headerChain.headers[^1].bits)
  warn "InvalidChainFound: block marked BLOCK_FAILED_VALID",
       hash = $hash, failed = dead.len,
       headerTipHeight = sm.headerChain.tipHeight,
       chainTipHeight = sm.chainTipHeight

proc dropInvalidHeaderSuccessor*(sm: SyncManager): bool =
  ## invalidateblock (RPC) disconnects the tip and marks it BLOCK_FAILED_VALID
  ## in the block index, but the header chain sync downloads along still runs
  ## through it. Core's InvalidChainFound recalculates the best header so
  ## the failed branch is never fetched or connected again; do the same when
  ## the header chain's successor of the active tip is known-invalid.
  if sm.chainState == nil:
    return false
  let tipH = sm.chainTipHeight
  if sm.headerChain.tipHeight <= tipH:
    return false
  let nextOpt = sm.headerChain.getHashByHeight(tipH + 1)
  if nextOpt.isNone or not sm.isKnownInvalid(nextOpt.get()):
    return false
  sm.invalidChainFound(nextOpt.get())
  true

proc segwitActiveAt(sm: SyncManager, height: int32): bool =
  height >= int32(sm.params.segwitHeight)

proc confirmVerdict(sm: SyncManager, kind: BlockFailureKind, blk: Block,
                    height: int32): BlockFailureKind =
  ## A consensus failure only condemns the HASH if this body is the one the
  ## header commits to; otherwise it is a mutated copy (Core BLOCK_MUTATED).
  if kind == bfkInvalid and
     not bodyMatchesCommitments(blk, sm.segwitActiveAt(height)):
    return bfkMutated
  kind

proc punishForBlock(sm: SyncManager, peer: Peer, kind: BlockFailureKind,
                    reason: string) =
  ## MaybePunishNodeForBlock: BLOCK_CONSENSUS / BLOCK_MUTATED -> Misbehaving
  ## (disconnect; a local address is not discouraged — misbehavingPeer).
  if peer == nil or sm.peerManager == nil or kind == bfkUndecided:
    return
  if peer.state != psReady and peer.state != psConnected:
    return
  sm.peerManager.misbehavingPeer(peer, ScoreInvalidBlock, reason)

proc noteBlockSource(sm: SyncManager, hash: BlockHash, peer: Peer) =
  if peer == nil:
    return
  if sm.blockSource.len >= 4096:
    sm.blockSource.clear()
  sm.blockSource[hash] = peer

proc cachedInvalidAnnouncement(sm: SyncManager, peer: Peer, hash: BlockHash) =
  ## BLOCK_CACHED_INVALID (AcceptBlockHeader "duplicate-invalid"):
  ## MaybePunishNodeForBlock discourages an OUTBOUND peer on an invalid chain,
  ## never an inbound one. Either way the block is not fetched, and the peer's
  ## claimed height no longer counts as having our blocks.
  if peer == nil:
    return
  peer.onInvalidChain = true
  if sm.syncPeer == peer:
    sm.syncPeer = nil
    sm.state = ssIdle
  if peer.direction == pdOutbound and sm.peerManager != nil:
    sm.peerManager.misbehavingPeer(peer, ScoreInvalidBlock,
        "duplicate-invalid: " & $hash)
  else:
    debug "announcement of a cached-invalid block (inbound, not punished)",
          peer = $peer, hash = $hash

proc handleBlockAnnouncement*(sm: SyncManager, peer: Peer,
                              hashes: seq[BlockHash]) {.async.} =
  ## Block `inv` from any peer (Core headers-first, net_processing.cpp
  ## 4051-4122): record what the peer has (UpdateBlockAvailability) and,
  ## for a hash we have no header for, ask THAT peer for headers. Bodies
  ## are then fetched by the downloader from peers known to have them.
  ##
  ## nimrod used to answer a block inv with getdata for the body. With the
  ## header unknown, the body could not connect and was dropped, and the
  ## only header source was the single polled sync peer — so a chain
  ## announced by any other peer was never synced (regtest relay test,
  ## 2026-09-26: nimrod stayed at 0 while Core A announced 101 blocks).
  var unknown: Option[BlockHash]
  for h in hashes:
    let ho = sm.headerChain.getHeight(h)
    if ho.isSome:
      peer.noteBestKnownHeight(ho.get())
    elif not sm.headerChain.hasAnyHeader(h):
      # A failed block is still a KNOWN block (Core AlreadyHaveBlock: it is in
      # m_block_index): never ask for its header or body again.
      if sm.isKnownInvalid(h):
        peer.onInvalidChain = true
        continue
      unknown = some(h)   # Core keeps the LAST unknown (best_block)
  if unknown.isNone:
    return
  let nowSecs = getTime().toUnix()
  # Decide before the await: a failed send clears sm.syncPeer (rotation).
  let syncingWithPeer = sm.syncPeer == peer
  let tipRecent = sm.headerTipIsRecent(nowSecs)
  if not invShouldTriggerGetHeaders(syncingWithPeer, tipRecent,
                                    peer.invTriggeredGetHeaders,
                                    unknown.get(), sm.lastInvHeadersTrigger):
    return
  if not getHeadersRequestAllowed(peer.lastGetHeadersMs,
                                  int64(epochTime() * 1000.0)):
    return
  info "block inv for unknown header, requesting headers",
       peer = $peer, hash = $unknown.get(),
       headerTip = sm.headerChain.tipHeight
  await sm.requestHeaders(peer)
  if not syncingWithPeer and not tipRecent:
    peer.invTriggeredGetHeaders = true
    sm.lastInvHeadersTrigger = unknown.get()

type ForkHeaderOutcome* = enum
  ## Result of trying to accept a header that does NOT extend the active tip.
  fhoAccepted       ## stored as a competing-fork header (do NOT ban)
  fhoNotFork        ## parent is unknown — caller treats as a genuine bad header
  fhoBadPow         ## PoW failed — caller bans (genuine-bad)
  fhoBadDiffbits    ## nBits != GetNextWorkRequired — the header IS invalid
                    ## (Core "bad-diffbits", validation.cpp:4088); caller bans
  fhoCannotEvaluate ## an ancestor the difficulty rule needs is missing from
                    ## OUR index.  The header is NOT known-invalid — caller
                    ## drops it, asks for the bridging headers, and applies
                    ## NO peer penalty.  Our gap is not peer misbehaviour.
  fhoBadHeader      ## time-too-old / time-timewarp-attack / bad-version
                    ## (Core BLOCK_INVALID_HEADER, validation.cpp:4092-4118);
                    ## the header IS invalid — caller bans
  fhoTimeTooNew     ## time-too-new (Core BLOCK_TIME_FUTURE, :4108): not stored,
                    ## and, as in Core (net_processing.cpp:1943), not punished

proc acceptForkHeader*(sm: SyncManager, header: BlockHeader,
                       hash: BlockHash,
                       minPowChecked: bool): ForkHeaderOutcome =
  ## Try to accept a header that branches BELOW the active tip (a competing
  ## fork) WITHOUT banning the peer.
  ##
  ## Checks applied, in Bitcoin Core's AcceptBlockHeader order:
  ##   * sub-minimumChainWork      -> fhoNotFork, PRESYNC-gated (anti-DoS)
  ##   * PoW-invalid               -> fhoBadPow  (ban)
  ##   * no resolvable parent      -> fhoNotFork (caller falls back to ban)
  ##   * nBits != required         -> fhoBadDiffbits (ban)
  ##   * required not computable   -> fhoCannotEvaluate (drop, NO penalty)
  ##   * time-too-old, BIP94 timewarp, bad-version -> fhoBadHeader (ban)
  ##   * time-too-new              -> fhoTimeTooNew (drop, NO penalty)
  ##   * MTP window not resolvable -> fhoCannotEvaluate (drop, NO penalty)
  ##
  ## The time and version gates (Core validation.cpp:4092-4118) read the
  ## fork's OWN parent and an MTP walked along its own prev pointers.
  ##
  ## W168: the bad-diffbits gate was previously ABSENT from this arm on every
  ## network.  The original design note here claimed Core defers the contextual
  ## checks on the header path — it does not.  AcceptBlockHeader calls
  ## ContextualCheckBlockHeader for EVERY header (validation.cpp:4224), fork
  ## headers included, and bad-diffbits is its FIRST check (validation.cpp:4088).
  ## Deferring it to the body path left the exact header-spam DoS Core warns
  ## about at validation.cpp:4076-4078: each admitted header costs an unevicted
  ## `sideHeaders` entry plus a persisted RocksDB row, and a difficulty-1 chain
  ## is free to produce, so memory and disk grow without bound.  (It could never
  ## flip the tip — the work comparison still governs that — so the impact was
  ## resource exhaustion, not chain takeover.)
  ##
  ## On fhoAccepted the header is stored in `headerChain.sideHeaders` AND, like
  ## the active-extension arm, written to the DB block index as a bsHeaderOnly
  ## by-hash row (never claiming the active height->hash slot).

  # Anti-DoS: a fork header that has NOT been work-verified by PRESYNC may only
  # be accepted as a side branch when the network's minimumChainWork is zero
  # (regtest) — exactly the gate validateHeader applies to active headers.
  # Reference: validation.cpp:4220-4229 (min_pow_checked).
  if not minPowChecked:
    var isZeroMinWork = true
    for b in sm.params.minimumChainWork:
      if b != 0:
        isZeroMinWork = false
        break
    if not isZeroMinWork:
      return fhoNotFork

  # PoW must hold for every header, active or fork.  This is the genuine-bad
  # discriminator: an invalid-PoW header is rejected (peer banned by caller),
  # never stored as a side branch.
  if not validateHeaderPoW(header):
    return fhoBadPow

  # Parent must resolve to a KNOWN below-tip ancestor (active chain or an
  # already-stored fork header).  If it does not, this is not a recognisable
  # competing branch — let the caller fall back to its unlinked-header ban.
  # Existence only: the parent's cumulative work is not needed until the
  # header has passed bad-diffbits (Core: ContextualCheckBlockHeader runs
  # before AddToBlockIndex sums nChainWork).
  if not sm.headerChain.hasAnyHeader(header.prevBlock):
    return fhoNotFork

  # Gate 1 — bad-diffbits (Core validation.cpp:4086-4089), run for fork headers
  # exactly as for active ones.  Ancestors are resolved by prev-pointer hops
  # across the active chain AND sideHeaders, so the required nBits is computed
  # from THIS CANDIDATE's ancestry — never from our active chain's height index,
  # which at a fork point describes a different branch entirely.
  case sm.headerChain.checkHeaderDiffbits(header, sm.params)
  of dboOk:
    discard
  of dboBadDiffbits:
    return fhoBadDiffbits
  of dboUnevaluable:
    return fhoCannotEvaluate

  let parent = sm.headerChain.resolveParentWork(header.prevBlock)
  if parent.isNone:
    return fhoNotFork
  let p = parent.get()
  let forkHeight = p.height + 1
  # Cumulative work = parent.totalWork + this header's work, on the SAME
  # canonical work path (calculateWork/addWork) that builds the active chain's
  # totalWork, so the two are directly comparable (Core nChainWork parity).
  let cumWork = addWork(p.totalWork, calculateWork(header.bits))

  # Gates 2-5 of ContextualCheckBlockHeader (Core validation.cpp:4092-4118),
  # against this candidate's own parent and its own MTP window.  Nothing has
  # been stored yet, so a rejection leaves no sideHeaders entry and no DB row.
  let parentHdr = sm.headerChain.lookupHeaderByHash(header.prevBlock)
  let forkMtp = sm.headerChain.medianTimePastByAncestry(header.prevBlock)
  if parentHdr.isNone or forkMtp.isNone:
    return fhoCannotEvaluate
  case checkHeaderContext(header, forkHeight, parentHdr.get().header,
                          header.prevBlock, forkMtp.get(), sm.params)
  of hcoOk: discard
  of hcoTimeTooNew: return fhoTimeTooNew
  of hcoTimeTooOld, hcoTimewarp, hcoBadVersion: return fhoBadHeader

  sm.headerChain.sideHeaders[hash] = SideHeader(
    header: header,
    height: forkHeight,
    totalWork: cumWork
  )

  # Persist a header-only by-hash row so the body path's getBlockIndex(prevHash)
  # parent lookup + getAncestor walks find the fork header on disk (same row the
  # active arm writes).  NEVER claim the height->hash slot: that mapping belongs
  # to the active chain until a reorg actually switches it.
  if sm.chainDb != nil:
    let hdrIdx = chainstate.BlockIndex(
      hash: hash,
      height: forkHeight,
      status: bsHeaderOnly,
      prevHash: header.prevBlock,
      header: header,
      totalWork: cumWork,
      nTx: 0
    )
    sm.chainDb.putBlockIndexHashOnly(hdrIdx)

  info "accepted competing-fork header (side branch)", peer = "fork",
       forkHeight = forkHeight,
       forkTipWorkGTActive = (compareWork(cumWork, sm.headerChain.totalWork) > 0)
  fhoAccepted

proc handleHeaders*(sm: SyncManager, peer: Peer,
                    headers: seq[BlockHeader]) {.async.} =
  ## Handle received headers message
  ## Validate PoW, chain linkage, MTP, difficulty retarget
  ## Implements PRESYNC/REDOWNLOAD anti-DoS protection for low-work headers
  ## Request more if 2000 headers received, tip reached if < 2000

  # Log the inbound batch BEFORE any filtering so a silent drop
  # (unconnecting / incomplete-low-work / PRESYNC consume) is visible.
  if headers.len == 0:
    info "received headers", peer = $peer, count = 0,
         connectsToTip = false, tipHeight = sm.headerChain.tipHeight
  else:
    info "received headers", peer = $peer, count = headers.len,
         firstPrev = $headers[0].prevBlock,
         connectsToTip = (headers[0].prevBlock == sm.headerChain.tip),
         tipHeight = sm.headerChain.tipHeight

  # LIVENESS FIX (A): enforce the header-tip invariant on the INBOUND edge as
  # well as the outbound one (requestHeaders).  Without this the wedge only
  # clears on the next getheaders; with it, the first batch that arrives while
  # the pointer is behind heals it and is then processed against the repaired
  # chain — which is exactly what a restart did for free on 2026-08-23
  # ("first batch accepted=9 tipHeight=963741").
  discard sm.reconcileActiveChain()
  discard sm.reconcileHeaderTip()
  # A headers message is a response — this peer is not mute.
  sm.stalledSyncPeerKeys.excl(peerSyncKey(peer))
  # Core ProcessHeadersMessage: any headers message clears the in-flight
  # getheaders timestamp, so the next announcement may ask again.
  peer.lastGetHeadersMs = 0

  if headers.len == 0:
    # No headers = we're at tip (or peer has nothing more)
    # Check if we have an active low-work sync for this peer
    if getPeerId(peer) in sm.peerHeadersSync:
      let syncState = sm.peerHeadersSync[getPeerId(peer)]
      if syncState.getState() != Done:
        # Empty response during low-work sync - peer stopped early
        debug "peer stopped sending during low-work sync",
              peer = $peer, state = $syncState.getState()
        sm.cleanupPeerHeadersSync(getPeerId(peer))

    # Nothing after the fork point of our locator: the peer's chain ends at
    # or below our best header. Cap its version-message claim accordingly.
    peer.noteHeadersTip(sm.locatorStartHeight())
    info "header sync complete", tipHeight = sm.headerChain.tipHeight
    sm.state = ssDownloadingBlocks
    return

  # Core ProcessHeadersMessage runs CheckHeadersPoW (net_processing.cpp:
  # 2617-2631, 2985) before ANY routing: every header's PoW against powLimit,
  # then CheckHeadersAreContinuous.  classifyHeaderBatch's "last header is
  # already known → no memory cost" shortcut is only sound for a continuous
  # batch; without this gate a fresh low-work fork followed by one of OUR
  # headers went direct and every fork header was stored in sideHeaders
  # (security audit C2, 2026-10-31: 499,850 headers on one connection).
  let batchCheck = checkHeadersBatchPoW(headers, sm.params)
  if batchCheck.len > 0:
    warn "rejecting headers batch", peer = $peer, count = headers.len,
         reason = batchCheck
    if sm.peerManager != nil:
      sm.peerManager.misbehavingPeer(peer, ScoreInvalidBlockHeader, batchCheck)
    if sm.syncPeer == peer:
      sm.syncPeer = nil
      sm.state = ssIdle
    return

  # Make a mutable copy for anti-DoS processing
  var headersToProcess = headers

  # G8 (W97): track whether cumulative chain work has been verified by
  # the PRESYNC/REDOWNLOAD anti-DoS pipeline.  Headers that arrive through
  # PRESYNC/REDOWNLOAD have already proven work >= minimumChainWork;
  # direct headers from a random peer have not.
  # Reference: validation.cpp:4220-4229 (min_pow_checked flag).
  var minPowChecked = false

  # Check if this is a continuation of an active low-work header sync
  if sm.isContinuationOfLowWorkHeadersSync(peer, headersToProcess):
    # Headers were processed through anti-DoS sync — work is validated.
    minPowChecked = true
    if headersToProcess.len == 0:
      # All headers consumed by presync phase, request more
      if getPeerId(peer) in sm.peerHeadersSync:
        let syncState = sm.peerHeadersSync[getPeerId(peer)]
        if syncState.getState() != Done:
          # Full chain_start exponential locator (Core parity, headerssync.cpp:296).
          let locator = sm.buildPresyncLocator(syncState)
          if locator.len > 0:
            await peer.sendGetHeaders(
              locator.mapIt(BlockHash(it)),
              BlockHash(default(array[32, byte])))
      return
    # Otherwise, fall through to normal processing with validated headers
  elif headersToProcess.len > 0:
    # No active low-work sync for this peer.  Classify the batch exactly as
    # Bitcoin Core's ProcessHeadersMessage does: find the connection point
    # (`chain_start_header`) and, if the chain connects, run the anti-DoS
    # decision against it.  The connection point may be our tip OR an
    # earlier branch point — Core does NOT special-case the tip, and
    # neither does classifyHeaderBatch.  A from-genesis sync therefore
    # enters the PRESYNC pipeline instead of being validated directly with
    # minPowChecked=false (which rejected the height-1 header with
    # "too-little-chainwork" and banned the honest peer).
    let cls = sm.classifyHeaderBatch(headersToProcess)

    case cls.routing
    of hbrUnconnecting:
      # headers[0].prevBlock not in our header chain.  Bitcoin Core
      # (net_processing.cpp::ProcessHeadersMessage) tolerates up to
      # MaxNumUnconnectingHeadersMsgs=10 successive unconnecting
      # messages before banning.  Pre-fix, nimrod immediately
      # called misbehavingPeer(20)+ban after a few hits, dropping
      # honest peers caught in transient reorgs.  See
      # CORE-PARITY-AUDIT/_header-sync-dos-cross-impl-audit-2026-05-06-part1.md
      # (Pattern B).
      let pid = getPeerId(peer)
      sm.unconnectingHeaders[pid] = sm.unconnectingHeaders.getOrDefault(pid,
          0) + 1
      let count = sm.unconnectingHeaders[pid]
      if count > MaxNumUnconnectingHeadersMsgs:
        warn "peer exceeded MAX_NUM_UNCONNECTING_HEADERS_MSGS, banning",
             peer = $peer, count = count, max = MaxNumUnconnectingHeadersMsgs
        sm.peerManager.misbehavingPeer(peer, 20, "too many unconnecting headers")
        sm.unconnectingHeaders.del(pid)
        return
      # Under threshold: do NOT ban.  Re-issue getheaders so the
      # peer can find a common ancestor (Core's
      # FindForkInGlobalIndex behavior).
      info "unconnecting headers from peer, re-requesting",
           peer = $peer, count = count, max = MaxNumUnconnectingHeadersMsgs,
           prevBlock = $headersToProcess[0].prevBlock
      await sm.requestHeaders(peer)
      return

    of hbrAntiDoS:
      # Headers connect but claimed work is below the anti-DoS threshold —
      # route through the PRESYNC/REDOWNLOAD pipeline.  tryLowWorkHeadersSync
      # recomputes the same threshold internally and, when it starts a
      # sync, sets headersToProcess to the headers it has cleared/validated.
      if sm.tryLowWorkHeadersSync(peer, cls.connectHeight, cls.connectHash,
                                  cls.connectBits, cls.connectWork,
                                  headersToProcess):
        # PRESYNC consumed the batch (or it was an incomplete low-work
        # message).  Request more if the sync is still running.
        if headersToProcess.len == 0:
          if getPeerId(peer) in sm.peerHeadersSync:
            let syncState = sm.peerHeadersSync[getPeerId(peer)]
            if syncState.getState() != Done:
              # Full chain_start exponential locator (Core parity, headerssync.cpp:296).
              let locator = sm.buildPresyncLocator(syncState)
              if locator.len > 0:
                await peer.sendGetHeaders(
                  locator.mapIt(BlockHash(it)),
                  BlockHash(default(array[32, byte])))
          return
        # tryLowWorkHeadersSync may also hand back PoW-validated headers
        # for direct storage (the REDOWNLOAD output path); those have
        # already cleared the work threshold.
        minPowChecked = true
      else:
        # tryLowWorkHeadersSync returned false → the recomputed
        # total_work >= threshold after all (degenerate race; classify and
        # tryLowWork share the same threshold + no await separates them, so
        # this is effectively unreachable).  Work is met → safe to validate
        # directly, exactly Core's "TryLowWorkHeadersSync returned false"
        # path which calls ProcessNewBlockHeaders with min_pow_checked=true.
        minPowChecked = true

    of hbrDirect:
      # Headers connect AND already carry enough cumulative work to clear
      # the anti-DoS threshold (Core's GetAntiDoSWorkThreshold).  This is
      # the case Core handles by skipping TryLowWorkHeadersSync entirely
      # and calling ProcessNewBlockHeaders with min_pow_checked=true.
      # On regtest the threshold is zero, so every connecting batch lands
      # here — matching the pre-W97 behaviour for regtest.
      minPowChecked = true

  # Normal header processing (either direct or validated through anti-DoS)
  var accepted = 0
  var lastValidHeight = sm.headerChain.tipHeight

  for header in headersToProcess:
    # Calculate hash
    let headerBytes = serialize(header)
    let hash = BlockHash(doubleSha256(headerBytes))

    # Skip if already have this header (active chain or a stored fork header).
    if sm.headerChain.hasAnyHeader(hash):
      # The peer has it (Core UpdateBlockAvailability on every header).
      let knownHeight = sm.headerChain.getHeight(hash)
      if knownHeight.isSome:
        peer.noteBestKnownHeight(knownHeight.get())
      elif hash in sm.headerChain.sideHeaders:
        peer.lastSideAnnounce = hash
      continue

    # BLOCK_CACHED_INVALID: Core AcceptBlockHeader returns "duplicate-invalid"
    # for a header already marked BLOCK_FAILED_VALID and ProcessNewBlockHeaders
    # stops at the first failing header — the block is never fetched again.
    if sm.isKnownInvalid(hash):
      sm.cachedInvalidAnnouncement(peer, hash)
      return
    # BLOCK_INVALID_PREV: a new header building on a failed block
    # (AcceptBlockHeader "bad-prevblk") — Misbehaving for every peer.
    # In-memory first (no DB read per header), then the persisted flag:
    # reconsiderblock clears it, and isKnownInvalid drops the stale mirror.
    if header.prevBlock in sm.failedBlocks and
       sm.isKnownInvalid(header.prevBlock):
      sm.markBlockFailed(hash)
      peer.onInvalidChain = true
      if sm.syncPeer == peer:
        sm.syncPeer = nil
        sm.state = ssIdle
      if sm.peerManager != nil:
        sm.peerManager.misbehavingPeer(peer, ScoreInvalidBlock,
                                       "bad-prevblk: " & $hash)
      return

    # Check that this header connects to our chain
    let expectedHeight = sm.headerChain.tipHeight + 1

    if expectedHeight > 0:
      let prevHashOpt = sm.headerChain.getHashByHeight(expectedHeight - 1)
      if prevHashOpt.isNone:
        warn "cannot find previous header", height = expectedHeight - 1
        break

      if header.prevBlock != prevHashOpt.get():
        # The header does NOT extend the active tip.  Before treating it as a
        # genuine bad/unlinked header (ban), try the FORK ARM: a header that
        # branches off a KNOWN below-tip ancestor is a legitimate competing
        # chain, not an attack.  Pre-fix nimrod banned every such peer here,
        # which is exactly the reorg-drop blocker (a heavier branch forking
        # below the tip got the honest peer disconnected and the node stuck).
        #
        # acceptForkHeader runs PoW + parent-exists + the full
        # ContextualCheckBlockHeader set (bad-diffbits, time-too-old, BIP94
        # timewarp, time-too-new, bad-version) against the fork's own
        # ancestry, as Core AcceptBlockHeader does (validation.cpp:4224), and
        # only then stores the header to sideHeaders + a bsHeaderOnly DB row.
        # It returns fhoNotFork when the parent is UNKNOWN — i.e. a true
        # unlinked header — in which case we fall through to the original ban.
        # PoW-invalid forks (fhoBadPow) are ALSO banned: genuine-bad rejection
        # is not weakened.
        let fho = sm.acceptForkHeader(header, hash, minPowChecked)
        case fho
        of fhoAccepted:
          # Stored as a competing fork.  Do NOT touch the active chain tip,
          # do NOT ban, just move to the next header in the batch.
          accepted += 1
          peer.lastSideAnnounce = hash
          continue
        of fhoCannotEvaluate:
          # OUR index is missing an ancestor the difficulty rule needs (a fork
          # header stored before a restart, a snapshot-truncated chain).  The
          # header is not known-invalid, so penalising the peer would punish it
          # for our gap (see the W168 note on ForkHeaderOutcome).  Drop the
          # batch and ask for the bridging headers instead — one request per
          # inbound message, so this cannot amplify.
          info "cannot evaluate fork header difficulty — requesting bridging headers",
               peer = $peer, prevBlock = $header.prevBlock
          await sm.requestHeaders(peer)
          return
        of fhoTimeTooNew:
          # Core BLOCK_TIME_FUTURE: the header may become valid later, so it
          # is dropped without a penalty (net_processing.cpp:1943).  Like
          # Core, stop at the first header that fails.
          info "fork header timestamp too far in future — dropped",
               peer = $peer, hash = $hash
          return
        of fhoNotFork, fhoBadPow, fhoBadDiffbits, fhoBadHeader:
          # Genuine unlinked/orphan header or PoW-invalid fork: ban as before.
          warn "received unlinked header", peer = $peer,
               expected = $prevHashOpt.get(), got = $header.prevBlock,
               forkOutcome = $fho
          # G17 (W99): use Misbehaving framework so noBan/manual guards are
          # respected.  Bitcoin Core: Misbehaving(peer, 100, "invalid header").
          sm.peerManager.misbehavingPeer(peer, ScoreInvalidBlockHeader,
                                         "block-invalid-header-disconnected")
          sm.syncPeer = nil
          sm.state = ssIdle
          return

    # Validate the header.
    # G8 (W97): pass minPowChecked so validateHeader rejects headers whose
    # claimed chain work has not been verified via PRESYNC/REDOWNLOAD when
    # params.minimumChainWork is non-zero.  Raw direct-peer headers arrive
    # with minPowChecked=false; PRESYNC-validated batches arrive with true.
    let (valid, error) = validateHeader(header, sm.headerChain, expectedHeight,
                                        sm.params,
                                        minPowChecked = minPowChecked)
    if not valid:
      if isUnevaluableHeaderError(error):
        # W168: "we could not evaluate the rule", NOT "the header is invalid".
        # An ancestor the difficulty computation needs is missing from our
        # index; that is our gap, so no misbehaviour score, no disconnect.
        # Ask for the bridging headers and stop processing this batch — one
        # request per inbound message, so this cannot amplify.
        info "cannot evaluate header difficulty — requesting bridging headers",
             peer = $peer, height = expectedHeight
        await sm.requestHeaders(peer)
        return
      if isNoPunishHeaderError(error):
        # time-too-new: Core MaybePunishNodeForBlock breaks on
        # BLOCK_TIME_FUTURE (net_processing.cpp:1943) and ProcessHeadersMessage
        # just returns (:3093) — drop the header and the rest of this batch,
        # no misbehaviour, and leave syncPeer / state alone.  Resetting them
        # (as the banning branch below does for a peer it has just
        # disconnected) would re-select this still-connected peer and re-ask
        # it for the same header in a loop.  If it is our sync peer and never
        # sends anything else, the headers-sync timeout rotates it
        # (handleHeadersSyncTimeout).  The header is not stored, so it can be
        # offered again once it is no longer too far ahead of our clock.
        info "header timestamp too far in the future — dropped, peer not punished",
             peer = $peer, height = expectedHeight,
             timestamp = header.timestamp
        return
      warn "invalid header", peer = $peer, height = expectedHeight, error = error
      # G17 (W99): use Misbehaving framework so noBan/manual guards are
      # respected.  Bitcoin Core: Misbehaving(peer, 100, "invalid header received").
      sm.peerManager.misbehavingPeer(peer, ScoreInvalidBlockHeader,
                                     "invalid header received")
      sm.syncPeer = nil
      sm.state = ssIdle
      return

    # Add header to chain (seq, hash index, cumulative work, work cache, tip)
    sm.headerChain.appendActiveHeader(header, hash, expectedHeight)
    sm.headerTip = hash
    sm.headerTipHeight = expectedHeight

    # Persist the accepted header into the DB block index (status
    # bsHeaderOnly).  Core loads the FULL block tree (CBlockIndex map,
    # headers included) before validating any block body; nimrod previously
    # kept accepted headers only in the in-memory `headerChain` and wrote
    # block-index rows lazily from connectBlock/connectBlockIBD when the
    # BODY connected.  That gap is fatal to assumeUTXO snapshot bootstrap:
    # after `--load-snapshot` the UTXO set + tip are at the snapshot base
    # (e.g. 944183) but NO block-index row exists for it, so when block
    # 944184's body arrives `acceptAndConnectBlock` does
    # `cs.db.getBlockIndex(prevHash)` (validation.nim:2118) and rejects it
    # with "prev block ... not in chain index"; the contextual checks of
    # 944184 (getNextWorkRequired getAncestor walk + getMtpForHeight, which
    # both read `cs.db`) likewise have nothing to walk.  Persisting headers
    # as they are accepted makes the DB block index the single source of
    # truth the validation path already reads, so once header sync (from
    # genesis — headers are the cheap part assumeUTXO does NOT skip) passes
    # the snapshot base, the parent lookup + contextual walks all succeed
    # and forward block-body download/connect proceeds from base+1.
    #
    # Safe for the genesis path: connectBlock/connectBlockIBD write the
    # authoritative full BlockIndex (status bsValidated, undoPos, nTx) with
    # the same key when the body connects, overwriting this header-only row.
    # We only claim the height->hash slot when no body-backed row already
    # owns it (header sync always runs ahead of body sync, so these are
    # heights with no connected body yet — and they carry the real chain
    # headers).
    if sm.chainDb != nil:
      let hdrIdx = chainstate.BlockIndex(
        hash: hash,
        height: expectedHeight,
        status: bsHeaderOnly,
        prevHash: header.prevBlock,
        header: header,
        totalWork: sm.headerChain.totalWork,
        nTx: 0
      )
      # by-hash row: required for getBlockIndex(prevHash) parent lookup and
      # the getAncestor retarget walk.
      sm.chainDb.putBlockIndexHashOnly(hdrIdx)
      # height->hash row: only if no body-backed block already owns this
      # height (do not clobber a connected block's authoritative mapping).
      if sm.chainDb.getBlockHashByHeight(expectedHeight).isNone:
        sm.chainDb.putBlockIndex(hdrIdx)

    lastValidHeight = expectedHeight
    accepted += 1
    peer.noteBestKnownHeight(expectedHeight)

  sm.lastSyncTime = getTime()

  # Update best-header info on ChainState so the assumevalid skip gate
  # (conditions 4/5/6) uses the REAL header-chain tip rather than the
  # block-chain tip.  Done once per batch after the loop so only one
  # proc call fires even for a 2000-header batch.
  if sm.chainState != nil and accepted > 0 and sm.headerChain.headers.len > 0:
    sm.chainState.updateBestHeaderInfo(
      sm.headerChain.totalWork,
      sm.headerChain.tipHeight,
      sm.headerChain.headers[^1].bits
    )

  info "processed headers", accepted = accepted,
       tipHeight = sm.headerChain.tipHeight,
       totalHeaders = headers.len

  # Successful connecting batch resets the unconnecting-headers counter
  # for this peer (mirrors Core's nUnconnectingHeaders = 0 in the
  # success path of ProcessHeadersMessage).
  if accepted > 0:
    sm.unconnectingHeaders.del(getPeerId(peer))

  # If we received 2000 headers, request more.
  #
  # When the peer is mid-flight in a PRESYNC/REDOWNLOAD low-work sync the
  # next getheaders MUST resume from the per-phase continuation hash
  # (lastHeaderHash in PRESYNC, redownloadBufferLastHash in REDOWNLOAD),
  # NOT from the main headerChain tip.  buildBlockLocator() uses the main
  # chain tip and confuses the peer mid-REDOWNLOAD: the peer replies with
  # headers continuing from tip, REDOWNLOAD's validateAndStoreRedownloadedHeader
  # rejects them (prevBlock != redownloadBufferLastHash), the sync state
  # finalises to Done, and the entire low-work pipeline tears down after
  # the very first batch popped out of REDOWNLOAD.  Observed 2026-05-28
  # (8h of restart.log: 715 "low-work header sync failed state=Done", 0
  # "low-work header sync complete", headerChain crawled +782 per cycle
  # because that's exactly redownloadBufferSize-overflow per pop).  See
  # CORE-PARITY-AUDIT/_nimrod-presync-part3-2026-05-28.md.
  if headers.len >= MaxHeadersPerRequest:
    let peerId = getPeerId(peer)
    if peerId in sm.peerHeadersSync and
       sm.peerHeadersSync[peerId].getState() != Done:
      let locator = sm.buildPresyncLocator(sm.peerHeadersSync[peerId])
      if locator.len > 0:
        try:
          await peer.sendGetHeaders(
            locator.mapIt(BlockHash(it)),
            BlockHash(default(array[32, byte])))
          sm.lastSyncTime = getTime()
          info "requested headers", peer = $peer,
               locatorLen = locator.len, tipHeight = sm.headerChain.tipHeight
        except CatchableError as e:
          warn "requestHeaders (presync continuation) send failed",
               peer = $peer, error = e.msg
          if sm.syncPeer == peer:
            sm.syncPeer = nil
      else:
        await sm.requestHeaders(peer)
    else:
      let lastHash = BlockHash(doubleSha256(serialize(headers[^1])))
      await sm.requestHeaders(peer, sm.continuationLocator(lastHash))
  else:
    # Received less than 2000 = reached peer's tip. Record where that tip is
    # (its last header), which caps the peer's version-message start height
    # in availableHeight / selectSyncPeer.
    let lastHash = BlockHash(doubleSha256(serialize(headers[^1])))
    let lastH = sm.headerChain.getHeight(lastHash)
    if lastH.isSome:
      peer.noteHeadersTip(lastH.get())
    elif lastHash in sm.headerChain.sideHeaders:
      peer.noteHeadersTip(sm.headerChain.sideHeaders[lastHash].height)
    info "reached header tip", height = sm.headerChain.tipHeight
    sm.state = ssDownloadingBlocks

# Forward declaration: connectStoredBlocks needs applyBlock, which is defined
# below requestBlocks.
proc connectStoredBlocks*(sm: SyncManager): int {.gcsafe, raises: [CatchableError].}

proc selectFetchPeer*(syncPeer: Peer, peers: seq[Peer],
                      needHeight: int32 = -1): Peer =
  ## Single-peer block fetch target: the witness-capable peer known to have
  ## the most blocks (Core only asks a peer for blocks up to its
  ## pindexBestKnownBlock). Ties go to the header-sync peer, then to the
  ## earlier peer in `peers`, so the pre-availability choice is kept
  ## whenever it is at least as good.
  ##
  ## needHeight >= 0: first prefer a peer that ANNOUNCED or SERVED a header
  ## at that height (bestKnownHeight — Core's pindexBestKnownBlock, learned
  ## from inv/headers, net_processing.cpp:1406/1456). The version-message
  ## start height is an unverified claim; it is only the fallback when no
  ## peer has announced the block (IBD bootstrap). Pre-fix a peer claiming
  ## 975538 beat every honest announcer of 969889 and was asked for six
  ## blocks it did not have (mainnet 2026-10-04).
  if needHeight >= 0:
    var announced: Peer = nil
    if syncPeer != nil and syncPeer.canServeWitnesses() and
       syncPeer.bestKnownHeight >= needHeight:
      announced = syncPeer
    for p in peers:
      if p.bestKnownHeight < needHeight:
        continue
      if announced == nil or p.bestKnownHeight > announced.bestKnownHeight:
        announced = p
    if announced != nil:
      return announced
  var best: Peer = nil
  if syncPeer != nil and syncPeer.canServeWitnesses():
    best = syncPeer
  for p in peers:
    if best == nil or p.availableHeight() > best.availableHeight():
      best = p
  best

proc assignBlocksToPeers*(heights: seq[int32], peers: seq[Peer],
                          perPeerCap: int): seq[int] =
  ## For each block (ascending heights; -1 = fork body, any peer) pick the
  ## least-loaded peer whose availableHeight covers it, at most `perPeerCap`
  ## each. Returns peer indices for the assignable PREFIX; the first block
  ## no peer can take ends the round (heights ascend, so later active blocks
  ## have no more candidates).
  var load = newSeq[int](peers.len)
  for h in heights:
    var pick = -1
    for i, p in peers:
      if load[i] >= perPeerCap:
        continue
      if h >= 0 and p.availableHeight() < h:
        continue
      if pick < 0 or load[i] < load[pick]:
        pick = i
    if pick < 0:
      break
    load[pick] += 1
    result.add(pick)

proc requestBlocks*(sm: SyncManager, peer: Peer) {.async.} =
  ## Request blocks for validated headers
  ## During IBD, distributes requests across multiple peers for parallel download
  var inventory: seq[InvVector]

  # LIVENESS FIX (B): before deciding what to FETCH, connect whatever is
  # already ON DISK.  The walk below skips any height whose body
  # `chainDb.getBlock(hash)` already returns — correct on its own, fatal
  # without a counterpart that connects it.  Bitcoin Core's
  # FindNextBlocksToDownload skips BLOCK_HAVE_DATA for exactly the same reason
  # and is safe because ActivateBestChain / setBlockIndexCandidates connect
  # from disk independently of the network.  nimrod had no such path: its ONLY
  # connect trigger was a block arriving over P2P, so a body that reached disk
  # without connecting became a permanent hole — skipped by the downloader,
  # connected by nobody.  `acceptSideBranchBlock` does exactly that
  # (storage/chainstate.nim:3152 `cs.db.storeBlock(blk)` then a possible
  # `sboSideBranch` return), which wedged mainnet on 2026-08-23: chainTip
  # 963733, headerTip 963741, pendingBlocks=0, and not one getdata in 25 min.
  # A restart does NOT clear this — the bodies are on disk.
  discard sm.connectStoredBlocks()

  # Block requests go only to peers that can serve witness blocks (Core
  # CanServeWitnesses, net_processing.cpp:1166/2854).  `peer` is the header
  # sync peer, which may be a non-witness inbound peer that Core keeps
  # connected; it is used for the single-peer fallback only if it
  # qualifies.  Decide BEFORE building the inventory so no hash is marked
  # requested when nobody can serve it.
  #
  # Availability (Core FindNextBlocksToDownload walks only up to the peer's
  # pindexBestKnownBlock): a block is asked only of a peer known to have it —
  # it announced it (inv/headers) or connected at a higher start height. The
  # old code sent every request to the header-sync peer, so with the chain
  # announced by a DIFFERENT peer the getdata went to a peer that did not
  # have the block and the download waited for the sync timeout.
  #
  # Peers being dropped or that already timed out a block delivery to us are
  # never asked again (Core disconnects them; their requests are re-assigned).
  var peers: seq[Peer]
  if sm.peerManager != nil:
    for p in sm.peerManager.getBlockDownloadPeers():
      if sm.peerCanFetch(p):
        peers.add(p)
  let syncCand = if sm.peerCanFetch(peer): peer else: nil
  let fetchPeer = selectFetchPeer(syncCand, peers, sm.chainTipHeight + 1)
  if fetchPeer == nil:
    if sm.chainTipHeight < sm.headerTipHeight:
      debug "no witness-capable peer to request blocks from",
            chainTipHeight = sm.chainTipHeight,
            headerTipHeight = sm.headerTipHeight
    return
  let maxAvail = fetchPeer.availableHeight()

  # Find blocks we need (headers we have but blocks we don't)
  var invHeights: seq[int32]   # parallel to inventory; -1 = fork body (any peer)
  let nextHeight = sm.chainTipHeight + 1
  let bufferByteCapped = sm.receivedBlocksAtCap()
  var height = nextHeight
  var storedSkipped = 0
  var noHeaderHash = 0

  while height <= sm.headerTipHeight and height <= maxAvail and
        (sm.pendingBlocks + inventory.len < MaxBlocksInFlight or
         (height == nextHeight and inventory.len == 0)):
    # Once buffered out-of-order block bytes reach the cap, pause new
    # higher-height getdata requests while still allowing tip + 1 so sync
    # can never deadlock on a full buffer.
    if bufferByteCapped and height > nextHeight:
      break
    let hashOpt = sm.headerChain.getHashByHeight(height)
    if hashOpt.isSome:
      let hash = hashOpt.get()
      # Skip blocks already buffered out-of-order or already in-flight
      if height in sm.receivedBlocks or hash in sm.requestedHashes:
        height += 1
        continue
      # Check if we already have this block in the database
      # Skip DB lookup during IBD - we know we don't have blocks above chain tip
      if sm.chainState != nil and sm.chainState.ibdMode or
         sm.chainDb == nil or sm.chainDb.getBlock(hash).isNone:
        inventory.add(InvVector(
          invType: invWitnessBlock,
          hash: array[32, byte](hash)
        ))
        invHeights.add(height)
        sm.requestedHashes.incl(hash)
        sm.blockQueue.addLast(hash)
      else:
        # Body already on disk but not connected.  connectStoredBlocks above
        # should have taken it; if we still land here the block is unusable
        # (connect failed, or it is above an un-connectable gap) — count it so
        # the no-op below can say WHY nothing was requested.
        storedSkipped += 1
    else:
      noHeaderHash += 1
    height += 1

  # ---------------------------------------------------------------------------
  # Fork-body download walk (Part 1, step 3) — reorg-drop fix.
  #
  # The active-chain walk above floors at the validated tip (chainTipHeight+1),
  # so the BRIDGING bodies of a competing branch that forks BELOW the tip
  # (fork_point+1 .. fork_tip) are never requested — the fork tip's body alone
  # is useless without its ancestors, and the reorg can never be triggered.
  #
  # When a sideHeaders candidate exists whose cumulative work STRICTLY exceeds
  # the active chain (Core only switches the best-header candidate on greater
  # nChainWork), descend the fork by prevHash from its tip down to the first
  # ancestor whose body we already have (BLOCK_HAVE_DATA) or that is on the
  # active chain, requesting every missing body along the way — NO height floor
  # (Core FindNextBlocksToDownload / blockbrew part 1).  Bounded by
  # MAX_REORG_DEPTH so a deep fork announcement cannot cost unbounded getdata.
  var forkPeer: Peer = nil
  var forkInvStart = -1
  let candidate = sm.headerChain.heaviestSideTip()
  if candidate.isSome and
     compareWork(candidate.get().totalWork, sm.headerChain.totalWork) > 0:
    var forkHashes: seq[BlockHash] # collected tip-down, requested fork-point-up
    var cur = candidate.get().header
    var curHash = BlockHash(doubleSha256(serialize(cur)))
    var depth = 0
    # Fork-body descent depth cap — Core-parity, pruning-gated. Bitcoin Core
    # (FindNextBlocksToDownload) follows the most-work header chain to the fork
    # point at ANY depth; the anti-DoS is work-based, not a fork-depth ceiling.
    # An ARCHIVE node retains all undo data and reorgs to any depth (handleReorg's
    # own MAX_REORG_DEPTH cap is gated on cs.pruningEnabled), so its fork-body
    # download must NOT be depth-capped — else a heavier fork forking >288 below
    # the tip has its bottom bridging bodies (fork_point+1 ..) starved, the reorg
    # never fires, and the node strands on the lower-work minority chain (a
    # consensus-liveness divergence). Only a PRUNED node keeps the cap (a reorg
    # past its retained undo window is un-appliable). The walk stays bounded
    # per-call by MaxBlocksInFlight (the second condition) and terminates at the
    # fork point / a have-body ancestor / an unknown parent regardless.
    let forkDepthCap =
      if sm.chainState != nil and sm.chainState.pruningEnabled: MAX_REORG_DEPTH
      else: high(int)
    while depth < forkDepthCap and
          sm.pendingBlocks + inventory.len + forkHashes.len < MaxBlocksInFlight:
      # Stop once we reach a block on the active chain — that is the fork point,
      # and everything at/below it is already connected.
      if curHash in sm.headerChain.byHash:
        break
      # Stop if we already have this fork body on disk (BLOCK_HAVE_DATA) — the
      # rest of the ancestry below it is already downloaded.
      if sm.chainDb != nil and sm.chainDb.getBlock(curHash).isSome:
        break
      # Need this body: request it unless it is already in flight.
      if curHash notin sm.requestedHashes:
        forkHashes.add(curHash)
      # Walk to the parent (resolve in sideHeaders; the active-chain case is
      # handled by the byHash break above).
      let prevHash = cur.prevBlock
      if prevHash in sm.headerChain.sideHeaders:
        cur = sm.headerChain.sideHeaders[prevHash].header
        curHash = prevHash
      else:
        # Parent is the fork point (active chain) or not yet known — stop.
        break
      depth += 1
    # Ask the fork bodies of a peer that ANNOUNCED this branch (Core
    # FindNextBlocksToDownload only walks a peer's own pindexBestKnownBlock
    # chain). Pre-fix they went to whichever peer had the highest start
    # height — with two peers on different branches, routinely the one that
    # does not have them, and the download then waited out the sync timeout.
    var forkAnnouncers = initHashSet[BlockHash]()
    forkAnnouncers.incl(BlockHash(doubleSha256(serialize(candidate.get().header))))
    for h in forkHashes:
      forkAnnouncers.incl(h)
    for p in peers:
      if p.lastSideAnnounce in forkAnnouncers and not p.onInvalidChain:
        forkPeer = p
        break
    # Emit fork-point-up so bodies download in connect order.
    forkInvStart = inventory.len
    for i in countdown(forkHashes.len - 1, 0):
      let h = forkHashes[i]
      inventory.add(InvVector(
        invType: invWitnessBlock,
        hash: array[32, byte](h)
      ))
      invHeights.add(-1'i32)
      sm.requestedHashes.incl(h)
      sm.blockQueue.addLast(h)

  if inventory.len == 0:
    # OBSERVABILITY (B): this `return` used to be silent.  That is why the
    # 2026-08-23 mainnet stall left ZERO evidence: the node sat in
    # ssDownloadingBlocks with an 8-block gap and pendingBlocks=0, emitting
    # nothing but a 60s "sync timeout, resetting" whose reset cleared state it
    # was never going to re-derive.  A downloader that declines to download
    # while it is behind must say so.
    if sm.chainTipHeight < sm.headerTipHeight:
      if bufferByteCapped and sm.requestedHashes.len > 0:
        debug "block download paused at receivedBlocks byte cap while next height is in flight",
              chainTipHeight = sm.chainTipHeight,
              headerTipHeight = sm.headerTipHeight,
              buffered = sm.receivedBlocks.len,
              bufferedBytes = sm.receivedBlockBytes,
              maxBufferedBytes = sm.receivedBlocksBudget(),
              inFlight = sm.requestedHashes.len
      else:
        warn "block download idle with an OPEN GAP — nothing enqueued",
             chainTipHeight = sm.chainTipHeight,
             headerTipHeight = sm.headerTipHeight,
             gap = sm.headerTipHeight - sm.chainTipHeight,
             pendingBlocks = sm.pendingBlocks,
             bodyOnDiskSkipped = storedSkipped,
             headerHashMissing = noHeaderHash,
             inFlight = sm.requestedHashes.len,
             buffered = sm.receivedBlocks.len,
             bufferedBytes = sm.receivedBlockBytes
    return

  # Fork bodies go to the peer that announced the fork, when we know one.
  if forkPeer != nil and forkInvStart >= 0 and forkInvStart < inventory.len:
    let forkInv = inventory[forkInvStart .. ^1]
    inventory.setLen(forkInvStart)
    invHeights.setLen(forkInvStart)
    let now = getTime()
    for inv in forkInv:
      sm.noteBlockRequested(BlockHash(inv.hash), forkPeer, now)
    sm.pendingBlocks += forkInv.len
    sm.lastSyncTime = now
    info "requesting fork blocks from announcing peer", count = forkInv.len,
         peer = $forkPeer
    asyncSpawn sm.sendBlockGetData(forkPeer, forkInv)
    if inventory.len == 0:
      return

  # During IBD, distribute block requests across all available peers
  # to maximize download throughput (parallel download from multiple peers)
  if peers.len > 1 and sm.chainState != nil and sm.chainState.ibdMode:
    # Cap per-peer in-flight requests at MaxBlocksPerPeer (= Bitcoin Core's
    # MAX_BLOCKS_IN_TRANSIT_PER_PEER, 16).  A Core peer that receives a
    # getdata with more than 16 block items still serves them, but holding
    # > 16 blocks in flight to a single peer means one slow peer can stall
    # the whole window; spreading evenly and capping mirrors Core's block
    # scheduler.  Previously `blocksPerPeer = inventory.len div peers.len`
    # was uncapped and the LAST peer was handed *all* the remaining blocks
    # (`if i == peers.len - 1: inventory.len`), so a large window could
    # dump 50+ blocks on one peer.
    # Each block goes to the least-loaded peer that HAS it (availableHeight
    # >= its height), at most MaxBlocksPerPeer per peer this round. Heights
    # ascend, so the set of peers able to serve a block only shrinks: the
    # first block nobody can take ends the round, and the unrequested tail
    # is rolled back below exactly as before.
    let assignment = assignBlocksToPeers(invHeights, peers, MaxBlocksPerPeer)
    var batches = newSeq[seq[InvVector]](peers.len)
    for k in 0 ..< assignment.len:
      batches[assignment[k]].add(inventory[k])
    let idx = assignment.len
    var totalSent = 0
    let now = getTime()
    for pi, p in peers:
      let batch = batches[pi]
      if batch.len > 0:
        for inv in batch:
          sm.noteBlockRequested(BlockHash(inv.hash), p, now)
        totalSent += batch.len
    # Any blocks beyond peers.len * blocksPerPeer were not requested this
    # round (their hashes were optimistically added to requestedHashes and
    # appended to blockQueue above); drop them from both so the next
    # syncLoop iteration re-selects and requests them.
    if idx < inventory.len:
      for k in idx ..< inventory.len:
        sm.requestedHashes.excl(BlockHash(inventory[k].hash))
      # The un-requested hashes are the last (inventory.len - idx) entries
      # appended to blockQueue this call; pop them back off.
      for _ in idx ..< inventory.len:
        if sm.blockQueue.len > 0:
          discard sm.blockQueue.popLast()
    sm.pendingBlocks += totalSent
    sm.lastSyncTime = getTime()
    info "requesting blocks", count = totalSent, peers = peers.len,
         fromHeight = sm.chainTipHeight + 1
    # Sends go out per peer, concurrently, AFTER the bookkeeping: syncLoop
    # must never wait on one peer's socket (a peer that stopped reading
    # parked it here indefinitely before the send bound existed).
    for pi, p in peers:
      if batches[pi].len > 0:
        asyncSpawn sm.sendBlockGetData(p, batches[pi])
  else:
    # Single-peer fallback
    let now = getTime()
    for inv in inventory:
      sm.noteBlockRequested(BlockHash(inv.hash), fetchPeer, now)
    sm.pendingBlocks += inventory.len
    sm.lastSyncTime = now
    info "requesting blocks", count = inventory.len,
         fromHeight = sm.chainTipHeight + 1, peer = $fetchPeer
    asyncSpawn sm.sendBlockGetData(fetchPeer, inventory)

proc pruneBodyRepairQueue*(sm: SyncManager) {.raises: [].} =
  ## Drop queued hashes that cannot be filled: already-have, no retained
  ## window (snapshot/genesis IBD), below floor, or unknown header.
  ## Remaining must fall; a one-block queue that never decrements is the
  ## 550001 loop.
  if sm == nil or sm.chainState == nil or sm.chainState.db == nil:
    return
  var drop: seq[BlockHash] = @[]
  let tip = sm.chainState.bestHeight
  let window = hasRetainedBodyWindow(sm.chainState.db, tip)
  let floor =
    if window: discoverFirstBody(sm.chainState.db, tip)
    else: tip
  for h in sm.chainState.pendingBodyRepairs:
    if not window:
      drop.add(h)
      continue
    try:
      if sm.chainState.db.hasBlockBody(h):
        drop.add(h)
        continue
      let idxOpt = sm.chainState.db.getBlockIndex(h)
      if idxOpt.isNone or idxOpt.get().height < floor:
        drop.add(h)
    except CatchableError:
      drop.add(h)
    except Exception:
      drop.add(h)
  for h in drop:
    sm.chainState.pendingBodyRepairs.excl(h)
    sm.requestedHashes.excl(h)

proc bodyRepairYieldsToIbd*(sm: SyncManager): bool {.raises: [].} =
  ## Historical body repair shares getdata with IBD. On a one-peer
  ## range-runner the repair of a single unfillable hole at 550001
  ## livelocked 550000→575000 (remaining=1, 102 requests, height stuck).
  ## clearbit 63450d1 / rustoshi HASHHOG_DISABLE_HISTORICAL_BACKFILL are
  ## the same class. Yield while more than 10 blocks behind and fewer
  ## than two ready peers.
  if sm == nil:
    return false
  if sm.headerTipHeight - sm.chainTipHeight <= 10:
    return false
  if sm.peerManager == nil:
    return true
  sm.peerManager.getBlockDownloadPeers().len < 2

proc planRepairInventory*(sm: SyncManager,
                          maxItems: int = MaxRepairGetData): seq[InvVector] =
  ## getdata inventory for queued retained-range holes.
  ##
  ## Skips already-have (and drops them from the queue), skips in-flight
  ## hashes, and does not emit the unretained prefix (enqueue already
  ## refused those). After RepairRetrySeconds, in-flight hashes that
  ## never arrived are eligible again so a mute peer cannot pin a hole.
  result = @[]
  if sm == nil or sm.chainState == nil:
    return
  sm.pruneBodyRepairQueue()
  let now = getTime()
  if now - sm.lastRepairRequest >= initDuration(seconds = RepairRetrySeconds):
    for h in sm.chainState.pendingBodyRepairs:
      sm.requestedHashes.excl(h)
    sm.lastRepairRequest = now
  for h in sm.chainState.pendingBodyRepairs:
    if h in sm.requestedHashes:
      continue
    result.add(InvVector(invType: invWitnessBlock,
                         hash: array[32, byte](h)))
    sm.requestedHashes.incl(h)
    if result.len >= maxItems:
      break

proc requestRepairBodies*(sm: SyncManager) {.async.} =
  ## Send getdata for queued retained-range holes to a ready peer.
  ## No-op when the queue is empty or no peer is ready. Does not
  ## increment pendingBlocks — IBD must not stall behind repair.
  ## Yields on a one-peer IBD so the slice can drain.
  if sm.bodyRepairYieldsToIbd():
    sm.pruneBodyRepairQueue()
    let now = getTime()
    if now - sm.lastRepairRequest >= initDuration(seconds = RepairRetrySeconds):
      sm.lastRepairRequest = now
      let remaining =
        if sm.chainState != nil: sm.chainState.bodyRepairRemaining()
        else: 0
      info "yielding retained-range body repair to IBD",
           remaining = remaining,
           chainTipHeight = sm.chainTipHeight,
           headerTipHeight = sm.headerTipHeight,
           gap = sm.headerTipHeight - sm.chainTipHeight
    return
  let inv = sm.planRepairInventory()
  if inv.len == 0:
    return
  if sm.peerManager == nil:
    for item in inv:
      sm.requestedHashes.excl(BlockHash(item.hash))
    return
  let peers = sm.peerManager.getBlockDownloadPeers()
  if peers.len == 0:
    for item in inv:
      sm.requestedHashes.excl(BlockHash(item.hash))
    return
  try:
    await peers[0].sendGetData(inv)
    var firstHeight = -1'i32
    let firstHash = BlockHash(inv[0].hash)
    try:
      let idxOpt = sm.chainState.db.getBlockIndex(firstHash)
      if idxOpt.isSome:
        firstHeight = idxOpt.get().height
    except CatchableError:
      discard
    except Exception:
      discard
    info "requesting retained-range body repair",
         count = inv.len,
         remaining = sm.chainState.bodyRepairRemaining(),
         height = firstHeight,
         hash = $firstHash
  except CatchableError as e:
    warn "failed to send body-repair getdata", error = e.msg
    for item in inv:
      sm.requestedHashes.excl(BlockHash(item.hash))

const AnnounceMaxTipAgeSecs* = 24'i64 * 60 * 60
  ## Core DEFAULT_MAX_TIP_AGE (kernel/chainstatemanager_opts.h:24).

proc shouldAnnounceTip*(tipTime: uint32, nowSecs: int64): bool =
  ## Core PeerManagerImpl::UpdatedBlockTip (net_processing.cpp:2162) does not
  ## relay while fInitialDownload; on a synced node the deciding IBD clause is
  ## the tip age. `ibdMode` here is a batching switch (>10 blocks behind), not
  ## Core's IBD, so it is deliberately not used.
  int64(tipTime) + AnnounceMaxTipAgeSecs >= nowSecs

proc connectedServeCeiling*(connectedTipHeight: int32): int32 =
  ## Highest height a getheaders reply may reach: the connected tip (Core
  ## serves getheaders from ActiveChain() only), never the header tip.
  connectedTipHeight

proc announceConnectedTip(sm: SyncManager, blk: Block) =
  ## Relay a block that just became the active tip via P2P: `headers` to
  ## sendheaders peers, `inv` otherwise (PeerManager.broadcastBlock, Core
  ## SendMessages). broadcastBlock used to be reachable only from the mining
  ## RPCs, so nimrod connected P2P blocks but never announced them: two Core
  ## peers linked only through nimrod never converged (regtest relay test,
  ## 2026-09-26).
  if sm.peerManager == nil:
    return
  if not shouldAnnounceTip(blk.header.timestamp, getTime().toUnix()):
    return
  # In IBD batch mode the body sits in the unflushed WriteBatch until
  # flushIBDBatch (every 2000 blocks or stopIBD), and getdata reads RocksDB
  # only -- a peer asking for an announced block would get notfound and, being
  # Core, not re-ask that peer until its download timeout. Announce the tip
  # after the batch is flushed instead (announceTipAfterIBDFlush).
  if sm.chainState != nil and sm.chainState.ibdMode:
    return
  try:
    asyncSpawn spawnSafe(sm.peerManager.broadcastBlock(blk))
  except CatchableError:
    discard
  except Exception:
    discard

proc announceTipAfterIBDFlush(sm: SyncManager) =
  ## After an IBD batch is flushed (stopIBD), relay the now-readable tip.
  if sm.chainState == nil or sm.chainState.ibdMode:
    return
  try:
    let blkOpt = sm.chainState.db.getBlock(sm.chainState.bestBlockHash)
    if blkOpt.isSome:
      sm.announceConnectedTip(blkOpt.get())
  except CatchableError:
    discard
  except Exception:
    discard

proc applyBlock*(sm: SyncManager, blk: Block, height: int32): bool =
  ## Validate and apply a single block at the given height.
  ## Returns true if the block was successfully applied.
  ## Exported so the IBD block-acceptance path (incl. the contextual
  ## difficulty check) can be exercised directly by the test suite —
  ## see tests/test_w164_apply_block_diffbits.nim.
  lockChainScopeOpt(sm.chainState)  # cs_main: storage/chain_lock.nim
  sm.lastApplyError = ""
  # Gate 6: after AbortNode no block is validated or connected. The refusal
  # carries the fatal-error token, which no classifier treats as a verdict
  # (no mark, no punishment).
  if isFatal():
    sm.lastApplyError = fatalRefusal()
    return false
  let headerBytes = serialize(blk.header)
  let hash = BlockHash(doubleSha256(headerBytes))

  # A block marked BLOCK_FAILED_VALID is never connected (Core: a failed
  # index entry is never an ActivateBestChain candidate). Not a new verdict.
  if sm.chainDb != nil and sm.isKnownInvalid(hash):
    warn "refusing to connect a block marked invalid", height = height,
         hash = $hash
    return false

  # Check this block extends the ACTIVE tip (ChainState's, read under the
  # chain lock held above) at the next height — Core ConnectTip:
  # pindexNew->pprev == m_chain.Tip(). Not a verdict on the block.
  if height > 0:
    let expectedPrev = if height == 1: sm.params.genesisBlockHash
                       else: sm.chainTip
    if blk.header.prevBlock != expectedPrev or
       height != sm.chainTipHeight + 1:
      warn "block does not connect", height = height,
           chainTipHeight = sm.chainTipHeight,
           expected = $expectedPrev, got = $blk.header.prevBlock
      return false

  # ===========================================================================
  # Unified block-acceptance + connect (Core ProcessNewBlock parity).
  #
  # ARCHITECTURAL NOTE (supersedes the piecemeal 493bcd1 / W164 patch).
  #
  # This IBD path used to hand-build the `prevIndex` it fed to `acceptBlock`
  # as a sentinel carrying only {hash, height}. That zero-initialised the
  # parent `header`, which broke EVERY contextual check that reads it:
  #   - 493bcd1 patched `prevIndex.header` (from sm.headerChain) ONLY for the
  #     bad-diffbits gate, leaving the rest of the contextual surface exposed.
  #   - W164-followup: mainnet block 950149 then failed "bad-txns-nonfinal"
  #     because the BIP-113 finality cutoff (validateBlock) and the
  #     time-too-old gate (contextualCheckBlockHeader) call getMtpForHeight,
  #     which walked `ChainDb` readers that were STALE for the unflushed IBD
  #     batch window — producing a too-low MTP and a false non-final verdict.
  #
  # The architectural fix has two halves and is "fix it once", not whack-a-
  # mole on individual fields:
  #   (1) ChainDb now keeps an unflushed-IBD block-index shadow
  #       (ibdIndexByHash / ibdIndexByHeight). `getBlockIndex` and
  #       `getBlockHashByHeight` consult it, so EVERY contextual check
  #       (diffbits getAncestor walk, getMtpForHeight, BIP-94) reads correct
  #       data mid-IBD regardless of how prevIndex was obtained.
  #   (2) This path no longer hand-builds prevIndex. It routes through
  #       `acceptAndConnectBlock` — the SAME unified envelope every other
  #       entry point (reindex, mining, submitblock) uses — which looks
  #       prevIndex up from the DB exactly once, runs the full
  #       checkBlock -> validateBlock (contextualCheckBlockHeader +
  #       contextualCheckBlock) -> checkBip30 -> verifyScripts envelope, and
  #       connects via connectBlockIBD/connectBlock.
  #
  # Result: the IBD path validates blocks with byte-identical context-
  # correctness as reindex/mining/submitblock. There is no IBD-specific
  # context-construction code left to drift.
  #
  # The `chainState == nil` offline-replay path keeps a direct `acceptBlock`
  # call below: `acceptAndConnectBlock` requires a live `var ChainState`
  # (UTXO set) which offline replay does not have.
  # ===========================================================================
  if sm.chainState != nil:
    # --- IBD mode transition (decide BEFORE connect; acceptAndConnectBlock
    #     honours cs.ibdMode when choosing connectBlockIBD vs connectBlock). ---
    let blocksRemaining = sm.headerTipHeight - height
    # Use IBD fast path whenever more than a handful of blocks behind.
    # The old threshold of 1000 caused normal-sync (inv-based, ~1000 blk/hr)
    # to handle mid-size catch-up scenarios (e.g., after restart with gap
    # < 1000) instead of the much faster IBD batch mode (~2000-5000 blk/hr).
    # See wave31-2026-04-16/CAMLCOIN-NIMROD-GRADUATION.md Bug #3.
    let isIBD = blocksRemaining > 10
    if isIBD and not sm.chainState.ibdMode:
      sm.chainState.startIBD()
      info "entering IBD mode for block sync", height = height,
           remaining = blocksRemaining
    if not isIBD and sm.chainState.ibdMode:
      sm.chainState.stopIBD()
      info "exiting IBD mode, switching to normal sync", height = height

    # Pre-generate undo BEFORE the connect mutates the UTXO cache. The filter
    # index needs spent-output scriptPubKeys (BIP-158) which the IBD fast path
    # does not write to disk; resolving them after-the-fact would miss
    # anything already deleted from the cache. generateBlockUndo only READS
    # UTXOs, so it is correct to run it before acceptAndConnectBlock (which
    # does the accept + connect). Cheap: a few cache/DB lookups.
    var undoForFilter = chainstate.BlockUndo()
    var captureUndo = (sm.filterIndex != nil and sm.filterIndex.enabled) or
                      (sm.coinStatsIndex != nil and sm.coinStatsIndex.enabled)
    if captureUndo:
      try:
        undoForFilter = sm.chainState.generateBlockUndo(blk)
      except CatchableError:
        undoForFilter = chainstate.BlockUndo()
      except Exception:
        undoForFilter = chainstate.BlockUndo()

    # Full envelope: checkBlock -> validateBlock (contextualCheckBlockHeader
    # + contextualCheckBlock incl. BIP-113 finality) -> checkBip30 ->
    # verifyScripts (assumevalid-gated) -> connectBlockIBD / connectBlock.
    var acceptOk = true
    var acceptErr = ""
    try:
      {.gcsafe.}:
        let cryptoApply = newCryptoEngine()
        let res = acceptAndConnectBlock(sm.chainState, blk, height,
                                        bsIBD, cryptoApply)
        if not res.isOk:
          acceptOk = false
          acceptErr = res.error
    except Exception as e:
      acceptOk = false
      acceptErr = e.msg
    if not acceptOk:
      # Marker-lag adoption probe (Core ReplayBlocks tolerant roll-forward
      # analogue; fleet precedent blockbrew e7d0afe). A SIGKILL between a
      # block's durable UTXO writes and the tip-pointer meta write (the WAL
      # is off during IBD) leaves the UTXO set AHEAD of the recorded tip;
      # replaying that block then rejects "missing input" — its spends are
      # already deleted — which looks exactly like a corrupt/invalid block.
      # adoptAppliedBlock probes for positive evidence (the block's OWN
      # outputs present in the UTXO set — outpoints are unique to their
      # creating block, so false positives are impossible) and, on evidence,
      # performs the connect bookkeeping without re-applying UTXO mutations.
      # Negative probe ⇒ the genuine reject below stands.
      if ("missing input" in acceptErr) or
         ("transaction inputs missing" in acceptErr):
        var adopted = false
        var adoptErr = ""
        try:
          {.gcsafe.}:
            let adoptRes = adoptAppliedBlock(sm.chainState, blk, height)
            if adoptRes.isOk:
              adopted = true
            else:
              adoptErr = adoptRes.error
        except CatchableError as e:
          adoptErr = e.msg
        except Exception as e:
          adoptErr = e.msg
        if adopted:
          info "adopted already-applied block (marker-lag repair)",
               height = height, hash = $hash
          # Fall through the normal success tail. Filter/coinstats fan-out is
          # suppressed: undo data for an already-applied block cannot be
          # regenerated (its inputs are already spent); those optional
          # indexes backfill via their own height->hash walk on restart.
          # txospenderindex (outside the captureUndo gate) needs no undo and
          # stays correct.
          acceptOk = true
          captureUndo = false
        else:
          if adoptErr.len > 0:
            info "adoption probe negative — genuine reject stands",
                 height = height, probeResult = adoptErr
    if not acceptOk:
      sm.lastApplyError = acceptErr
      if acceptErr.startsWith(fatalErrorToken) or isFatal():
        # A system fault (a chainstate write / flush that failed twice, a
        # coins read that failed twice, a script check with no result twice):
        # the node has latched AbortNode. Not a verdict: no mark, no
        # punishment, no retry bookkeeping.
        error "FATAL system fault while connecting block — NOT marking it " &
              "invalid; the node is halting", height = height, hash = $hash,
              error = acceptErr
        if not acceptErr.startsWith(fatalErrorToken):
          sm.lastApplyError = fatalRefusal()
        return false
      if acceptErr.startsWith(bip22String(veUtxoReadError)):
        # Local fault, not a verdict: the block is neither marked nor its
        # sender punished, and it is retried. Loud, because a persistent
        # read failure means the UTXO database is damaged (Core aborts here).
        error "UTXO DATABASE READ FAILED while validating block — NOT marking " &
              "it invalid; check the disk / chainstate", height = height,
              hash = $hash, error = acceptErr
        return false
      warn "block failed consensus checks (IBD applyBlock)", height = height,
           error = acceptErr
      # Script-verify failure retry tracking (unchanged behaviour): a script
      # failure mid-IBD is often a transient missing-input race, retried by
      # the caller. acceptAndConnectBlock prefixes "acceptBlock rejected: "
      # onto the ValidationError string; veScriptVerifyFailed stringifies to
      # "script verification failed", so the substring match identifies it.
      if "script verification failed" in acceptErr:
        warn "script verification failed", height = height,
             error = acceptErr, txCount = blk.txs.len,
             hasWitness = (blk.txs.len > 1 and blk.txs[1].witnesses.len > 0)
        if sm.failedBlockHeight == height:
          sm.failedBlockRetries += 1
        else:
          sm.failedBlockHeight = height
          sm.failedBlockRetries = 1
      return false

    # Populate BIP-157 basic block-filter index (no-op when nil/disabled).
    # Mirrors bitcoin-core/src/index/base.cpp::ConnectBlock fan-out.
    if captureUndo:
      try:
        discard sm.filterIndex.addBlock(blk, hash, height, undoForFilter)
      except CatchableError:
        discard
      except Exception:
        discard
      # Fan out to the coinstatsindex too (no-op when nil/disabled).
      try:
        discard sm.coinStatsIndex.addBlock(blk, hash, height, undoForFilter)
      except CatchableError:
        discard
      except Exception:
        discard
    # Fan out to the txospenderindex (no-op when nil/disabled).  It derives its
    # keys from the block's own inputs and needs NO undo data, so it is fed
    # OUTSIDE the captureUndo gate — otherwise enabling --txospenderindex alone
    # (with filter/coinstats off) would never populate it.
    try:
      discard sm.txoSpenderIndex.addBlock(blk, hash, height,
          chainstate.BlockUndo())
    except CatchableError:
      discard
    except Exception:
      discard
  else:
    # --- Offline replay (chainState == nil): no live UTXO set. Run the full
    #     acceptBlock envelope directly (prevIndex from the DB — now correct
    #     for the unflushed window via the ChainDb shadow), then persist via
    #     the legacy chainDb.applyBlock. Script verification is skipped (no
    #     UTXO set); BIP-30 trivially passes with no UTXOs. ---
    let prevIdxOff = if height <= 0:
                       chainstate.BlockIndex(height: -1'i32,
                         hash: BlockHash(default(array[32, byte])))
                     else:
                       let p = sm.chainDb.getBlockIndex(blk.header.prevBlock)
                       if p.isNone:
                         warn "applyBlock(offline): prev block index not found",
                              height = height, prevHash = $blk.header.prevBlock
                         return false
                       p.get()
    let noUtxo = proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].} =
      none(UtxoEntry)
    try:
      {.gcsafe.}:
        let cryptoOff = newCryptoEngine()
        let resOff = acceptBlock(blk, prevIdxOff, sm.chainDb, sm.params,
                                 skipScripts = true, # no UTXO set offline
          checkPow = true,
          getUtxo = noUtxo,
          crypto = cryptoOff)
        if not resOff.isOk:
          sm.lastApplyError = "acceptBlock rejected: " & $resOff.error
          warn "block failed consensus checks (offline applyBlock)",
               height = height, error = $resOff.error
          return false
    except Exception as e:
      warn "block consensus check error (offline applyBlock)",
           height = height, error = e.msg
      return false
    sm.chainDb.applyBlock(blk, height)
    if isFatal() or sm.chainDb.bestBlockHash != hash:
      if isFatal():
        sm.lastApplyError = fatalRefusal()
      return false

  # Chain tip (NOT header tip - they're tracked separately). With a
  # ChainState the connect above already moved it; this only records the
  # offline-replay tip.
  sm.chainTip = hash
  sm.chainTipHeight = height
  sm.announceConnectedTip(blk)

  if sm.blockQueue.len > 0:
    discard sm.blockQueue.popFirst()

  # Reset failure tracking on success
  if height == sm.failedBlockHeight:
    sm.failedBlockHeight = 0
    sm.failedBlockRetries = 0

  if height mod 1000 == 0 or height == sm.headerTipHeight:
    info "processed block", height = height, hash = $hash

  true

proc connectStoredBlocks*(sm: SyncManager): int {.gcsafe, raises: [
    CatchableError].} =
  ## LIVENESS FIX (B).  Connect successors of the chain tip whose bodies are
  ## ALREADY persisted, without waiting for them to arrive over the network.
  ##
  ## This is nimrod's missing equivalent of Bitcoin Core's
  ## `ActivateBestChain`: Core's block-download scheduler skips any index entry
  ## flagged BLOCK_HAVE_DATA (net_processing.cpp FindNextBlocksToDownload)
  ## because connection is driven by `setBlockIndexCandidates` from disk, not
  ## by message arrival.  nimrod skipped the same blocks but only ever
  ## connected on a network `block` message, so any body that reached disk
  ## un-connected became a permanent hole in the chain: never re-requested
  ## (we "have" it), never connected (nothing arrived).  `acceptSideBranchBlock`
  ## persists every side-branch body it accepts
  ## (storage/chainstate.nim:3152) and can return `sboSideBranch` without
  ## connecting, which is precisely how mainnet wedged at 963733/963741 on
  ## 2026-08-23 — and, unlike the header-tip freeze, a restart does NOT clear
  ## it because the state is on disk.
  ##
  ## Returns the number of blocks connected.  Bounded per call so a large
  ## on-disk backlog cannot block the async sync loop.
  const MaxStoredConnectPerCall = 64
  result = 0
  if sm.chainDb == nil:
    return 0
  discard sm.reconcileActiveChain()
  while result < MaxStoredConnectPerCall and
        sm.chainTipHeight < sm.headerTipHeight:
    # Between blocks: let a waiting RPC/REST thread in (no-op inside a scope).
    discard sm.chainState.yieldChainToWaiters()
    if shutdownRequested(): break  # Core ActivateBestChain: m_interrupt between blocks
    let nextHeight = sm.chainTipHeight + 1
    let hashOpt = sm.headerChain.getHashByHeight(nextHeight)
    if hashOpt.isNone:
      break
    let blkOpt = sm.chainDb.getBlock(hashOpt.get())
    if blkOpt.isNone:
      break # not on disk: the normal download path owns it
    let blk = blkOpt.get()
    # Never connect a block marked BLOCK_FAILED_VALID (invalidateblock or a
    # past verdict) — Core never makes a failed index entry a candidate.
    if sm.isKnownInvalid(hashOpt.get()):
      break
    # Only connect a DIRECT successor of the current tip.  Guards against
    # connecting across a gap if the header chain and the chain tip ever
    # disagree (the syncLoop rollback arm handles that case).
    if blk.header.prevBlock != sm.chainTip:
      break
    if not sm.applyBlock(blk, nextHeight):
      warn "stored block failed to connect", height = nextHeight,
           hash = $hashOpt.get()
      break
    result += 1
  if result > 0:
    info "connected already-stored blocks from disk (no network fetch)",
         count = result, chainTipHeight = sm.chainTipHeight,
         headerTipHeight = sm.headerTipHeight

proc drainBlockBuffer(sm: SyncManager) =
  ## Process buffered out-of-order blocks sequentially starting from chainTip+1
  while true:
    discard sm.chainState.yieldChainToWaiters()  # between blocks
    if shutdownRequested(): break  # Core ActivateBestChain: m_interrupt between blocks
    let nextHeight = sm.chainTipHeight + 1
    if nextHeight notin sm.receivedBlocks:
      break
    let blk = sm.receivedBlocks[nextHeight]
    # The tip can move during the hand-over above (an RPC connect). A body
    # that no longer extends it is not a verdict: leave it for the
    # reconcile to drop or the side-branch arm to take on re-delivery.
    if blk.header.prevBlock != sm.chainTip:
      break
    sm.delReceivedBlock(nextHeight)
    sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    let bhash = BlockHash(doubleSha256(serialize(blk.header)))
    let src = sm.blockSource.getOrDefault(bhash, nil)
    sm.blockSource.del(bhash)
    if not sm.applyBlock(blk, nextHeight):
      warn "failed to apply buffered block", height = nextHeight
      let kind = sm.confirmVerdict(
        blockFailureKindOfApplyError(sm.lastApplyError), blk, nextHeight)
      if kind == bfkInvalid:
        sm.invalidChainFound(bhash)
      sm.punishForBlock(src, kind, "invalid block: " & sm.lastApplyError)
      break

proc processSideBranchBody*(sm: SyncManager, peer: Peer, blk: Block): bool =
  ## Reorg-drop fix (Part 2): route the body of a competing fork that branches
  ## BELOW the active tip through the side-branch-aware reorg machinery
  ## (chainstate.acceptSideBranchBlock — the SAME proc handleSubmitBlock uses),
  ## so a heavier branch promotes the live node instead of being dropped.
  ##
  ## Returns true ONLY when a reorg actually switched the active tip to this
  ## branch (the caller then drains sm.pendingReorg* into the mempool/fee
  ## estimator).  A valid-but-not-heavier body is STORED as a side branch and
  ## returns false (the active tip is unchanged; the P2P refresh must NOT run a
  ## mempool removeForBlock on a block that is not on the active chain).  A
  ## genuine-bad body (validate-for-storage failed) is rejected and the peer is
  ## punished via the Misbehaving framework, exactly like the direct-extension
  ## arm in processBlock.
  ##
  ## chainstate cannot import validation/crypto, so the two consensus
  ## dependencies are injected here (sync.nim imports both):
  ##   * validate-for-storage (full CheckBlock + ContextualCheckBlock, scripts
  ##     deferred), bip22-mapped on failure, and
  ##   * the per-promoted-block script-verify hook handleReorg fires.
  lockChainScopeOpt(sm.chainState)  # cs_main: storage/chain_lock.nim
  let headerBytes = serialize(blk.header)
  let hash = BlockHash(doubleSha256(headerBytes))

  let validateForSide = proc(b: Block, prevIdx: chainstate.BlockIndex):
                             tuple[ok: bool, err: string] {.gcsafe, raises: [].} =
    var vr: ValidationResult[void]
    try:
      {.gcsafe.}:
        let cryptoSide = newCryptoEngine()
        vr = validateForStorage(sm.chainState, b, prevIdx, cryptoSide)
    except CatchableError as e:
      # An exception is not a statement about the block: without the
      # local-error prefix blockFailureKindOfToken read e.msg as a verdict.
      return (ok: false, err: localErrorToken & ": " & e.msg)
    except Exception as e:
      return (ok: false, err: localErrorToken & ": " & e.msg)
    if vr.isOk: (ok: true, err: "")
    else: (ok: false, err: bip22String(vr.error))

  let csCapture = sm.chainState
  let reorgParams = sm.params
  let reorgVerify = proc(b: Block, height: int32): tuple[ok: bool, err: string]
                         {.gcsafe, raises: [].} =
    # A UTXO read failure is recorded, not read as a missing input
    # (which would be a bad-txns-inputs-missingorspent verdict).
    let readGuard = newUtxoReadGuard()
    let utxoLookup = guardedUtxoLookup(csCapture, readGuard)
    var res: ValidationResult[void]
    try:
      {.gcsafe.}:
        let cryptoVerify = newCryptoEngine()
        res = verifyScripts(b, utxoLookup, height, cryptoVerify, reorgParams)
    except CatchableError as e:
      return (ok: false, err: localErrorToken & ": " & e.msg)
    except Exception as e:
      return (ok: false, err: localErrorToken & ": " & e.msg)
    if readGuard.failed:
      return (ok: false, err: bip22String(veUtxoReadError) & ": " & readGuard.msg)
    if res.isOk: (ok: true, err: "")
    else: (ok: false, err: bip22String(res.error))

  # Per-promoted-block ConnectBlock-consensus hook — re-runs the BIP-68
  # sequence-lock + BIP-30 checks validateForStorage deferred, against the same
  # fork-point UTXO view handleReorg rebuilds. Fired unconditionally (assume-valid
  # gates only scripts). Closes nimrod#4 on the P2P body path too.
  let reorgConnectChecksFn = proc(b: Block, height: int32): tuple[ok: bool, err: string]
                                  {.gcsafe, raises: [].} =
    # A UTXO read failure is recorded, not read as a missing input
    # (which would be a bad-txns-inputs-missingorspent verdict).
    let readGuard = newUtxoReadGuard()
    let utxoLookup = guardedUtxoLookup(csCapture, readGuard)
    var res: ValidationResult[void]
    try:
      {.gcsafe.}:
        res = reorgConnectChecks(b, height, utxoLookup, csCapture.db, reorgParams)
    except CatchableError as e:
      return (ok: false, err: localErrorToken & ": " & e.msg)
    except Exception as e:
      return (ok: false, err: localErrorToken & ": " & e.msg)
    if readGuard.failed:
      return (ok: false, err: bip22String(veUtxoReadError) & ": " & readGuard.msg)
    if res.isOk: (ok: true, err: "")
    else: (ok: false, err: bip22String(res.error))

  var disconnectedTxs: seq[Transaction] = @[]
  var connectedBlocks: seq[Block] = @[]
  var sideResult: tuple[outcome: SideBranchOutcome, token: string]
  try:
    {.gcsafe.}:
      sideResult = acceptSideBranchBlock(sm.chainState, blk, validateForSide,
                                         reorgVerify, reorgConnectChecksFn,
                                         disconnectedTxs, connectedBlocks)
  except CatchableError as e:
    warn "side-branch block processing failed", hash = $hash, error = e.msg
    return false
  except Exception as e:
    warn "side-branch block processing failed", hash = $hash, error = e.msg
    return false

  case sideResult.outcome
  of sboReorged:
    # The heavier fork is now the active tip.  Re-sync the SyncManager cursor to
    # the new tip and surface the refresh payload for the P2P caller to drain.
    for cb in connectedBlocks:
      sm.blockSource.del(BlockHash(doubleSha256(serialize(cb.header))))
    # The tip is ChainState's (handleReorg moved it). Point the header chain
    # at the new active branch now so later bodies route against it.
    discard sm.reconcileActiveChain()
    sm.pendingReorgDisconnectedTxs = disconnectedTxs
    sm.pendingReorgConnectedBlocks = connectedBlocks
    sm.lastSyncTime = getTime()
    info "P2P reorg: switched active tip to heavier competing branch",
         newTip = $sm.chainTip, newHeight = sm.chainTipHeight,
         connected = connectedBlocks.len, disconnectedTxs = disconnectedTxs.len
    true
  of sboSideBranch:
    # Stored on disk as a competing branch (work <= active, or reorg deferred).
    # Active tip unchanged — NOT a P2P-refresh event. Remember who sent it
    # (Core mapBlockSource): if a later reorg attempt fails ON this block, it
    # is this peer that gets punished.
    sm.noteBlockSource(hash, peer)
    trace "stored competing-fork body as side branch", hash = $hash
    false
  of sboRejected:
    # The failing block is `hash` itself (validate-for-storage) or, when the
    # heavier-branch reorg failed, the promoted block whose connect failed —
    # possibly an ancestor stored earlier from another peer
    # (ChainState.lastRejectedBlock). Core: InvalidBlockFound(that block) and
    # BlockChecked -> MaybePunishNodeForBlock(mapBlockSource[that block]).
    let failed = sm.chainState.lastRejectedBlock
    var kind = blockFailureKindOfToken(sideResult.token)
    var src: Peer = nil
    if failed == BlockHash(default(array[32, byte])):
      kind = bfkUndecided            # unknown parent / no block named
    elif failed == hash:
      src = peer
      let h = block:
        let ho = sm.headerChain.lookupHeaderByHash(hash)
        if ho.isSome: ho.get().height else: sm.chainTipHeight + 1
      kind = sm.confirmVerdict(kind, blk, h)
    else:
      src = sm.blockSource.getOrDefault(failed, nil)
      let fb = (if sm.chainDb != nil: sm.chainDb.getBlock(failed) else: none(Block))
      let fi = (if sm.chainDb != nil: sm.chainDb.getBlockIndex(failed)
                else: none(chainstate.BlockIndex))
      if fb.isNone or fi.isNone:
        kind = bfkUndecided
      else:
        kind = sm.confirmVerdict(kind, fb.get(), fi.get().height)
    warn "rejected competing-fork body", hash = $hash, token = sideResult.token,
         failedBlock = $failed, kind = $kind
    if kind == bfkInvalid:
      sm.invalidChainFound(failed)
    sm.blockSource.del(failed)
    sm.punishForBlock(src, kind, "invalid side-branch block: " & sideResult.token)
    false

proc tryFillMissingBody(sm: SyncManager, blk: Block): bool =
  ## Store a behind-tip active-chain body that IBD skipped writing.
  ##
  ## getblockfrompeer and the repair getdata land here: the header is
  ## known, the height is already connected, cfBlocks is empty. Pre-fix,
  ## processBlock discarded anything below chainTipHeight, so those
  ## fetches could never heal the 1,470 live holes. Does not reconnect
  ## UTXO. Witness commitment is checked when present so a stripped
  ## body cannot replace a segwit block.
  lockChainScopeOpt(sm.chainState)  # cs_main: storage/chain_lock.nim
  if sm == nil or sm.chainState == nil:
    return false
  try:
    {.gcsafe.}:
      let hash = BlockHash(doubleSha256(serialize(blk.header)))
      if sm.chainState.db.hasBlockBody(hash):
        return false
      let idxOpt = sm.chainState.db.getBlockIndex(hash)
      if idxOpt.isNone:
        return false
      let idx = idxOpt.get()
      if idx.height > sm.chainTipHeight:
        return false
      let canon = sm.chainState.db.getBlockHashByHeight(idx.height)
      if canon.isNone or canon.get() != hash:
        return false
      if blk.txs.len > 0:
        let wit = checkWitnessMalleation(blk, true)
        if not wit.isOk:
          return false
      let res = sm.chainState.fillMissingBody(blk)
      if res.isOk:
        let remaining = sm.chainState.bodyRepairRemaining()
        info "filled retained-range body hole",
             height = idx.height, hash = $hash,
             remaining = remaining,
             filled = sm.chainState.bodyRepairFilled
        if remaining == 0:
          let left = countRetainedBodyHoles(sm.chainState.db,
              sm.chainState.bestHeight)
          if left == 0:
            info "retained-range body repair complete",
                 filled = sm.chainState.bodyRepairFilled
          else:
            let queued = sm.chainState.enqueueRetainedBodyRepairs()
            warn "repair queue empty but retained-range holes remain",
                 holeCount = left, requeued = queued
        return true
      info "body-repair fill rejected",
           height = idx.height, hash = $hash, reason = res.error
      return false
  except CatchableError:
    return false
  except Exception:
    return false

proc processBlock*(sm: SyncManager, peer: Peer, blk: Block): bool =
  ## Process a received block, returns true if valid.
  ## Buffers out-of-order blocks and processes sequentially.
  ## peer is the source peer; when the block is invalid the Misbehaving
  ## framework is invoked so noBan/manual guards are respected.
  ## Reference: bitcoin-core/src/net_processing.cpp MaybePunishNodeForBlock +
  ## the ProcessMessage("block") Misbehaving("mutated block") path.
  # No scope here: applyBlock / processSideBranchBody / tryFillMissingBody each
  # hold the chain lock for their block, and drainBlockBuffer hands it over
  # between blocks. A scope across the drain kept RPC out for whole batches
  # (p50 9 ms during sync). The main thread's base hold covers the rest.
  let headerBytes = serialize(blk.header)
  let hash = BlockHash(doubleSha256(headerBytes))

  # Route against the ACTIVE chain: if the tip moved outside sync since the
  # last message (RPC connect), the header chain follows it first.
  discard sm.reconcileActiveChain()

  # Reorg-drop fix (Part 2): clear any stale reorg-refresh payload from a prior
  # call.  Only the side-branch arm below fills these; the P2P caller drains
  # them after a successful (true) return.
  sm.pendingReorgDisconnectedTxs.setLen(0)
  sm.pendingReorgConnectedBlocks.setLen(0)

  # Who we asked for this body (Core mapBlocksInFlight), read before the
  # delivery below settles the request. Only that peer's copy may enter the
  # out-of-order buffer.
  let inFlightOwner = sm.blocksInFlight.getOrDefault(hash).peer

  # Remove from in-flight tracking
  let wasRequested = hash in sm.requestedHashes
  sm.requestedHashes.excl(hash)
  let wasFetched = hash in sm.fetchRequested
  sm.fetchRequested.excl(hash)
  sm.noteBlockDelivered(hash, peer)

  # Core ProcessMessage("block"): IsBlockMutated -> Misbehaving("mutated
  # block") + RemoveBlockRequest, and the body never reaches ProcessNewBlock.
  # The no-coinbase / 64-byte-transaction clause is checked here, before any
  # arm (hole fill, side branch, buffer, connect) can store the forged body
  # under the real block's hash or turn its bad-cb-missing into a verdict on
  # that hash. The other IsBlockMutated clauses run in each arm
  # (bodyMatchesCommitments / confirmVerdict).
  # RemoveBlockRequest(hash, from_peer) releases only a request made to the
  # SENDER: a forged copy from another peer must not cancel an honest
  # download still in flight (same rule as the out-of-order arm below).
  if isNoCoinbase64ByteMutated(blk):
    if wasRequested:
      if inFlightOwner != nil and peer != nil and inFlightOwner != peer:
        sm.requestedHashes.incl(hash)
      else:
        sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    sm.punishForBlock(peer, bfkMutated,
      "mutated block: no coinbase and a 64-byte transaction")
    return false

  # BLOCK_CACHED_INVALID: a body for a block already marked failed is not
  # validated again (Core AcceptBlockHeader "duplicate-invalid" ->
  # MaybePunishNodeForBlock: outbound discouraged, inbound not).
  if sm.isKnownInvalid(hash):
    if wasRequested:
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    sm.cachedInvalidAnnouncement(peer, hash)
    return false

  # Retained-range hole fill. Must run before the behind-tip discard and
  # before the side-branch arm: the index row exists (the block was
  # connected) and headerChain.getHeight will find it, so the old
  # `blockHeight < expectedHeight → discard` path is what punched the
  # live 967000 hole permanently.
  if sm.tryFillMissingBody(blk):
    # Repair getdata does not increment pendingBlocks (IBD must not stall
    # behind a hole fill). Do not decrement it here or a rejected/filled
    # snapshot-base body drives the IBD window to 0 while its hashes stay
    # in requestedHashes.
    sm.lastSyncTime = getTime()
    return true

  # Active-chain behind-tip whose body did not fill (bad merkle / below
  # floor / already have) must not fall through to the side-branch arm.
  # acceptSideBranchBlock would storeBlock a mutated body under the
  # already-connected hash. Live headerChain.getHeight finds these, so
  # the old discard path also covered them; this guard is the same rule
  # when the header chain and the index disagree (tests, snapshot graft).
  if sm.chainState != nil:
    try:
      {.gcsafe.}:
        let idxOpt = sm.chainState.db.getBlockIndex(hash)
        if idxOpt.isSome:
          let idx = idxOpt.get()
          let canon = sm.chainState.db.getBlockHashByHeight(idx.height)
          if canon.isSome and canon.get() == hash and
             idx.height <= sm.chainTipHeight:
            return false
    except CatchableError:
      discard
    except Exception:
      discard

  # Determine what height this block belongs to by looking up its hash
  # in the header chain
  let heightOpt = sm.headerChain.getHeight(hash)

  if heightOpt.isNone:
    # Not on the ACTIVE header chain.  Reorg-drop fix (Part 2): this may be the
    # body of a competing fork that branches BELOW the active tip — Part 1
    # stored its header in sideHeaders + a bsValidated/bsHeaderOnly by-hash DB
    # row and downloaded its bridging bodies, but the body must still reach the
    # reorg machinery.  Route it through the side-branch-aware
    # chainstate.acceptSideBranchBlock (the SAME proc handleSubmitBlock uses):
    # it stores the body, and when the fork's cumulative work STRICTLY exceeds
    # the active chain, drives handleReorg to promote it.  This is the missing
    # link that flips the runtime STUCK -> REORG.
    #
    # Eligibility: the block is a known fork body iff its hash is in sideHeaders
    # OR the DB already carries a below-tip block-index row for it (e.g. a
    # restart re-loaded the side rows).  A truly unknown block (neither active,
    # nor side, nor in the DB) is dropped exactly as before.
    if sm.chainState != nil and
       (hash in sm.headerChain.sideHeaders or
        (sm.chainDb != nil and sm.chainDb.getBlockIndex(hash).isSome)):
      # Core AcceptBlock !fRequested: a body we did not ask for is written
      # only if its chain work is at least the tip's. Otherwise each cheap
      # fork header lets a peer store a full body (audit H3). Not a
      # verdict: no punishment, and the fork download walk still fetches
      # the body if the branch later has the most work.
      if not wasRequested and not wasFetched:
        var enoughWork = false
        try:
          {.gcsafe.}:
            enoughWork = sm.chainState.sideBlockHasTipWork(blk)
        except CatchableError:
          discard
        if not enoughWork:
          debug "dropped unrequested low-work side-branch body", hash = $hash
          return false
      let reorged = sm.processSideBranchBody(peer, blk)
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      return reorged
    # Unknown block - not in our header chain and not a known fork body.
    sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    return false

  let blockHeight = heightOpt.get()
  let expectedHeight = sm.chainTipHeight + 1

  if blockHeight == expectedHeight:
    # Block connects directly - apply it
    if not sm.applyBlock(blk, expectedHeight):
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      # G16 (W99): MaybePunishNodeForBlock — BLOCK_MUTATED/BLOCK_CONSENSUS.
      # Use the Misbehaving framework (not raw banPeer) so noBan/manual/local
      # guards are respected.
      #
      # A consensus verdict on a body that matches its header commitments
      # condemns the HASH: Core InvalidBlockFound marks it BLOCK_FAILED_VALID
      # (+ descendants) so it is never fetched again and the valid sibling
      # becomes the best header. A mutated body is punished but NOT marked
      # (the hash may be a valid block); a local / cannot-decide failure is
      # neither marked nor punished — it is retried.
      let kind = sm.confirmVerdict(
        blockFailureKindOfApplyError(sm.lastApplyError), blk, expectedHeight)
      if kind == bfkInvalid:
        sm.invalidChainFound(hash)
      sm.punishForBlock(peer, kind,
        (if kind == bfkMutated: "mutated block" else: "invalid block") &
        ": " & sm.lastApplyError)
      return false
    sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    sm.lastSyncTime = getTime() # Reset timeout on progress
    # Drain any buffered blocks that now connect
    sm.drainBlockBuffer()
    return true
  elif blockHeight > expectedHeight and blockHeight <= sm.headerTipHeight:
    # Out-of-order block - buffer it for later processing, but only a body we
    # asked THIS peer for, that matches its header's commitments, into an
    # empty slot (audit H4). Core holds no such buffer: CheckBlock rejects a
    # mutated body before AcceptBlock, which drops unrequested far-ahead
    # blocks. Anything else is dropped and, if still owed, fetched normally.
    if not wasRequested or inFlightOwner == nil or inFlightOwner != peer:
      if wasRequested and inFlightOwner != nil and peer != nil:
        # Another peer still owes it; noteBlockDelivered left its in-flight
        # entry alone, so keep the hash requested too.
        sm.requestedHashes.incl(hash)
      elif wasRequested:
        sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      debug "dropped out-of-order block not requested from this peer",
            height = blockHeight
      return false
    if not bodyMatchesCommitments(blk, sm.segwitActiveAt(int32(blockHeight))):
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      sm.punishForBlock(peer, bfkMutated,
        "mutated block: body does not match header commitments")
      return false
    if int32(blockHeight) in sm.receivedBlocks:
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      return false
    let blkBytes = serializedBlockBytes(blk)
    if sm.receivedBlocksAtCap():
      sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
      debug "dropped out-of-order block: receivedBlocks byte cap reached",
            height = blockHeight, expectedHeight = expectedHeight,
            blockBytes = blkBytes, bufferedBytes = sm.receivedBlockBytes,
            maxBufferedBytes = sm.receivedBlocksBudget()
      return false
    sm.addReceivedBlock(int32(blockHeight), blk, blkBytes)
    sm.noteBlockSource(hash, peer)
    trace "buffered out-of-order block", height = blockHeight,
          expectedHeight = expectedHeight, buffered = sm.receivedBlocks.len,
          bufferedBytes = sm.receivedBlockBytes
    # Reset sync timer: a valid block arrived, so we ARE making progress even if
    # it can't connect yet.  Without this reset the 60-second timeout fires
    # whenever blocks arrive out-of-order (the normal case with 9 parallel peers),
    # burning 30s of backoff per timeout and throttling throughput at 900k+.
    sm.lastSyncTime = getTime()
    # Don't decrement pendingBlocks here - it will be decremented when
    # the block is actually processed from the buffer in drainBlockBuffer
    return true # Successfully received, just not yet applied
  else:
    # Block is behind our chain tip or too far ahead - discard
    sm.pendingBlocks = max(0, sm.pendingBlocks - 1)
    return false

proc isSynced*(sm: SyncManager): bool =
  ## Check if we're fully synchronized
  sm.chainTipHeight >= sm.headerTipHeight and
    sm.headerTipHeight >= 0

proc isInitialBlockDownload*(sm: SyncManager): bool =
  ## True while the node is still catching the block chain up to the
  ## header chain — i.e. the equivalent of Bitcoin Core's
  ## `ChainstateManager::IsInitialBlockDownload()` for the purposes of
  ## the P2P layer.
  ##
  ## During IBD nimrod MUST NOT solicit loose mempool transactions: a peer
  ## announces hundreds of mempool txs per `inv`, and firing a `getdata`
  ## for every one floods the peer's send queue.  That backpressure
  ## (`CNode::fPauseSend`) makes the peer's `ProcessGetData` break out of
  ## its tx-serving loop *before* it reaches the single block item that is
  ## queued behind the tx flood in the same per-peer getdata FIFO — so the
  ## block we actually need is never served and block download stalls
  ## forever (mainnet incident 2026-05-20: chainTip stuck at 950147,
  ## `pendingBlocks` permanently full, sync timing out every 60 s).
  ##
  ## Bitcoin Core gates the very same path: net_processing.cpp's INV
  ## handler only calls `AddTxAnnouncement` (which leads to a tx getdata)
  ## inside `if (!m_chainman.IsInitialBlockDownload())`.  Block invs are
  ## still processed during IBD; only the tx-getdata path is suppressed.
  ##
  ## A node with no headers yet (headerTipHeight < 0) is treated as IBD.
  sm.headerTipHeight < 0 or sm.chainTipHeight < sm.headerTipHeight

proc handleHeadersSyncTimeout*(sm: SyncManager) {.raises: [CatchableError].} =
  ## Headers/blocks made no progress within SyncTimeoutSeconds.
  ##
  ## Bitcoin Core disconnects a stalling headers-download peer when another
  ## preferred peer exists (net_processing.cpp HEADERS_DOWNLOAD_TIMEOUT).
  ## Pre-fix, nimrod only nil'd syncPeer and selectSyncPeer immediately
  ## re-picked getBestPeer() — a mute high-startHeight peer livelocked
  ## header sync (mainnet 2026-09-17: 966301, same IPv6 peer every 60s,
  ## Core loopback never asked).
  if sm.syncPeer != nil:
    let stalled = sm.syncPeer
    sm.stalledSyncPeerKeys.incl(peerSyncKey(stalled))
    let others = sm.countOtherReadyPeers(stalled)
    if others > 0 and not sm.peerIsNoBan(stalled):
      stalled.shouldDisconnect = true
      warn "headers sync timeout, disconnecting stalling peer",
           peer = $stalled, otherReady = others
    else:
      warn "headers sync timeout, rotating peer",
           peer = $stalled, otherReady = others,
           noban = sm.peerIsNoBan(stalled)
    sm.syncPeer = nil
  sm.pendingBlocks = 0
  sm.blockQueue.clear()
  sm.requestedHashes.clear()
  sm.blocksInFlight.clear()
  sm.clearReceivedBlocks()
  discard sm.reconcileActiveChain()
  discard sm.reconcileHeaderTip()
  discard sm.connectStoredBlocks()
  sm.lastSyncTime = getTime()
  sm.state = ssIdle

proc startHeaderSync*(sm: SyncManager) {.async.} =
  ## Start header synchronization
  sm.syncPeer = sm.selectSyncPeer()

  if sm.syncPeer == nil:
    warn "no peers available for sync"
    sm.state = ssIdle
    return

  # Reconcile BEFORE the log line so `currentHeight` is honest (the mainnet
  # incident logged "currentHeight=962722 peerHeight=963740" for a week while
  # the node's real chain was at 963732).
  discard sm.reconcileActiveChain()
  discard sm.reconcileHeaderTip()

  info "starting header sync", peer = $sm.syncPeer,
       currentHeight = sm.headerChain.tipHeight,
       peerHeight = sm.syncPeer.startHeight

  sm.state = ssSyncingHeaders
  await sm.requestHeaders(sm.syncPeer)

proc syncLoop*(sm: SyncManager) {.async.} =
  ## Main sync loop
  sm.maxBlockRetries = 3 # Skip script verification after 3 failures on same block
  var consecutiveTimeouts = 0
  var lastTimeoutHeight = sm.chainTipHeight # Track height at last timeout to detect progress

  while true:
    # Startup body audit stages hole hashes on its own thread. Drain
    # them here, on the main thread, before any repair getdata. A no-op
    # once the stage is empty (the common contiguous-range boot).
    if sm.chainState != nil:
      let staged = sm.chainState.drainStagedBodyRepairs()
      if staged > 0:
        info "queued retained-range body repair",
             queued = staged,
             remaining = sm.chainState.bodyRepairRemaining()
    # Block download timeout (Core SendMessages, net_processing.cpp:6110-6120)
    # and FinalizeNode release, once a second. Independent of lastSyncTime:
    # any header traffic resets the 60s sync timeout below, so it cannot be
    # what frees a block a peer will never deliver.
    block:
      let now = getTime()
      if now - sm.lastInFlightCheck >= initDuration(seconds = 1):
        sm.lastInFlightCheck = now
        if sm.blocksInFlight.len > 0:
          let released = sm.expireBlockRequests(now)
          if released > 0 and sm.state == ssSynced:
            sm.state = ssDownloadingBlocks
    let peer = sm.selectSyncPeer()

    if peer == nil:
      await sleepAsync(1000)
      continue

    case sm.state
    of ssIdle:
      # Check if we need to sync
      if peer.availableHeight() > sm.headerChain.tipHeight:
        await sm.startHeaderSync()
      elif not sm.isSynced():
        sm.state = ssDownloadingBlocks
        sm.lastSyncTime = getTime() # Reset timer on state transition
      else:
        sm.state = ssSynced
      # Always sleep in ssIdle to prevent tight loop when cycling states
      await sleepAsync(200)

    of ssSyncingHeaders:
      # Wait for headers response (handled by message callback)
      await sleepAsync(100)

    of ssDownloadingBlocks:
      # The header chain must contain the active chain (Core: one block
      # index; downloads start from LastCommonAncestor(tip, best header)).
      # When a connect happened outside sync (submitblock / generate*) or a
      # side-branch reorg moved the tip, re-point the HEADER chain at the
      # active chain. ChainState's tip is never rewritten here: it moves only
      # by connect/disconnect (pre-fix this arm set chainState.bestHeight /
      # bestBlockHash to an ancestor without disconnecting a block, leaving
      # the UTXO set and the tip on different chains).
      discard sm.reconcileActiveChain()
      discard sm.dropInvalidHeaderSuccessor()

      # Reorg-drop fix (part 3): also drive block download when a heavier
      # competing fork exists in sideHeaders. Its bridging bodies live BELOW
      # the active tip, so an active chain that is "synced"
      # (chainTipHeight == headerTipHeight) must NOT short-circuit the fork-body
      # walk inside requestBlocks, nor flip us to ssSynced before the reorg
      # fires. Without this, parts 1+2 accept the heavier fork headers and the
      # reorg machinery is ready, but the fork bodies are never requested and
      # the node stays stuck on the minority chain.
      let heavierFork = block:
        let c = sm.headerChain.heaviestSideTip()
        c.isSome and compareWork(c.get().totalWork, sm.headerChain.totalWork) > 0

      # Request blocks if needed. Always allow requestBlocks when tip + 1 is
      # neither buffered nor in-flight so a full out-of-order buffer (by count
      # or bytes) can never stall waiting for nextHeight.
      let nextHeightMissing = block:
        if sm.chainTipHeight < sm.headerTipHeight:
          let nh = sm.chainTipHeight + 1
          let ho = sm.headerChain.getHashByHeight(nh)
          ho.isSome and nh notin sm.receivedBlocks and ho.get() notin sm.requestedHashes
        else:
          false
      let wantMoreBlocks =
        nextHeightMissing or heavierFork or
        (sm.pendingBlocks < MaxBlocksInFlight div 2 and not sm.receivedBlocksAtCap())
      if wantMoreBlocks and
         (sm.chainTipHeight < sm.headerTipHeight or heavierFork):
        await sm.requestBlocks(peer)

      if sm.chainState != nil and sm.chainState.pendingBodyRepairs.len > 0:
        await sm.requestRepairBodies()

      if sm.chainTipHeight >= sm.headerTipHeight and not heavierFork:
        sm.state = ssSynced
        info "block sync complete", height = sm.chainTipHeight
        consecutiveTimeouts = 0

      await sleepAsync(100)

    of ssSynced:
      # Periodically request new headers to discover blocks mined since
      # we reached tip.  peer.startHeight is stale (set at connect time),
      # so we can't rely on it to detect new blocks.  Instead, send
      # getheaders every 5s — if there are new blocks, the peer responds
      # with headers and we transition back to ssIdle → download.
      await sm.startHeaderSync()
      # If new headers arrived, the handler updates headerTipHeight.
      # Check if we need to download blocks.
      if sm.headerTipHeight > sm.chainTipHeight:
        sm.state = ssIdle
        await sleepAsync(200)
      elif sm.chainState != nil and sm.chainState.pendingBodyRepairs.len > 0:
        # Interior holes do not self-heal at tip (connectBlockIBD already
        # ran). Drain the repair queue without waiting the 5s header poll.
        await sm.requestRepairBodies()
        await sleepAsync(200)
      else:
        # Poll interval, but wake as soon as an announcement from ANY peer
        # (handleHeaders) moved us out of ssSynced — relaying a new block
        # should not wait out the sync peer's 5 s poll.
        for _ in 0 ..< 50:
          await sleepAsync(100)
          if sm.state != ssSynced or sm.headerTipHeight > sm.chainTipHeight:
            break

    # Timeout handling (skip when already synced — no activity expected)
    if sm.state != ssSynced and
       getTime() - sm.lastSyncTime > initDuration(seconds = SyncTimeoutSeconds):
      # If the chain tip advanced since the last timeout, we are making real
      # progress — the timeout is hitting a stalled peer, not a true sync stall.
      # Reset the counter so backoff stays at 2s instead of compounding toward 30s.
      if sm.chainTipHeight > lastTimeoutHeight:
        consecutiveTimeouts = 0
      lastTimeoutHeight = sm.chainTipHeight
      consecutiveTimeouts += 1
      warn "sync timeout, resetting", state = $sm.state,
           chainTipHeight = sm.chainTipHeight,
           headerTipHeight = sm.headerTipHeight,
           pendingBlocks = sm.pendingBlocks,
           consecutiveTimeouts = consecutiveTimeouts

      sm.handleHeadersSyncTimeout()

      # Exponential backoff: 2s, 4s, 8s, 16s, 30s max
      let backoff = min(30000, 2000 * (1 shl min(consecutiveTimeouts - 1, 4)))
      await sleepAsync(backoff)

# =============================================================================
# Legacy compatibility (for existing code that uses BlockSync)
# =============================================================================

type
  BlockSync* = SyncManager

proc newBlockSync*(pm: PeerManager, cs: ChainState,
                   params: ConsensusParams): BlockSync =
  newSyncManager(pm, cs.db, params)

proc getBlockLocator*(sync: BlockSync): seq[BlockHash] =
  let locator = sync.buildBlockLocator()
  result = @[]
  for h in locator:
    result.add(BlockHash(h))

proc processHeaders*(sync: BlockSync, headers: seq[BlockHeader]): int =
  ## Legacy sync interface - process headers
  # LIVENESS FIX (A): same invariant as handleHeaders — a header batch must
  # never be graded against a header chain that is behind the validated chain,
  # or every header in it grades "does not connect" and the tip never moves.
  discard sync.reconcileHeaderTip()

  var accepted = 0

  for header in headers:
    let headerBytes = serialize(header)
    let hash = BlockHash(doubleSha256(headerBytes))

    if sync.headerChain.hasHeader(hash):
      continue

    let expectedHeight = sync.headerChain.tipHeight + 1

    # Basic validation
    if expectedHeight > 0:
      let prevHashOpt = sync.headerChain.getHashByHeight(expectedHeight - 1)
      if prevHashOpt.isNone or header.prevBlock != prevHashOpt.get():
        continue

    let (valid, _) = validateHeader(header, sync.headerChain, expectedHeight, sync.params)
    if not valid:
      continue

    # Add to chain (seq, hash index, cumulative work, work cache, tip)
    sync.headerChain.appendActiveHeader(header, hash, expectedHeight)
    sync.headerTip = hash
    sync.headerTipHeight = expectedHeight

    accepted += 1

  if accepted > 0:
    sync.lastSyncTime = getTime()
    # Update best-header info (mirrors the main handleHeaders path above).
    if sync.chainState != nil and sync.headerChain.headers.len > 0:
      sync.chainState.updateBestHeaderInfo(
        sync.headerChain.totalWork,
        sync.headerChain.tipHeight,
        sync.headerChain.headers[^1].bits
      )

  accepted

# =============================================================================
# BlockDownloader - Parallel block download for IBD
# =============================================================================

proc peerKey(peer: Peer): string =
  ## Get unique key for peer state tracking
  peer.address & ":" & $peer.port

proc newBlockDownloader*(sm: SyncManager): BlockDownloader =
  ## Create a new block downloader attached to a sync manager
  result = BlockDownloader(
    syncManager: sm,
    pendingRequests: initTable[BlockHash, BlockRequest](),
    downloadWindow: DownloadWindow,
    nextDownloadHeight: sm.chainTipHeight + 1,
    nextProcessHeight: sm.chainTipHeight + 1,
    receivedBlocks: initTable[int32, Block](),
    requestTimeout: initDuration(seconds = BaseRequestTimeout),
    peerStates: initTable[string, PeerBlockState](),
    ibdActive: false,
    lastUtxoFlush: sm.chainTipHeight,
    blocksProcessed: 0,
    startTime: getTime()
  )

proc getPeerState*(dl: BlockDownloader, peer: Peer): var PeerBlockState =
  ## Get or create peer state for tracking
  let key = peerKey(peer)
  if key notin dl.peerStates:
    dl.peerStates[key] = PeerBlockState(
      inFlight: 0,
      lastStall: getTime() - initDuration(hours = 1), # Far in past
      currentTimeout: BaseRequestTimeout,
      consecutiveSuccess: 0
    )
  dl.peerStates[key]

proc supportsWitness*(peer: Peer): bool =
  ## Check if peer supports segwit (NODE_WITNESS = 8)
  peer.canServeWitnesses()

proc selectPeerForRequest*(dl: BlockDownloader): Peer =
  ## Round-robin selection with per-peer in-flight cap, over peers that can
  ## serve witness blocks (Core CanServeWitnesses).
  ## Returns nil if no suitable peer available
  let peers = dl.syncManager.peerManager.getBlockDownloadPeers()
  if peers.len == 0:
    return nil

  # Find peer with fewest in-flight blocks that's under the cap
  var bestPeer: Peer = nil
  var minInFlight = high(int)

  for peer in peers:
    let state = dl.getPeerState(peer)
    if state.inFlight < MaxBlocksPerPeer and state.inFlight < minInFlight:
      bestPeer = peer
      minInFlight = state.inFlight

  bestPeer

proc revertFailedBatch(dl: BlockDownloader, invs: seq[InvVector], peer: Peer) =
  ## #74 (2026-08-27): the getdata never left the process — undo the
  ## optimistic assignment. scheduleDownloads commits pendingRequests +
  ## inFlight BEFORE the send; on a send exception the old code only
  ## logged, stranding the blocks against a request that was never on the
  ## wire until the stall sweep. Mirror the sweep's own re-queue
  ## (pendingRequests.del + pull nextDownloadHeight back) and the
  ## SyncManager path's requestedHashes.excl revert.
  let key = peerKey(peer)
  for inv in invs:
    let h = BlockHash(inv.hash)
    if h in dl.pendingRequests:
      let req = dl.pendingRequests[h]
      if req.height < dl.nextDownloadHeight:
        dl.nextDownloadHeight = req.height
      dl.pendingRequests.del(h)
  if key in dl.peerStates:
    var ps = dl.peerStates[key]
    ps.inFlight = max(0, ps.inFlight - invs.len)
    dl.peerStates[key] = ps

proc requestBlocks*(dl: BlockDownloader) {.async.} =
  ## Request blocks using round-robin getdata(invWitnessBlock) across peers
  ## Batches multiple inv items per message for efficiency

  let sm = dl.syncManager
  let headerTipHeight = sm.headerTipHeight

  # Don't request past header tip
  if dl.nextDownloadHeight > headerTipHeight:
    return

  # Calculate how many blocks we can request (within window)
  let windowEnd = dl.nextProcessHeight + int32(dl.downloadWindow)
  let maxHeight = min(headerTipHeight, windowEnd)

  # Group requests by peer for batching
  var peerRequests: Table[string, tuple[peer: Peer, inv: seq[InvVector]]]

  var height = dl.nextDownloadHeight
  while height <= maxHeight:
    # Check if already requested or received
    let hashOpt = sm.headerChain.getHashByHeight(height)
    if hashOpt.isNone:
      height += 1
      continue

    let hash = hashOpt.get()
    if hash in dl.pendingRequests or height in dl.receivedBlocks:
      height += 1
      continue

    # Select peer for this request
    let peer = dl.selectPeerForRequest()
    if peer == nil:
      break # No available peers

    let key = peerKey(peer)

    # Initialize peer batch if needed
    if key notin peerRequests:
      peerRequests[key] = (peer: peer, inv: @[])

    # selectPeerForRequest only returns witness-capable peers, so every
    # request is MSG_WITNESS_BLOCK (Core GetFetchFlags).
    let invType = invWitnessBlock

    # Add to batch
    peerRequests[key].inv.add(InvVector(
      invType: invType,
      hash: array[32, byte](hash)
    ))

    # Track request
    var peerState = dl.getPeerState(peer)
    let timeout = initDuration(seconds = peerState.currentTimeout)

    dl.pendingRequests[hash] = BlockRequest(
      hash: hash,
      height: height,
      peer: peer,
      requestTime: getTime(),
      timeout: timeout
    )
    peerState.inFlight += 1
    dl.peerStates[key] = peerState

    # Check if we should send batch (BatchGetDataSize reached)
    if peerRequests[key].inv.len >= BatchGetDataSize:
      try:
        await peer.sendGetData(peerRequests[key].inv)
        trace "sent batched getdata", peer = $peer, count = peerRequests[key].inv.len
      except CatchableError as e:
        warn "failed to send getdata — reverting batch assignment",
             peer = $peer, count = peerRequests[key].inv.len, error = e.msg
        dl.revertFailedBatch(peerRequests[key].inv, peer)
      peerRequests[key].inv = @[]

    height += 1

  # Send remaining batched requests
  for key, batch in peerRequests:
    if batch.inv.len > 0:
      try:
        await batch.peer.sendGetData(batch.inv)
        trace "sent batched getdata", peer = $batch.peer, count = batch.inv.len
      except CatchableError as e:
        warn "failed to send getdata — reverting batch assignment",
             peer = $batch.peer, count = batch.inv.len, error = e.msg
        dl.revertFailedBatch(batch.inv, batch.peer)

  dl.nextDownloadHeight = height

proc processReceivedBlocks*(dl: BlockDownloader) =
  ## Process received blocks in sequential order
  ## Only processes blocks at nextProcessHeight
  ## Uses IBD fast path: batched RocksDB writes, no undo data, no tx index

  let sm = dl.syncManager

  # Ensure IBD mode is active on chainstate for batched writes
  if sm.chainState != nil and not sm.chainState.ibdMode:
    sm.chainState.startIBD()

  while dl.nextProcessHeight in dl.receivedBlocks:
    discard sm.chainState.yieldChainToWaiters()  # between blocks
    if shutdownRequested(): break  # Core ActivateBestChain: m_interrupt between blocks
    let blk = dl.receivedBlocks[dl.nextProcessHeight]
    let height = dl.nextProcessHeight

    # Validate block structure (cheap checks: merkle root, weight, etc.)
    let checkResult = checkBlock(blk, sm.params)
    if not checkResult.isOk:
      warn "invalid block during IBD", height = height,
          error = $checkResult.error
      dl.receivedBlocks.del(height)
      continue

    # ARCHITECTURAL NOTE — see applyBlock() above for the full rationale.
    # This second IBD block-application path had the IDENTICAL defect: it
    # hand-built `prevIdxPRB` as a sentinel with a zero header (it never even
    # received 493bcd1's partial fix). It now routes through the same unified
    # `acceptAndConnectBlock` envelope so its contextual checks
    # (contextualCheckBlockHeader bad-diffbits/MTP/BIP-94 + contextualCheckBlock
    # BIP-113 finality) get correct context — backed by the ChainDb unflushed
    # IBD shadow that makes getMtpForHeight / getBlockIndex correct mid-batch.
    let headerBytesPRB = serialize(blk.header)
    let hashPRB = BlockHash(doubleSha256(headerBytesPRB))
    if sm.chainState != nil:
      # Always IBD-batched here (startIBD ran above); acceptAndConnectBlock
      # honours cs.ibdMode -> connectBlockIBD.
      #
      # Capture filter-index undo BEFORE accept+connect (generateBlockUndo
      # only reads UTXOs). See applyBlock().
      var undoForFilter = chainstate.BlockUndo()
      let captureUndo = (sm.filterIndex != nil and sm.filterIndex.enabled) or
                        (sm.coinStatsIndex != nil and sm.coinStatsIndex.enabled)
      if captureUndo:
        try:
          undoForFilter = sm.chainState.generateBlockUndo(blk)
        except CatchableError:
          undoForFilter = chainstate.BlockUndo()
        except Exception:
          undoForFilter = chainstate.BlockUndo()

      var acceptOkPRB = true
      var acceptErrPRB = ""
      try:
        {.gcsafe.}:
          let cryptoPRB = newCryptoEngine()
          let resPRB = acceptAndConnectBlock(sm.chainState, blk, height,
                                             bsIBD, cryptoPRB)
          if not resPRB.isOk:
            acceptOkPRB = false
            acceptErrPRB = resPRB.error
      except Exception as e:
        acceptOkPRB = false
        acceptErrPRB = e.msg
      if not acceptOkPRB:
        warn "block failed consensus checks (IBD processReceivedBlocks)",
             height = height, error = acceptErrPRB
        dl.receivedBlocks.del(height)
        continue

      # BIP-157 filter index population (no-op when nil/disabled).
      if captureUndo:
        try:
          discard sm.filterIndex.addBlock(blk, hashPRB, height, undoForFilter)
        except CatchableError:
          discard
        except Exception:
          discard
        # Fan out to the coinstatsindex too (no-op when nil/disabled).
        try:
          discard sm.coinStatsIndex.addBlock(blk, hashPRB, height, undoForFilter)
        except CatchableError:
          discard
        except Exception:
          discard
      # Fan out to the txospenderindex (no-op when nil/disabled).  Needs no undo
      # data, so it is fed OUTSIDE the captureUndo gate (see the linear-connect
      # site above for rationale).
      try:
        discard sm.txoSpenderIndex.addBlock(blk, hashPRB, height,
            chainstate.BlockUndo())
      except CatchableError:
        discard
      except Exception:
        discard
    else:
      # Offline replay (no live UTXO set): full acceptBlock envelope with
      # script verification skipped (prevIndex from the DB — correct for the
      # unflushed window via the ChainDb shadow), then legacy persist.
      let prevIdxOffPRB = if height <= 0:
                            chainstate.BlockIndex(height: -1'i32,
                              hash: BlockHash(default(array[32, byte])))
                          else:
                            let p = sm.chainDb.getBlockIndex(
                                blk.header.prevBlock)
                            if p.isNone:
                              warn "processReceivedBlocks(offline): prev index not found",
                                   height = height,
                                       prevHash = $blk.header.prevBlock
                              dl.receivedBlocks.del(height)
                              continue
                            p.get()
      let noUtxoPRB = proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].} =
        none(UtxoEntry)
      var acceptOkOff = true
      var acceptErrOff = ""
      try:
        {.gcsafe.}:
          let cryptoOffPRB = newCryptoEngine()
          let resOffPRB = acceptBlock(blk, prevIdxOffPRB, sm.chainDb, sm.params,
                                      skipScripts = true,
                                      checkPow = true,
                                      getUtxo = noUtxoPRB,
                                      crypto = cryptoOffPRB)
          if not resOffPRB.isOk:
            acceptOkOff = false
            acceptErrOff = $resOffPRB.error
      except Exception as e:
        acceptOkOff = false
        acceptErrOff = e.msg
      if not acceptOkOff:
        warn "block failed consensus checks (offline processReceivedBlocks)",
             height = height, error = acceptErrOff
        dl.receivedBlocks.del(height)
        continue
      sm.chainDb.applyBlock(blk, height)
      if isFatal() or sm.chainDb.bestBlockHash != hashPRB:
        if isFatal():
          sm.lastApplyError = fatalRefusal()
          break
        dl.receivedBlocks.del(height)
        continue

    # Update chain tip (hashPRB computed above).
    sm.chainTip = hashPRB
    sm.chainTipHeight = height
    sm.announceConnectedTip(blk)

    # Update stats
    dl.blocksProcessed += 1
    dl.receivedBlocks.del(height)
    dl.nextProcessHeight = height + 1

    # Progress logging every 1000 blocks
    if dl.blocksProcessed mod 1000 == 0:
      let elapsed = getTime() - dl.startTime
      let rate = float(dl.blocksProcessed) / max(1.0, elapsed.inSeconds.float)
      info "IBD progress", height = height, processed = dl.blocksProcessed,
           buffered = dl.receivedBlocks.len, pending = dl.pendingRequests.len,
           rate = rate.formatFloat(ffDecimal, 1) & " blk/s"

proc handleBlock*(dl: BlockDownloader, peer: Peer, blk: Block) {.async.} =
  ## Handle a received block - buffer out-of-order, process sequentially

  let headerBytes = serialize(blk.header)
  let hash = BlockHash(doubleSha256(headerBytes))

  # Check if this was a requested block
  if hash notin dl.pendingRequests:
    # Unsolicited block - ignore during IBD
    trace "received unsolicited block during IBD", hash = $hash
    return

  let request = dl.pendingRequests[hash]
  let height = request.height

  # Update peer state - successful delivery
  let key = peerKey(peer)
  if key in dl.peerStates:
    var peerState = dl.peerStates[key]
    peerState.inFlight = max(0, peerState.inFlight - 1)
    peerState.consecutiveSuccess += 1

    # Adaptive timeout: decay timeout on success
    if peerState.consecutiveSuccess >= 3:
      peerState.currentTimeout = max(BaseRequestTimeout,
                                      peerState.currentTimeout div 2)
      peerState.consecutiveSuccess = 0

    dl.peerStates[key] = peerState

  # Remove from pending
  dl.pendingRequests.del(hash)
  dl.syncManager.peerManager.completeInFlightBlock(hash)

  # Buffer block (may be out of order)
  dl.receivedBlocks[height] = blk

  trace "received block", height = height, hash = $hash,
        buffered = dl.receivedBlocks.len

  # Try to process in-order blocks
  dl.processReceivedBlocks()

proc handleStaleRequests*(dl: BlockDownloader) {.async.} =
  ## Handle timed-out requests with adaptive stalling
  ## Double timeout on stall, reassign to different peer

  let now = getTime()
  var staleRequests: seq[BlockHash]
  var stalePeers: HashSet[string]

  # Find stale requests
  for hash, request in dl.pendingRequests:
    if now - request.requestTime > request.timeout:
      staleRequests.add(hash)
      stalePeers.incl(peerKey(request.peer))

  if staleRequests.len == 0:
    return

  info "handling stale block requests", count = staleRequests.len

  # Update timeout for stalling peers (adaptive)
  for key in stalePeers:
    if key in dl.peerStates:
      var peerState = dl.peerStates[key]
      peerState.lastStall = now
      peerState.consecutiveSuccess = 0

      # Double timeout, capped at max
      peerState.currentTimeout = min(MaxRequestTimeout,
                                      peerState.currentTimeout * 2)
      peerState.inFlight = 0 # Reset in-flight count (requests will be re-queued)
      dl.peerStates[key] = peerState

      debug "increased peer timeout due to stall", peer = key,
            newTimeout = peerState.currentTimeout

  # Score misbehavior for stalling block downloads (+50)
  for hash, request in dl.pendingRequests:
    let pk = peerKey(request.peer)
    if pk in stalePeers:
      dl.syncManager.peerManager.misbehavingPeer(request.peer,
          ScoreBlockDownloadStall, "block download stalling")
      break # One score per peer is enough

  # Re-queue stale requests for reassignment
  for hash in staleRequests:
    let request = dl.pendingRequests[hash]

    # Clear from pending (will be re-requested)
    dl.pendingRequests.del(hash)

    # Reset download height to re-request this block
    if request.height < dl.nextDownloadHeight:
      dl.nextDownloadHeight = request.height

  # Request blocks again (will use round-robin to different peers)
  await dl.requestBlocks()

proc startIBD*(dl: BlockDownloader) {.async.} =
  ## Start Initial Block Download
  ## Downloads blocks in parallel using sliding window

  let sm = dl.syncManager
  dl.ibdActive = true
  dl.startTime = getTime()
  dl.blocksProcessed = 0
  dl.nextDownloadHeight = sm.chainTipHeight + 1
  dl.nextProcessHeight = sm.chainTipHeight + 1
  dl.lastUtxoFlush = sm.chainTipHeight

  info "starting IBD", fromHeight = sm.chainTipHeight,
       toHeight = sm.headerTipHeight,
       blocksToDownload = sm.headerTipHeight - sm.chainTipHeight

  # Skip mempool during IBD (don't relay or accept txs)
  # This is handled by the sync state check in mempool

  while dl.ibdActive and dl.nextProcessHeight <= sm.headerTipHeight:
    # Request more blocks if window allows
    let pendingCount = dl.pendingRequests.len
    let bufferedCount = dl.receivedBlocks.len

    if pendingCount + bufferedCount < dl.downloadWindow:
      await dl.requestBlocks()

    # Handle stale requests
    await dl.handleStaleRequests()

    # Process any in-order blocks we have
    dl.processReceivedBlocks()

    # Check if IBD complete
    if dl.nextProcessHeight > sm.headerTipHeight:
      break

    # Small sleep to avoid busy loop
    await sleepAsync(50)

    # Check for peer availability
    if dl.syncManager.peerManager.connectedPeerCount() == 0:
      warn "no peers available during IBD, waiting"
      await sleepAsync(5000)

  # IBD complete - flush remaining batched writes
  dl.ibdActive = false
  if sm.chainState != nil and sm.chainState.ibdMode:
    sm.chainState.stopIBD()
    sm.announceTipAfterIBDFlush()

  let elapsed = getTime() - dl.startTime
  let rate = float(dl.blocksProcessed) / max(1.0, elapsed.inSeconds.float)

  info "IBD complete", blocks = dl.blocksProcessed,
       elapsed = $elapsed,
       rate = rate.formatFloat(ffDecimal, 1) & " blk/s",
       chainHeight = sm.chainTipHeight

  # Switch to relay mode
  sm.state = ssSynced

proc stopIBD*(dl: BlockDownloader) =
  ## Stop IBD (e.g., on shutdown)
  dl.ibdActive = false
  # Flush any pending IBD batch
  let sm = dl.syncManager
  if sm.chainState != nil and sm.chainState.ibdMode:
    sm.chainState.stopIBD()

proc isIBDActive*(dl: BlockDownloader): bool =
  dl.ibdActive
