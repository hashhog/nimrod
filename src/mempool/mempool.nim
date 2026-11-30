## Transaction mempool
## Manages unconfirmed transactions with fee/size policy, CPFP tracking, and eviction

import std/[tables, algorithm, options, times, sets, math, atomics, strutils]
import ../primitives/[types, serialize]
import ../consensus/[params, validation]
import ../storage/chainstate
import ../crypto/secp256k1
import ../script/interpreter
import ./package
import ./standard
import ./cluster
import ./cxxorder
import ./memusage
import ../mining/fees
import ../util/fatal
export package, standard, memusage

# Mock clock (Core SetMockTime).  The mempool's time-dependent state -- entry
# timestamps, the rolling-minimum-fee decay, expiry -- reads this instead of
# the wall clock, so a regtest harness can drive the 12h halflife.  0 = off.
var mockTimeUnix: Atomic[int64]

proc setMockTime*(unixSeconds: int64) =
  ## Core SetMockTime: a positive value freezes the mempool clock there, 0
  ## returns to the wall clock.
  mockTimeUnix.store(unixSeconds)

proc mockTime*(): int64 =
  mockTimeUnix.load()

proc mempoolTime*(): Time =
  let mock = mockTimeUnix.load()
  if mock != 0: fromUnix(mock) else: getTime()

proc mempoolUnixTime*(): int64 =
  mempoolTime().toUnix()

type
  MempoolError* = object of CatchableError

  MempoolEntry* = object
    tx*: Transaction
    txid*: TxId
    wtxid*: TxId            ## Witness transaction ID (BIP141); equals txid for non-segwit txs
    fee*: Satoshi
    weight*: int            ## Transaction weight in weight units
    feeRate*: float64       ## Fee rate in sat/vbyte (fee / (weight/4))
    timeAdded*: Time
    height*: int32          ## Block height when added
    ancestorFee*: Satoshi   ## Total fee of this tx plus all unconfirmed ancestors
    ancestorWeight*: int    ## Total weight of this tx plus all unconfirmed ancestors
    ancestorCount*: int     ## Count of ancestors including self (cached for O(1) checks)
    ancestorSize*: int      ## Total vsize of ancestors including self in vbytes (cached)
    sigopCost*: int64       ## Sigop cost of this tx (Core CTxMemPoolEntry::sigOpCost).
                            ## Feeds the cluster-size contribution
                            ## max(weight, sigopCost * bytesPerSigop); see
                            ## clusterSizeContribution below.  Zero-valued
                            ## entries behave exactly as before (contribution
                            ## collapses to plain weight).
    graphIndex*: uint64     ## Stand-in for Core's TxGraph GraphIndex: the
                            ## pool-wide insertion order (Mempool.nextGraphIndex).
                            ## Core's trim breaks feerate ties by GraphIndex
                            ## order (trimReorgClusters).
    entrySequence*: uint64  ## Core CTxMemPoolEntry::entry_sequence: the pool's
                            ## sequence number when the entry was added (0 for
                            ## a bypassLimits re-add from a reorg).  getdata
                            ## serves the tx to a peer only when this is below
                            ## that peer's last tx-inv sequence (infoForRelay).

  ## Optional caller-supplied knobs for acceptTransaction.  Mirrors a subset of
  ## Bitcoin Core's `ATMPArgs` (validation.cpp:594-) — only the parts that are
  ## exposed via single-tx submission paths (sendrawtransaction, BIP-152, p2p
  ## relay).  Defaults preserve historical nimrod behaviour.
  AtmpArgs* = object
    testAccept*: bool              ## Core ATMPArgs::m_test_accept — run all
                                   ## checks but do NOT add to the mempool.
    bypassLimits*: bool            ## Core ATMPArgs::m_bypass_limits — used for
                                   ## reorg replay; skip min-fee + TRUC limits.
    allowReplacement*: bool        ## Core ATMPArgs::m_allow_replacement —
                                   ## controls bip125-replacement-disallowed.
    allowSiblingEviction*: bool    ## Core ATMPArgs::m_allow_sibling_eviction —
                                   ## TRUC sibling eviction (single-tx only).
    packageFeerates*: bool         ## Core ATMPArgs::m_package_feerates — skip
                                   ## per-tx min-relay check (package will).
    packageSubmission*: bool       ## Core ATMPArgs::m_package_submission — a
                                   ## package member: do not LimitMempoolSize
                                   ## per tx, acceptPackage does it once.
    clientMaxFeeRateSatKvB*: float64
                                   ## Core ATMPArgs::m_client_maxfeerate —
                                   ## reject if effective feerate exceeds this
                                   ## (sat/kvB).  <= 0 means "unset".

  AtmpAcceptInfo* = object
    ## Returned for test_accept / package paths so callers can introspect the
    ## same fields Core exposes via MempoolAcceptResult.
    txid*: TxId
    wtxid*: TxId
    vsize*: int
    baseFee*: Satoshi
    modifiedFee*: Satoshi
    replaced*: HashSet[TxId]       ## conflicts evicted by this submission
    sigopVsize*: int               ## Core ws.m_vsize: GetVirtualTransactionSize
                                   ## with the sigop adjustment (-bytespersigop),
                                   ## the vsize Core reports for package members

  Mempool* = ref object
    entries*: Table[TxId, MempoolEntry]
    byWtxid*: Table[TxId, TxId]      ## wtxid -> txid index (BIP141 same-txid-different-witness check)
    spentBy*: Table[OutPoint, TxId]  ## Maps spent outpoint -> spending txid for O(1) double-spend detection
    maxSize*: int           ## Maximum mempool size in bytes (default 300MB)
    currentSize*: int       ## Core CTxMemPool::DynamicMemoryUsage for the pool's entries
                            ## (see memusage.nim); what getmempoolinfo calls `usage`
                            ## and what -maxmempool is compared against.
    totalVsize*: int        ## Core GetTotalTxSize: sum of entry vsizes (`bytes`)
    randCap*: int           ## modelled capacity of Core's txns_randomized vector
    unbroadcast*: HashSet[TxId]  ## Core m_unbroadcast_txids: txs submitted locally (sendrawtransaction,
                                 ## submitpackage, wallet sends) that no peer has fetched yet. Cleared
                                 ## when a peer getdata is served or the tx leaves the pool.
    minFeeRate*: float64    ## Minimum fee rate to accept (sat/vbyte)
    chainState*: ChainState
    params*: ConsensusParams
    fullRbf*: bool          ## If true, any mempool tx is replaceable regardless of signaling (mempoolfullrbf=1)
    ## Package limits
    ancestorLimit*: int     ## Max ancestor count including self (default 25)
    descendantLimit*: int   ## Max descendant count including self (default 25)
    ancestorSizeLimit*: int ## Max total ancestor vsize in vbytes (default 101,000)
    descendantSizeLimit*: int ## Max total descendant vsize in vbytes (default 101,000)
    ## Cluster limits (Bitcoin Core cluster mempool, policy/policy.h:72-74)
    clusterLimit*: int      ## Max transactions per cluster (default 64)
    clusterSizeLimit*: int  ## Max total cluster vsize in vbytes (default 101,000)
    ## Rolling minimum fee rate (txmempool.cpp:829-859)
    ## Tracks the highest fee rate of evicted chunks so that new txs pay at least
    ## as much as what was evicted.  Decays exponentially after a block is mined.
    rollingMinimumFeeRate*: float64   ## sat/kvB; 0 = no floor; Core: rollingMinimumFeeRate
    blockSinceLastRollingFeeBump*: bool  ## true after block, enables decay; Core: blockSinceLastRollingFeeBump
    lastRollingFeeUpdate*: int64      ## Unix seconds of last decay step; Core: lastRollingFeeUpdate
    incrementalRelayFeeRate*: float64 ## sat/kvB incremental relay fee; Core: m_opts.incremental_relay_feerate
    ## Mempool expiry
    expiryHours*: int       ## Transactions older than this are expired (default 336h = 14 days)
    ## Fee estimator (optional; wired by the node after newFeeEstimator).
    ## When non-nil, acceptTransactionWithArgs calls trackTransaction on success
    ## and removeTransaction calls feeEstimator.removeTransaction on eviction.
    feeEstimator*: FeeEstimator
    ## PrioritiseTransaction fee deltas, keyed by txid (Core's mapDeltas,
    ## txmempool.h:299).  Value is a SIGNED satoshi delta added to the base
    ## modular fee for block-selection purposes.  Entries persist even when the
    ## tx is not (yet / any longer) in the mempool — Core keeps the delta so it
    ## applies if the tx re-enters via ApplyDelta in PreChecks.  An entry whose
    ## net delta returns to 0 is erased.  Survives restart via mempool.dat.
    feeDeltas*: Table[TxId, int64]
    ## Core DisconnectedBlockTransactions (kernel/disconnected_transactions.h):
    ## non-coinbase txs of blocks disconnected from the active chain and not
    ## yet re-confirmed, EARLIEST-CONFIRMED FIRST (the order
    ## MaybeUpdateMempoolForReorg re-accepts them in). Filled by the chainstate
    ## disconnect hook, pruned by removeForBlock, drained by
    ## maybeUpdateMempoolForReorg.
    disconnectPool*: seq[Transaction]
    disconnectPoolBytes*: int
    ## Verifier context for the reorg re-accept (the hooks run on whichever
    ## thread holds the chain lock, so the pool owns its own context).
    reorgCrypto: CryptoEngine
    reorgCryptoReady: bool
    ## Next MempoolEntry.graphIndex. Core's TxGraph appends every new entry to
    ## m_entries (txgraph.cpp AddTransaction), so its GraphIndex follows
    ## insertion order until removals are compacted away.
    nextGraphIndex: uint64
    ## Core CTxMemPool::m_sequence_number (starts at 1): stamped on every new
    ## entry and copied into a peer's lastInvSequence whenever we send that
    ## peer a tx inv, so getdata can tell "in the pool before the last inv to
    ## you" from "added since" (Core FindTxForGetData / info_for_relay).
    sequenceNumber: uint64

const
  ## Core MAX_DISCONNECTED_TX_POOL_BYTES (kernel/disconnected_transactions.h).
  MaxDisconnectedTxPoolBytes* = 20_000_000
  DefaultMaxMempoolSize* = 300_000_000  ## 300 MB
  DefaultMinFeeRate* = 0.1              ## 0.1 sat/vB = 100 sat/kvB minimum
                                        ## (Core DEFAULT_MIN_RELAY_TX_FEE = 100
                                        ## sat/kvB, policy/policy.h:70). This is
                                        ## the real admission floor (Mempool.minFeeRate,
                                        ## sat/vB) consumed at CheckFeeRate (~1238).
                                        ## Was 1.0 sat/vB = 1000 sat/kvB (10x Core).
  MaxStandardTxWeight* = 400_000        ## 400K weight units max per tx

  ## Rolling fee constants (Bitcoin Core txmempool.h:212, txmempool.cpp:829-859)
  RollingFeeHalflife* = 60 * 60 * 12   ## 12-hour halflife in seconds (Core: ROLLING_FEE_HALFLIFE)
  DefaultIncrementalRelayFeeSatKvB* = 100.0  ## 100 sat/kvB (Core: DEFAULT_INCREMENTAL_RELAY_FEE, policy/policy.h:48)
  DefaultMempoolExpiryHours* = 336      ## 14 days (Core: DEFAULT_MEMPOOL_EXPIRY_HOURS, kernel/mempool_options.h:23)

  ## Package limits (Bitcoin Core defaults)
  DefaultAncestorLimit* = 25            ## Max ancestors including self (policy/policy.h:76)
  DefaultDescendantLimit* = 25          ## Max descendants including self (policy/policy.h:78)
  DefaultAncestorSizeLimitKvB* = 101    ## Max total ancestor vsize in kvB
  DefaultDescendantSizeLimitKvB* = 101  ## Max total descendant vsize in kvB
  DefaultAncestorSizeLimit* = DefaultAncestorSizeLimitKvB * 1000  ## 101,000 vbytes
  DefaultDescendantSizeLimit* = DefaultDescendantSizeLimitKvB * 1000  ## 101,000 vbytes

  ## Cluster limits (Bitcoin Core cluster mempool, policy/policy.h:72-74)
  DefaultClusterLimit* = 64             ## Max transactions per cluster (DEFAULT_CLUSTER_LIMIT)
  DefaultClusterSizeLimitKvB* = 101     ## Max total cluster vsize in kvB (DEFAULT_CLUSTER_SIZE_LIMIT_KVB)
  DefaultClusterSizeLimit* = DefaultClusterSizeLimitKvB * 1000  ## 101,000 vbytes
  ## The bound actually ENFORCED, in weight units.  Core keeps the limit in
  ## vbytes (MemPoolLimits::cluster_size_vbytes, kernel/mempool_limits.h:22 —
  ## and that is also what getmempoolinfo's `limitclustersize` reports) but
  ## multiplies by WITNESS_SCALE_FACTOR when handing it to TxGraph
  ## (txmempool.cpp:181), so every cluster comparison happens in WEIGHT.
  DefaultClusterSizeLimitWeight* = DefaultClusterSizeLimit * WitnessScaleFactor  ## 404,000 WU

  ## Extra descendant allowance for CPFP packages (policy/policy.h:90):
  ## a tx with exactly 1 in-mempool ancestor is accepted even if it would
  ## push the ancestor's descendant vsize above the normal limit, as long
  ## as the tx's own vsize <= EXTRA_DESCENDANT_TX_SIZE_LIMIT.  This lets
  ## small CPFP fee-bumpers get in even when the parent is at the boundary.
  ExtraDescendantTxSizeLimit* = 10_000  ## 10 kvB (EXTRA_DESCENDANT_TX_SIZE_LIMIT)

  ## RBF constants (Bitcoin Core: util/rbf.h, policy/rbf.h)
  MaxBip125RbfSequence* = 0xfffffffd'u32  ## nSequence threshold: any input <= this signals opt-in RBF
  MaxReplacementCandidates* = 100         ## Max transactions (conflicts + descendants) evicted per RBF
  DefaultIncrementalRelayFee* = 0.1       ## Incremental relay fee in sat/vbyte
                                          ## (100 sat/kvB ÷ 1000 = 0.1 sat/vB).
                                          ## Matches Core's DEFAULT_INCREMENTAL_RELAY_FEE
                                          ## (policy/policy.h:48 = 100 sat/kvB).
                                          ## FIX-69: was 1.0 sat/vB (10x Core). See W120 BUG-1.

  ## TRUC (v3) policy constants (BIP-431)
  TrucVersion* = 3'i32                  ## Transaction version for TRUC policy
  TrucAncestorLimit* = 2                ## Max ancestors including self (parent + self)
  TrucDescendantLimit* = 2              ## Max descendants including self (self + child)
  TrucMaxVsize* = 10_000                ## Max vsize for any v3 tx (10 kvB)
  TrucMaxWeight* = TrucMaxVsize * 4     ## Max weight for any v3 tx (40k WU)
  TrucChildMaxVsize* = 1_000            ## Max vsize for v3 child of unconfirmed v3 parent
  TrucChildMaxWeight* = TrucChildMaxVsize * 4  ## Max weight for v3 child (4k WU)

  ## Ephemeral dust policy constants
  MaxDustOutputsPerTx* = 1              ## Maximum number of ephemeral dust outputs allowed
  DustRelayTxFee* = 3000                ## Dust relay fee in sat/kvB (3 sat/vbyte)

# Result type for mempool operations
type
  MempoolResult*[T] = object
    case isOk*: bool
    of true:
      value*: T
    of false:
      error*: string
      missingInputs*: bool  ## Core TxValidationResult::TX_MISSING_INPUTS:
                            ## a prevout is in neither the UTXO set nor the
                            ## mempool. The P2P layer routes exactly these
                            ## to the orphan pool (Core MempoolRejectedTx,
                            ## node/txdownloadman_impl.cpp:361) — a typed
                            ## flag, so a reworded reason string can never
                            ## again silently turn orphans into rejects.

proc ok*[T](val: T): MempoolResult[T] =
  MempoolResult[T](isOk: true, value: val)

proc err*(T: typedesc, msg: string): MempoolResult[T] =
  MempoolResult[T](isOk: false, error: msg)

const MissingInputsToken* = "bad-txns-inputs-missingorspent"

proc errMissingInputs*(T: typedesc, detail: string): MempoolResult[T] =
  ## TX_MISSING_INPUTS rejection: Core's reason token plus the typed flag.
  MempoolResult[T](isOk: false, missingInputs: true,
                   error: MissingInputsToken & ": " & detail)

proc defaultAtmpArgs*(): AtmpArgs =
  ## Default ATMP args mirroring Bitcoin Core's normal sendrawtransaction path:
  ## replacement allowed, no sibling eviction (only single tx context), no
  ## bypass_limits, no test_accept, no client_maxfeerate.
  AtmpArgs(
    testAccept: false,
    bypassLimits: false,
    allowReplacement: true,
    allowSiblingEviction: true,
    packageFeerates: false,
    packageSubmission: false,
    clientMaxFeeRateSatKvB: 0.0,
  )

# Forward declarations
proc signalsOptInRBF*(tx: Transaction): bool
proc isRbfOptIn*(mp: Mempool, tx: Transaction): bool
proc evictLowestFee*(mp: Mempool)
proc calculateDescendants*(mp: Mempool, txid: TxId): HashSet[TxId]
proc calculateAncestors*(mp: Mempool, tx: Transaction): HashSet[TxId]
proc trackPackageRemoved*(mp: Mempool, removedFeeRateSatKvB: float64)
proc getMinFee*(mp: Mempool): float64
proc findConflicts*(mp: Mempool, tx: Transaction): HashSet[TxId]
proc getAllConflictsWithDescendants*(mp: Mempool, conflicts: HashSet[TxId]): HashSet[TxId]
proc calculateConflictFees*(mp: Mempool, allConflicts: HashSet[TxId]): (Satoshi, int)
proc coreFormatMoney*(sats: int64): string
proc checkRbfRules*(mp: Mempool, tx: Transaction, txFee: Satoshi, txVsize: int,
                    conflicts: HashSet[TxId], incrementalRelayFee: float64 = DefaultIncrementalRelayFee): MempoolResult[HashSet[TxId]]
proc removeConflicts*(mp: Mempool, conflicts: HashSet[TxId])
proc removeTransaction*(mp: Mempool, txid: TxId, evictEphemeral: bool = true)
proc attachToChainState*(mp: Mempool) {.gcsafe, raises: [].}
proc expire*(mp: Mempool, maxAgeOverride: int = -1)
proc trimToSize*(mp: Mempool)
proc limitMempoolSize*(mp: Mempool)
proc clusterTermOf(mp: Mempool, seed: TxId): int

# Constructor
proc newMempool*(chainState: ChainState, params: ConsensusParams,
                 maxSize: int = DefaultMaxMempoolSize,
                 minFeeRate: float64 = DefaultMinFeeRate,
                 fullRbf: bool = false,
                 ancestorLimit: int = DefaultAncestorLimit,
                 descendantLimit: int = DefaultDescendantLimit,
                 ancestorSizeLimit: int = DefaultAncestorSizeLimit,
                 descendantSizeLimit: int = DefaultDescendantSizeLimit,
                 clusterLimit: int = DefaultClusterLimit,
                 clusterSizeLimit: int = DefaultClusterSizeLimit,
                 incrementalRelayFeeRate: float64 = DefaultIncrementalRelayFeeSatKvB,
                 expiryHours: int = DefaultMempoolExpiryHours): Mempool =
  result = Mempool(
    entries: initTable[TxId, MempoolEntry](),
    byWtxid: initTable[TxId, TxId](),
    spentBy: initTable[OutPoint, TxId](),
    maxSize: maxSize,
    currentSize: 0,
    totalVsize: 0,
    randCap: 0,
    unbroadcast: initHashSet[TxId](),
    minFeeRate: minFeeRate,
    chainState: chainState,
    params: params,
    fullRbf: fullRbf,
    ancestorLimit: ancestorLimit,
    descendantLimit: descendantLimit,
    ancestorSizeLimit: ancestorSizeLimit,
    descendantSizeLimit: descendantSizeLimit,
    clusterLimit: clusterLimit,
    clusterSizeLimit: clusterSizeLimit,
    rollingMinimumFeeRate: 0.0,
    blockSinceLastRollingFeeBump: false,
    lastRollingFeeUpdate: mempoolUnixTime(),
    incrementalRelayFeeRate: incrementalRelayFeeRate,
    expiryHours: expiryHours,
    feeDeltas: initTable[TxId, int64](),
    sequenceNumber: 1
  )
  # Keep the pool consistent with the chain from inside every connect /
  # disconnect / reorg (Core ConnectTip / DisconnectTip /
  # MaybeUpdateMempoolForReorg under cs_main).
  result.attachToChainState()

# Basic accessors
proc size*(mp: Mempool): int =
  mp.currentSize

proc dynamicMemoryUsage*(mp: Mempool): int =
  ## Core CTxMemPool::DynamicMemoryUsage: entries + the prioritisetransaction map.
  mp.currentSize + MapDeltasNode * mp.feeDeltas.len

proc totalTxSize*(mp: Mempool): int =
  ## Core CTxMemPool::GetTotalTxSize: the sum of entry virtual sizes.
  mp.totalVsize

proc count*(mp: Mempool): int =
  mp.entries.len

proc contains*(mp: Mempool, txid: TxId): bool =
  txid in mp.entries

proc get*(mp: Mempool, txid: TxId): Option[MempoolEntry] =
  if txid in mp.entries:
    some(mp.entries[txid])
  else:
    none(MempoolEntry)

proc getSequence*(mp: Mempool): uint64 =
  ## Core CTxMemPool::GetSequence: the sequence number the next entry gets.
  ## Every entry already in the pool has a smaller one.
  mp.sequenceNumber

proc infoForRelay*(mp: Mempool, txid: TxId,
                   lastInvSequence: uint64): Option[MempoolEntry] =
  ## Core CTxMemPool::info_for_relay (txmempool.h:529): the entry only if it
  ## entered the pool before the last tx inv sent to the requesting peer
  ## (entry_sequence < last_sequence).  A tx added after that inv was never
  ## announced to the peer and is not served to it.
  if txid in mp.entries and mp.entries[txid].entrySequence < lastInvSequence:
    some(mp.entries[txid])
  else:
    none(MempoolEntry)

proc containsWtxid*(mp: Mempool, wtxid: TxId): bool =
  ## BIP-339: is a transaction with this wtxid in the mempool?
  ## For non-segwit txs wtxid == txid, so `byWtxid` covers both namespaces.
  wtxid in mp.byWtxid

proc getByWtxid*(mp: Mempool, wtxid: TxId): Option[MempoolEntry] =
  ## Look up a mempool entry by its wtxid (BIP-339 MSG_WTX serving path).
  ## A peer that announced a tx to us via `invWtx` requests it back with a
  ## `getdata(MSG_WTX)` carrying the WTXID; we must resolve it through the
  ## `byWtxid` index rather than the txid-keyed `entries` table.
  let txidOpt = mp.byWtxid.getOrDefault(wtxid, TxId(default(array[32, byte])))
  if wtxid in mp.byWtxid and txidOpt in mp.entries:
    some(mp.entries[txidOpt])
  else:
    none(MempoolEntry)

proc infoForRelayByWtxid*(mp: Mempool, wtxid: TxId,
                          lastInvSequence: uint64): Option[MempoolEntry] =
  ## infoForRelay for a MSG_WTX getdata: resolve the wtxid, then apply the
  ## same entered-before-the-last-inv gate.
  let e = mp.getByWtxid(wtxid)
  if e.isSome and e.get().entrySequence < lastInvSequence: e
  else: none(MempoolEntry)

proc getTransaction*(mp: Mempool, txid: TxId): Option[Transaction] =
  if txid in mp.entries:
    some(mp.entries[txid].tx)
  else:
    none(Transaction)

# ============================================================================
# PrioritiseTransaction — fee-delta map (Core txmempool.cpp PrioritiseTransaction
# / ApplyDelta / GetModifiedFee / GetPrioritisedTransactions).
# ============================================================================

type
  PrioritisedDeltaInfo* = object
    ## One row of GetPrioritisedTransactions.  Mirrors Core's
    ## CTxMemPool::delta_info (txmempool.h:351).
    txid*: TxId
    delta*: int64               ## The stored fee delta (always present).
    inMempool*: bool            ## Whether the tx is currently in the mempool.
    modifiedFee*: int64         ## base + delta; valid ONLY when inMempool.

proc getFeeDelta*(mp: Mempool, txid: TxId): int64 =
  ## The accumulated PrioritiseTransaction delta for `txid`, or 0 if none.
  ## Core: CTxMemPool::ApplyDelta (txmempool.cpp:657) — adds the stored delta
  ## (defaulting to nothing) onto a running fee value.
  mp.feeDeltas.getOrDefault(txid, 0'i64)

proc getModifiedFee*(mp: Mempool, txid: TxId): int64 =
  ## Core's CTxMemPoolEntry::GetModifiedFee = base fee + nFeeDelta.
  ## Returns base+delta when the tx is in the mempool; otherwise just the
  ## stored delta (a not-in-mempool prioritised tx has no base fee to add).
  let delta = mp.getFeeDelta(txid)
  if txid in mp.entries:
    int64(mp.entries[txid].fee) + delta
  else:
    delta

proc prioritiseTransaction*(mp: Mempool, txid: TxId, feeDelta: int64) =
  ## Stack `feeDelta` (signed satoshis) onto any existing delta for `txid`.
  ## Mirrors Core's CTxMemPool::PrioritiseTransaction (txmempool.cpp:630):
  ##   - calls accumulate additively onto the stored value;
  ##   - if the net delta returns to 0 the entry is ERASED from the map;
  ##   - the delta is recorded whether or not the tx is in the mempool, so it
  ##     applies via ApplyDelta if/when the tx (re-)enters.
  ## The per-entry effect on block selection comes from getModifiedFee, which
  ## reads the live map — so there is no separate cached field to update.
  let newDelta = mp.feeDeltas.getOrDefault(txid, 0'i64) + feeDelta
  # A modified fee can merge or split chunks, which moves the usage estimate.
  let termBefore = if txid in mp.entries: mp.clusterTermOf(txid) else: 0
  if newDelta == 0:
    mp.feeDeltas.del(txid)
  else:
    mp.feeDeltas[txid] = newDelta
  if txid in mp.entries:
    mp.currentSize += mp.clusterTermOf(txid) - termBefore

proc getPrioritisedTransactions*(mp: Mempool): seq[PrioritisedDeltaInfo] =
  ## Core's CTxMemPool::GetPrioritisedTransactions (txmempool.cpp:673): one row
  ## per mapDeltas entry, carrying the delta, in-mempool flag, and (when in the
  ## mempool) the modified fee.
  result = @[]
  for txid, delta in mp.feeDeltas:
    let inMempool = txid in mp.entries
    var modFee = 0'i64
    if inMempool:
      modFee = int64(mp.entries[txid].fee) + delta
    result.add(PrioritisedDeltaInfo(
      txid: txid, delta: delta, inMempool: inMempool, modifiedFee: modFee))

# Check if an outpoint is spent by a mempool transaction
proc isSpent*(mp: Mempool, outpoint: OutPoint): bool =
  outpoint in mp.spentBy

proc getSpender*(mp: Mempool, outpoint: OutPoint): Option[TxId] =
  if outpoint in mp.spentBy:
    some(mp.spentBy[outpoint])
  else:
    none(TxId)

# ============================================================================
# TRUC (v3) Policy - Topologically Restricted Until Confirmation
# ============================================================================

proc isTruc*(tx: Transaction): bool =
  ## Check if transaction has v3 version (TRUC policy)
  tx.version == TrucVersion

proc isTruc*(entry: MempoolEntry): bool =
  ## Check if mempool entry is a TRUC transaction
  entry.tx.version == TrucVersion

type
  TrucCheckResult* = object
    ## Result of TRUC policy checks
    case isOk*: bool
    of true:
      siblingToEvict*: Option[TxId]  ## If set, this sibling can be evicted via sibling eviction
    of false:
      error*: string

proc trucOk*(siblingToEvict: Option[TxId] = none(TxId)): TrucCheckResult =
  TrucCheckResult(isOk: true, siblingToEvict: siblingToEvict)

proc trucErr*(msg: string): TrucCheckResult =
  TrucCheckResult(isOk: false, error: msg)

proc getMempoolParents*(mp: Mempool, tx: Transaction): seq[TxId] =
  ## Get list of mempool parent txids for a transaction
  for input in tx.inputs:
    if input.prevOut.txid in mp.entries:
      if input.prevOut.txid notin result:
        result.add(input.prevOut.txid)

proc getDirectChildren*(mp: Mempool, txid: TxId): seq[TxId] =
  ## Get transactions that directly spend outputs from this transaction
  for entryTxid, entry in mp.entries:
    for input in entry.tx.inputs:
      if input.prevOut.txid == txid:
        if entryTxid notin result:
          result.add(entryTxid)
        break

proc checkSingleTrucRules*(mp: Mempool, tx: Transaction, weight: int,
                           conflicts: HashSet[TxId]): TrucCheckResult =
  ## Check TRUC policy rules for a single transaction
  ## Returns TrucCheckResult with potential sibling eviction info
  ##
  ## Rules:
  ## 1. v3 tx cannot exceed TrucMaxVsize (10,000 vbytes)
  ## 2. v3 tx can have at most 1 unconfirmed parent
  ## 3. v3 child (with unconfirmed parent) cannot exceed TrucChildMaxVsize (1,000 vbytes)
  ## 4. v3 parent can have at most 1 unconfirmed child
  ## 5. v3 cannot spend from non-v3 unconfirmed; non-v3 cannot spend from v3 unconfirmed
  ## 6. v3 child can evict existing v3 sibling (sibling eviction)

  let vsize = (weight + 3) div 4
  let txIsTruc = tx.isTruc

  # Get mempool parents
  let mempoolParents = mp.getMempoolParents(tx)

  # Check version inheritance rules
  for parentTxid in mempoolParents:
    let parentEntry = mp.entries[parentTxid]
    let parentIsTruc = parentEntry.isTruc

    if txIsTruc and not parentIsTruc:
      # v3 tx cannot spend from non-v3 unconfirmed output
      return trucErr("version=3 tx " & $tx.txid() & " cannot spend from non-version=3 tx " & $parentTxid)

    if not txIsTruc and parentIsTruc:
      # non-v3 tx cannot spend from v3 unconfirmed output
      return trucErr("non-version=3 tx " & $tx.txid() & " cannot spend from version=3 tx " & $parentTxid)

  # Remaining rules only apply to v3 transactions
  if not txIsTruc:
    return trucOk()

  # Rule 1: v3 tx size limit
  if vsize > TrucMaxVsize:
    return trucErr("version=3 tx " & $tx.txid() & " is too big: " & $vsize & " > " & $TrucMaxVsize & " virtual bytes")

  # Rule 2: v3 tx can have at most 1 unconfirmed ancestor (the parent)
  if mempoolParents.len > 1:
    return trucErr("tx " & $tx.txid() & " would have too many ancestors")

  # If there's a mempool parent, check additional rules
  if mempoolParents.len == 1:
    let parentTxid = mempoolParents[0]
    let parentEntry = mp.entries[parentTxid]

    # Check that parent doesn't already have ancestors (would make us exceed limit)
    let parentAncestors = mp.calculateAncestors(parentEntry.tx)
    if parentAncestors.len + mempoolParents.len + 1 > TrucAncestorLimit:
      return trucErr("tx " & $tx.txid() & " would have too many ancestors")

    # Rule 3: v3 child size limit
    if vsize > TrucChildMaxVsize:
      return trucErr("version=3 child tx " & $tx.txid() & " is too big: " & $vsize & " > " & $TrucChildMaxVsize & " virtual bytes")

    # Rule 4: Check if parent already has a child (descendant limit)
    let parentChildren = mp.getDirectChildren(parentTxid)
    if parentChildren.len > 0:
      # Parent already has child(ren) - check for sibling eviction
      # Sibling eviction: if the existing sibling is in conflicts, we can evict it
      var canEvict = false
      var siblingToEvict: TxId

      for siblingTxid in parentChildren:
        if siblingTxid in conflicts:
          # Sibling is being RBF-replaced: child_will_be_replaced = true.
          # Core skips the descendant limit check in this case.
          # Reference: Core truc_policy.cpp lines 240-243
          canEvict = true
          siblingToEvict = siblingTxid
          break

      if not canEvict:
        # Descendant limit would be exceeded and no RBF replacement is in flight.
        # Reference: Core truc_policy.cpp lines 248-258:
        # consider_sibling_eviction requires:
        #   - parent has exactly 2 descendants (parent + exactly 1 child), AND
        #   - that child has exactly 2 ancestors (child + parent, i.e. ancestorCount == 2)
        # ancestorCount in MempoolEntry includes self, so == 2 means parent is its only ancestor.
        if parentChildren.len == 1:
          let existingSibling = parentChildren[0]
          let siblingEntry = mp.entries[existingSibling]
          # Core: GetAncestorCount(sibling) == 2 (exactly parent + self)
          if siblingEntry.ancestorCount == TrucAncestorLimit:
            # Sibling can be evicted via sibling eviction rule
            return trucOk(some(existingSibling))

        return trucErr("tx " & $tx.txid() & " would exceed descendant count limit")

  trucOk()

proc checkTrucSiblingEviction*(mp: Mempool, tx: Transaction, txFee: Satoshi,
                                siblingTxid: TxId): MempoolResult[void] =
  ## Check if v3 sibling eviction is valid
  ## Sibling eviction allows a v3 child to replace an existing v3 child of the same parent
  ## without requiring higher fee rate (only requires paying for its own bandwidth)

  if siblingTxid notin mp.entries:
    return MempoolResult[void](isOk: true)

  let siblingEntry = mp.entries[siblingTxid]

  # New tx must pay at least as much absolute fee as sibling
  # (this is relaxed from normal RBF - doesn't need higher rate)
  if txFee < siblingEntry.fee:
    return err(void, "sibling eviction: insufficient fee (" & $int64(txFee) &
               " < " & $int64(siblingEntry.fee) & " sats)")

  # New tx must pay for its own relay (incremental relay fee * its vsize)
  # This is always checked in acceptTransaction so we don't need to duplicate

  MempoolResult[void](isOk: true)

# ============================================================================
# Ephemeral Anchor Policy
# ============================================================================
# Ephemeral dust outputs (0-value or below dust threshold) are allowed only if:
# 1. The transaction has 0-fee (no incentive to mine standalone)
# 2. All ephemeral dust outputs are spent by a child transaction in the same package
# 3. If the child is evicted, the parent with ephemeral dust must also be evicted

proc getDustThreshold*(output: TxOut): Satoshi =
  ## Calculate the dust threshold (in satoshis) for an output, faithful to
  ## Bitcoin Core's `GetDustThreshold` (policy/policy.cpp:27-63) at the default
  ## dustRelayFee = 3000 sat/kvB. NON-CONSENSUS — this is mempool RELAY policy
  ## (IsStandardTx / GetDust), never block or tx validation.
  ##
  ##   nSize = GetSerializeSize(txout) + spending_cost
  ##         = (8 + CompactSize(scriptlen) + scriptlen) + spending_cost
  ## where the spending cost is a fixed estimate of the CTxIn needed to spend it:
  ##   * witness program: 32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4 = 67
  ##   * non-witness:     32 + 4 + 1 + 107 + 4                          = 148
  ## threshold = dustRelayFee.GetFee(nSize) = CeilDiv(nSize * fee, 1000).
  ##
  ## Core thresholds at 3000 sat/kvB: P2PKH 546, P2SH 540, P2WPKH 294,
  ## P2WSH 330, P2TR 330.
  ##
  ## The witness branch is Core's `IsWitnessProgram` test (uniform across ALL
  ## witness versions: P2WPKH/P2WSH/P2TR/unknown all take the segwit-discounted
  ## 67). The previous hand-rolled witness check only matched version bytes
  ## 0x00..0x10, so P2TR (version opcode OP_1 = 0x51) fell through to the legacy
  ## 148-byte cost and over-rejected P2TR dust (573 vs Core 330). It also dropped
  ## the CompactSize prefix on the serialized-output term for large scripts.

  # Unspendable scripts (OP_RETURN / oversized) can never be dust — Core
  # `txout.scriptPubKey.IsUnspendable()` => return 0.
  if isUnspendable(output.scriptPubKey):
    return Satoshi(0)

  let scriptLen = output.scriptPubKey.len
  let scriptLenPrefix =
    if scriptLen < 0xfd: 1
    elif scriptLen <= 0xffff: 3
    else: 5
  # GetSerializeSize(txout) = nValue(8) + CompactSize(scriptlen) + scriptlen
  let txoutSerSize = 8 + scriptLenPrefix + scriptLen

  let (isWit, _, _) = interpreter.isWitnessProgram(output.scriptPubKey)
  let spendingCost = if isWit:
    # 75% segwit discount applied to the 107-byte script estimate.
    32 + 4 + 1 + (107 div int(WitnessScaleFactor)) + 4
  else:
    32 + 4 + 1 + 107 + 4

  let nSize = txoutSerSize + spendingCost
  # dustRelayFee is sat/kvB; Core CFeeRate::GetFee rounds UP (CeilDiv).
  Satoshi((nSize * DustRelayTxFee + 999) div 1000)

proc isDust*(output: TxOut): bool =
  ## Check if an output is dust (value below dust threshold)
  int64(output.value) < int64(getDustThreshold(output))

proc isEphemeralDust*(output: TxOut): bool =
  ## Check if an output is ephemeral dust (0-value dust output)
  ## Ephemeral dust is specifically 0-value outputs that are meant to be
  ## immediately spent by a child transaction (for fee bumping via CPFP).
  ##
  ## Core-parity: ephemeral dust is the GetDust() set, i.e. IsDust()-positive
  ## outputs (policy/ephemeral_policy.cpp PreCheckEphemeralTx + CheckEphemeralSpends
  ## both key off GetDust). IsDust() returns false for UNSPENDABLE scripts
  ## (GetDustThreshold returns 0 when scriptPubKey.IsUnspendable()), so a
  ## 0-value OP_RETURN is NEVER ephemeral dust. Without this exemption nimrod
  ## over-rejected any standalone tx carrying a 0-value OP_RETURN output (a
  ## standard, default-Core-accepted pattern) via the standalone-ephemeral
  ## guard — a relay-policy divergence from Core.
  int64(output.value) == 0 and not isUnspendable(output.scriptPubKey)

proc hasEphemeralDust*(tx: Transaction): bool =
  ## Check if transaction has any 0-value (ephemeral dust) outputs
  for output in tx.outputs:
    if isEphemeralDust(output):
      return true
  false

proc getEphemeralDustOutputs*(tx: Transaction): seq[uint32] =
  ## Get indices of all ephemeral dust outputs in a transaction
  for i, output in tx.outputs:
    if isEphemeralDust(output):
      result.add(uint32(i))

proc getDustOutputs*(tx: Transaction): seq[uint32] =
  ## Get indices of all dust outputs (including ephemeral dust)
  for i, output in tx.outputs:
    if isDust(output):
      result.add(uint32(i))

proc preCheckEphemeralTx*(tx: Transaction, baseFee: Satoshi, modFee: Satoshi = Satoshi(0)): MempoolResult[void] =
  ## Pre-check ephemeral dust policy for a single transaction
  ## If a tx has dust outputs, it must have 0-fee to prevent incentive for mining standalone
  ##
  ## Returns ok if:
  ## - Transaction has no dust outputs, OR
  ## - Transaction has dust but fee is 0
  ##
  ## Returns error if transaction has dust AND non-zero fee

  let dustOutputs = getDustOutputs(tx)
  if dustOutputs.len == 0:
    return MempoolResult[void](isOk: true)

  # If tx has dust, it must have 0-fee
  if int64(baseFee) != 0 or int64(modFee) != 0:
    return err(void, "tx with dust output must be 0-fee")

  MempoolResult[void](isOk: true)

proc checkEphemeralSpends*(txns: seq[Transaction],
                            mempoolGet: proc(txid: TxId): Option[Transaction]): MempoolResult[void] =
  ## Check that all ephemeral dust from parents is spent by children in the package
  ##
  ## For each transaction in the package:
  ## 1. Find all its parents (either in package or in mempool)
  ## 2. Collect all dust outputs from those parents
  ## 3. Verify that the child spends ALL of them
  ##
  ## Returns ok if all ephemeral dust is properly spent
  ## Returns error if any ephemeral dust output is not spent

  if txns.len == 0:
    return MempoolResult[void](isOk: true)

  # Build map of txid -> transaction for in-package lookups
  var packageTxMap = initTable[TxId, Transaction]()
  for tx in txns:
    packageTxMap[tx.txid()] = tx

  for tx in txns:
    var processedParents = initHashSet[TxId]()
    var unspentParentDust = initHashSet[OutPoint]()

    # Collect all parent dust outputs
    for input in tx.inputs:
      let parentTxid = input.prevOut.txid

      # Skip already processed parents
      if parentTxid in processedParents:
        continue

      # Look for parent in package first, then mempool
      var parentTx: Option[Transaction]
      if parentTxid in packageTxMap:
        parentTx = some(packageTxMap[parentTxid])
      else:
        parentTx = mempoolGet(parentTxid)

      if parentTx.isSome:
        let parent = parentTx.get()
        # Check for dust outputs in parent
        for outIndex in 0'u32 ..< uint32(parent.outputs.len):
          let output = parent.outputs[outIndex]
          if isDust(output):
            unspentParentDust.incl(OutPoint(txid: parentTxid, vout: outIndex))

      processedParents.incl(parentTxid)

    if unspentParentDust.len == 0:
      continue

    # Now verify all dust is spent by this child
    for input in tx.inputs:
      unspentParentDust.excl(input.prevOut)

    if unspentParentDust.len > 0:
      let txid = tx.txid()
      let wtxid = tx.wtxid()
      return err(void, "tx " & $txid & " (wtxid=" & $wtxid & ") did not spend parent's ephemeral dust")

  MempoolResult[void](isOk: true)

proc getEphemeralDustParents*(mp: Mempool, txid: TxId): seq[TxId] =
  ## Get all parent transactions that have ephemeral dust being spent by this tx
  ## Used for eviction cascade: when a child is evicted, parents with ephemeral dust must go too
  if txid notin mp.entries:
    return @[]

  let entry = mp.entries[txid]
  var parents: seq[TxId]

  for input in entry.tx.inputs:
    let parentTxid = input.prevOut.txid
    if parentTxid in mp.entries:
      let parentEntry = mp.entries[parentTxid]
      if hasEphemeralDust(parentEntry.tx):
        if parentTxid notin parents:
          parents.add(parentTxid)

  parents

proc evictEphemeralDustParents*(mp: Mempool, txid: TxId) =
  ## When a child transaction that spends ephemeral dust is removed,
  ## also remove the parent transactions that have ephemeral dust
  ## (they can't exist in mempool without their child)
  let parents = mp.getEphemeralDustParents(txid)
  for parentTxid in parents:
    # Check if this parent has any other children spending its ephemeral dust
    var hasOtherChild = false
    for otherTxid, entry in mp.entries:
      if otherTxid == txid:
        continue
      for input in entry.tx.inputs:
        if input.prevOut.txid == parentTxid:
          # Check if this input spends an ephemeral dust output
          if parentTxid in mp.entries:
            let parentEntry = mp.entries[parentTxid]
            if int(input.prevOut.vout) < parentEntry.tx.outputs.len:
              let output = parentEntry.tx.outputs[input.prevOut.vout]
              if isEphemeralDust(output):
                hasOtherChild = true
                break
      if hasOtherChild:
        break

    if not hasOtherChild:
      # No other child spends this parent's ephemeral dust, evict it
      mp.removeTransaction(parentTxid)

# Calculate transaction weight
proc calculateWeight*(tx: Transaction): int =
  let fullSize = serialize(tx, includeWitness = true).len
  let baseSize = serializeLegacy(tx).len
  # Weight = baseSize * 3 + fullSize (BIP141)
  (baseSize * 3) + fullSize

# Calculate fee from inputs - outputs
proc calculateFee(tx: Transaction, mp: Mempool): Option[Satoshi] =
  var inputValue = int64(0)

  for input in tx.inputs:
    # Check chainstate first
    let utxo = mp.chainState.getUtxo(input.prevOut)
    if utxo.isSome:
      inputValue += int64(utxo.get().output.value)
    else:
      # Check mempool for unconfirmed parent (CPFP)
      let parentEntry = mp.get(input.prevOut.txid)
      if parentEntry.isSome:
        let parentTx = parentEntry.get().tx
        if int(input.prevOut.vout) < parentTx.outputs.len:
          inputValue += int64(parentTx.outputs[input.prevOut.vout].value)
        else:
          return none(Satoshi)
      else:
        return none(Satoshi)

  var outputValue = int64(0)
  for output in tx.outputs:
    outputValue += int64(output.value)

  if inputValue >= outputValue:
    some(Satoshi(inputValue - outputValue))
  else:
    none(Satoshi)

# Calculate ancestor fee and weight for CPFP
proc calculateAncestorFeesAndWeight*(mp: Mempool, tx: Transaction,
                                     baseFee: Satoshi, baseWeight: int): (Satoshi, int) =
  var totalFee = int64(baseFee)
  var totalWeight = baseWeight
  var visited = initHashSet[TxId]()
  var toVisit: seq[TxId]

  # Collect immediate parents
  for input in tx.inputs:
    if input.prevOut.txid in mp.entries:
      toVisit.add(input.prevOut.txid)

  # BFS through ancestors
  while toVisit.len > 0:
    let parentTxid = toVisit.pop()
    if parentTxid in visited:
      continue
    visited.incl(parentTxid)

    let parentEntry = mp.entries[parentTxid]
    totalFee += int64(parentEntry.fee)
    totalWeight += parentEntry.weight

    # Add grandparents
    for input in parentEntry.tx.inputs:
      if input.prevOut.txid in mp.entries and input.prevOut.txid notin visited:
        toVisit.add(input.prevOut.txid)

  (Satoshi(totalFee), totalWeight)

# Calculate ancestor set for a transaction (BFS through parents)
proc calculateAncestors*(mp: Mempool, tx: Transaction): HashSet[TxId] =
  ## Return the set of all ancestor txids in the mempool (not including self)
  var visited = initHashSet[TxId]()
  var toVisit: seq[TxId]

  # Collect immediate parents
  for input in tx.inputs:
    if input.prevOut.txid in mp.entries:
      toVisit.add(input.prevOut.txid)

  # BFS through ancestors
  while toVisit.len > 0:
    let parentTxid = toVisit.pop()
    if parentTxid in visited:
      continue
    visited.incl(parentTxid)

    let parentEntry = mp.entries[parentTxid]
    # Add grandparents
    for input in parentEntry.tx.inputs:
      if input.prevOut.txid in mp.entries and input.prevOut.txid notin visited:
        toVisit.add(input.prevOut.txid)

  visited

# Calculate ancestor count and total vsize for a new transaction
proc calculateAncestorStats*(mp: Mempool, tx: Transaction, selfVsize: int): (int, int) =
  ## Returns (ancestor count including self, total ancestor vsize including self)
  let ancestors = mp.calculateAncestors(tx)
  var totalVsize = selfVsize
  for ancestorTxid in ancestors:
    let entry = mp.entries[ancestorTxid]
    # vsize = weight / 4 (rounded up)
    totalVsize += (entry.weight + 3) div 4

  (len(ancestors) + 1, totalVsize)  # +1 for self

# Test hook: entries examined while expanding a descendant set, by
# calculateDescendants (one per pool entry scanned) and descendantsBySpend (one
# per descendant popped).  tests/test_cffix_rbf_descendants_index.nim reads it to
# prove the RBF conflict expansion does not scale with unrelated pool entries.
# A thread-local int: no locking, nothing reads it outside tests.
var mempoolScanSteps* {.threadvar.}: int

# Calculate descendant set for a transaction (BFS through children)
proc calculateDescendants*(mp: Mempool, txid: TxId): HashSet[TxId] =
  ## Return the set of all descendant txids in the mempool (not including self)
  var visited = initHashSet[TxId]()
  var toVisit: seq[TxId]

  # Find immediate children (transactions that spend outputs of this tx)
  for otherTxid, entry in mp.entries:
    inc mempoolScanSteps
    for input in entry.tx.inputs:
      if input.prevOut.txid == txid:
        toVisit.add(otherTxid)
        break

  # BFS through descendants
  while toVisit.len > 0:
    let childTxid = toVisit.pop()
    if childTxid in visited:
      continue
    visited.incl(childTxid)

    # Add grandchildren
    for otherTxid, entry in mp.entries:
      inc mempoolScanSteps
      for input in entry.tx.inputs:
        if input.prevOut.txid == childTxid and otherTxid notin visited:
          toVisit.add(otherTxid)
          break

  visited

# Calculate descendant count and total vsize for an entry
proc calculateDescendantStats*(mp: Mempool, txid: TxId): (int, int) =
  ## Returns (descendant count including self, total descendant vsize including self)
  let entry = mp.entries[txid]
  let descendants = mp.calculateDescendants(txid)
  var totalVsize = (entry.weight + 3) div 4  # Self vsize

  for descTxid in descendants:
    let descEntry = mp.entries[descTxid]
    totalVsize += (descEntry.weight + 3) div 4

  (len(descendants) + 1, totalVsize)  # +1 for self

# ---------------------------------------------------------------------------
# Cluster accounting — Bitcoin Core v31 cluster mempool.
#
# This is mempool POLICY, not consensus.  Nothing here may affect block
# validation: a block containing a 100-tx chain is consensus-valid regardless
# of what these limits say.
#
# Core v31 replaced the ancestor/descendant count+size limits with two CLUSTER
# limits, where a "cluster" is the CONNECTED COMPONENT of the mempool spend
# graph — not an ancestor set.  In WEIGHT UNITS throughout:
#
#   per-tx contribution := max(weight, sigopCost * DefaultBytesPerSigop)
#                          (GetSigOpsAdjustedWeight, policy/policy.cpp:390-393;
#                           fed to TxGraph as FeePerWeight, txmempool.cpp:1017)
#   cluster_size        := Σ per-tx contribution   -- NO per-tx division,
#                                                     NO per-tx rounding
#   reject if cluster_size  > 404,000  (= cluster_size_vbytes 101,000 * 4,
#                                       txmempool.cpp:181)
#   reject if cluster_count > 64       (DEFAULT_CLUSTER_LIMIT, policy.h:72)
#
# Strictness is `>` on both, per txgraph.cpp:2059:
#   total_count > m_max_cluster_count || total_size > m_max_cluster_size
# so 64 tx ACCEPTS / 65 REJECTS, and 404,000 WU ACCEPTS / 404,001 REJECTS.
#
# Summing sigop-adjusted WEIGHT rather than Σ⌈wᵢ/4⌉ vbytes is deliberate:
# per-tx ceiling satisfies Σ⌈wᵢ/4⌉ >= (Σwᵢ)/4 and would therefore be
# systematically STRICTER than Core, always in the same direction.  Do not
# "simplify" this back into vbytes.
# ---------------------------------------------------------------------------

proc clusterSizeContribution*(weight: int, sigopCost: int64): int64 =
  ## One transaction's contribution to its cluster's size, in WEIGHT units.
  ## Core: GetSigOpsAdjustedWeight(GetTransactionWeight(tx), sigops_cost,
  ## nBytesPerSigOp) — policy/policy.cpp:390-393, called at txmempool.cpp:1017.
  getSigOpsAdjustedWeight(int64(weight), sigopCost, DefaultBytesPerSigop)

proc maxClusterSizeWeight*(mp: Mempool): int64 =
  ## The enforced cluster-size bound in WEIGHT units.
  ## Core txmempool.cpp:181: max_cluster_size = cluster_size_vbytes *
  ## WITNESS_SCALE_FACTOR.  `mp.clusterSizeLimit` stays denominated in vbytes
  ## to mirror MemPoolLimits::cluster_size_vbytes and getmempoolinfo's
  ## `limitclustersize` (rpc/mempool.cpp:1062), which Core reports in vbytes.
  int64(mp.clusterSizeLimit) * int64(WitnessScaleFactor)

proc clusterMembers(mp: Mempool, seed: TxId): seq[TxId] =
  ## The in-mempool connected component of `seed` (parents and children).
  if seed notin mp.entries:
    return
  var seen = initHashSet[TxId]()
  var stack = @[seed]
  while stack.len > 0:
    let cur = stack.pop()
    if cur in seen or cur notin mp.entries:
      continue
    seen.incl(cur)
    result.add(cur)
    let e = mp.entries[cur]
    for input in e.tx.inputs:
      if input.prevOut.txid in mp.entries:
        stack.add(input.prevOut.txid)
    for vout in 0 ..< e.tx.outputs.len:
      let op = OutPoint(txid: cur, vout: uint32(vout))
      if op in mp.spentBy:
        stack.add(mp.spentBy[op])

proc poolNeighbours(mp: Mempool, tx: Transaction, txid: TxId): seq[TxId] =
  ## In-pool parents and children of `tx` (which need not be in the pool yet).
  var seen = initHashSet[TxId]()
  for input in tx.inputs:
    let parent = input.prevOut.txid
    if parent in mp.entries and parent != txid and parent notin seen:
      seen.incl(parent)
      result.add(parent)
  for vout in 0 ..< tx.outputs.len:
    let op = OutPoint(txid: txid, vout: uint32(vout))
    if op in mp.spentBy:
      let child = mp.spentBy[op]
      if child in mp.entries and child != txid and child notin seen:
        seen.incl(child)
        result.add(child)

proc chunkTxsOf(mp: Mempool, members: seq[TxId]): seq[ChunkTx] =
  ## The cluster as ChunkTx (modified fee, sigop-adjusted weight, parents).
  var index = initTable[TxId, int]()
  for i, m in members:
    index[m] = i
  var txs = newSeq[ChunkTx](members.len)
  for i, m in members:
    let e = mp.entries[m]
    txs[i].fee = int64(e.fee) + mp.getFeeDelta(m)
    txs[i].size = clusterSizeContribution(e.weight, e.sigopCost)
    for input in e.tx.inputs:
      if input.prevOut.txid in index:
        txs[i].parents.add(index[input.prevOut.txid])
  txs

proc clusterTermOfMembers(mp: Mempool, members: seq[TxId]): int =
  if members.len < 2:
    return 0
  clusterTerm(mp.chunkTxsOf(members))

proc clusterTermOf(mp: Mempool, seed: TxId): int =
  ## memusage clusterTerm of the cluster containing `seed` (0 for a singleton).
  mp.clusterTermOfMembers(mp.clusterMembers(seed))

proc componentsTerm(mp: Mempool, seeds: seq[TxId]): int =
  ## Summed clusterTerm over the distinct clusters `seeds` fall in.
  var seen = initHashSet[TxId]()
  for seed in seeds:
    if seed in seen or seed notin mp.entries:
      continue
    let members = mp.clusterMembers(seed)
    for m in members:
      seen.incl(m)
    result += mp.clusterTermOfMembers(members)

proc calculateClusterStats*(mp: Mempool, tx: Transaction, weight: int,
                            sigopCost: int64 = 0,
                            countSpenders: bool = true,
                            excluded: HashSet[TxId] = initHashSet[TxId]()): (int, int64) =
  ## Returns (cluster tx count including `tx`, cluster size in WEIGHT units
  ## including `tx`) for the cluster that `tx` would join.
  ##
  ## The cluster is the connected component of `tx` in the UNDIRECTED mempool
  ## spend graph: parents, children, and anything reachable through them.
  ## Walking ancestors only would UNDER-count — two children of a shared
  ## parent live in the same cluster although neither is an ancestor of the
  ## other.  Core merges clusters on any dependency (txgraph.cpp Merge/
  ## GroupClusters), so an ancestor-scoped proxy silently accepts fan-outs
  ## Core rejects.
  ##
  ## `excluded` are entries treated as already gone: the conflicts (and their
  ## descendants) a replacement would evict.  This measures the
  ## POST-replacement cluster without touching the pool, which is what Core's
  ## changeset does (CheckMemPoolPolicyLimits on a changeset whose removals are
  ## staged, not applied).  Excluded entries are neither counted nor walked
  ## through, so they cannot bridge two otherwise separate clusters.
  var visited = initHashSet[TxId]()
  var toVisit: seq[TxId]
  let selfTxid = tx.txid()

  # Self is always in its own cluster, even when the mempool side is empty.
  var totalCount = 1
  var totalSize = clusterSizeContribution(weight, sigopCost)

  # Seed: in-mempool parents of the candidate, plus any in-mempool tx already
  # spending one of the candidate's outputs.
  for input in tx.inputs:
    if input.prevOut.txid in mp.entries and input.prevOut.txid notin excluded:
      toVisit.add(input.prevOut.txid)
  ## countSpenders = false is the reorg re-add (bypass_limits): Core's ATMP
  ## assumes a new entry has no in-mempool children (validation.cpp:322-334
  ## comment) and links them afterwards in UpdateTransactionsFromBlock, which
  ## trims an oversized cluster instead of rejecting the tx (trimReorgClusters).
  if countSpenders:
    for vout in 0 ..< tx.outputs.len:
      let op = OutPoint(txid: selfTxid, vout: uint32(vout))
      if op in mp.spentBy:
        toVisit.add(mp.spentBy[op])

  while toVisit.len > 0:
    let cur = toVisit.pop()
    if cur == selfTxid or cur in visited or cur notin mp.entries or
        cur in excluded:
      continue
    visited.incl(cur)

    let entry = mp.entries[cur]
    inc totalCount
    totalSize += clusterSizeContribution(entry.weight, entry.sigopCost)

    # Expand in BOTH directions — this is what makes it a component walk.
    for input in entry.tx.inputs:
      if input.prevOut.txid in mp.entries and input.prevOut.txid notin visited:
        toVisit.add(input.prevOut.txid)
    for vout in 0 ..< entry.tx.outputs.len:
      let op = OutPoint(txid: cur, vout: uint32(vout))
      if op in mp.spentBy:
        let child = mp.spentBy[op]
        if child notin visited:
          toVisit.add(child)

  (totalCount, totalSize)

# Check cluster limits for a new transaction
proc checkPackageLimits*(mp: Mempool, tx: Transaction, weight: int,
                         sigopCost: int64 = 0,
                         countSpenders: bool = true,
                         excluded: HashSet[TxId] = initHashSet[TxId]()): MempoolResult[void] =
  ## Check whether adding this transaction would violate the CLUSTER limits.
  ## This is mempool POLICY, not consensus — it must never affect block
  ## validation.
  ##
  ## Gates enforced, both from Core's CheckMemPoolPolicyLimits →
  ## TxGraph::IsOversized (txmempool.cpp:1072-1080, txgraph.cpp:2059):
  ##   C1  cluster tx count <= clusterLimit          (64 → 64 accepts, 65 rejects)
  ##   C2  cluster size     <= clusterSizeLimit * 4  (404,000 WEIGHT units)
  ##
  ## Both reject with the bare token "too-large-cluster" and an EMPTY debug
  ## string, matching validation.cpp:1024, :1116, :1343, :1521.
  ##
  ## The pre-v31 ancestor/descendant count and size gates are GONE, matching
  ## Core v31:
  ##   * `-limitancestorcount` / `-limitdescendantcount` are documented as
  ##     "Deprecated … replaced by cluster limits … only used by wallet for
  ##     coin selection" (init.cpp:650, :656).  MemPoolLimits still carries
  ##     ancestor_count/descendant_count (mempool_limits.h:24, :26) but the
  ##     mempool acceptance path no longer consults them — only
  ##     node/interfaces.cpp:715 does, for the wallet.
  ##   * ancestor/descendant SIZE limits no longer exist in MemPoolLimits at all.
  ##   * `too-long-mempool-chain` is absent from the entire Core tree.
  ##   * EXTRA_DESCENDANT_TX_SIZE_LIMIT (policy.h:90) is a dead definition with
  ##     no remaining use, so the old G5 CPFP allowance has nothing to waive.
  ##
  ## The ONLY surviving ancestor/descendant enforcement is TRUC/v3's
  ## 2-ancestor / 2-descendant rule (TrucAncestorLimit / TrucDescendantLimit,
  ## used at :452 and :487 here and in package.nim:433/:442) — untouched.
  ##
  ## Returns ok(()) if both limits are satisfied, err("too-large-cluster")
  ## otherwise.  `excluded`: see calculateClusterStats.
  let (clusterCount, clusterSize) =
    mp.calculateClusterStats(tx, weight, sigopCost, countSpenders, excluded)

  # C1: cluster transaction count.  Strict `>` — a cluster of exactly
  # clusterLimit transactions is accepted.
  if clusterCount > mp.clusterLimit:
    return err(void, "too-large-cluster")

  # C2: cluster size, in WEIGHT units, summed with no per-tx rounding.
  # Strict `>` — exactly 404,000 WU is accepted.
  if clusterSize > mp.maxClusterSizeWeight():
    return err(void, "too-large-cluster")

  MempoolResult[void](isOk: true)

# ---------------------------------------------------------------------------
# W96 — STANDARD_SCRIPT_VERIFY_FLAGS helper.
#
# Bitcoin Core MemPoolAccept calls CheckInputScripts twice:
#   1. PolicyScriptChecks: STANDARD_SCRIPT_VERIFY_FLAGS (consensus + policy)
#   2. ConsensusScriptChecks: GetBlockScriptFlags(tip) — what the next block
#      will enforce; serves as cache-population.
#
# Previously nimrod ran *only* the consensus pass with `getBlockScriptFlags`
# which silently let policy-only violations into the mempool
# (NULLFAIL, MINIMALDATA, MINIMALIF, LOW_S, CLEANSTACK, STRICTENC,
# WITNESS_PUBKEYTYPE, DISCOURAGE_*).  Reference: policy/policy.h:119-132.
# ---------------------------------------------------------------------------
proc standardScriptVerifyFlags*(consensusFlags: set[ScriptFlags]): set[ScriptFlags] =
  ## Returns STANDARD_SCRIPT_VERIFY_FLAGS = consensus flags ∪ policy-only flags.
  ## See bitcoin-core src/policy/policy.h:119.
  result = consensusFlags
  result.incl(sfStrictEnc)
  result.incl(sfMinimalData)
  result.incl(sfDiscourageUpgradableNops)
  result.incl(sfCleanStack)
  result.incl(sfMinimalIf)
  result.incl(sfNullFail)
  result.incl(sfLowS)
  result.incl(sfDiscourageUpgradableWitnessProgram)
  result.incl(sfWitnessPubkeyType)
  # SCRIPT_VERIFY_CONST_SCRIPTCODE (policy only): in BASE script it rejects
  # any OP_CODESEPARATOR, even unexecuted, and a signature that
  # FindAndDelete finds in the scriptCode (interpreter.cpp:474-476, :330-332,
  # :1146-1148).
  result.incl(sfConstScriptCode)
  result.incl(sfDiscourageUpgradableTaprootVersion)
  result.incl(sfDiscourageOpSuccess)
  result.incl(sfDiscourageUpgradablePubkeyType)

proc floorFeeFor(rateSatVb: float64, vsize: int): int64 =
  ## Core CFeeRate::GetFee(vsize) for a floor held here in sat/vB: the
  ## sat/kvB rate (CFeeRate stores an integer CAmount per kvB) times vsize,
  ## rounded UP (FeeFrac::EvaluateFeeUp, policy/feerate.cpp:24).
  let perK = int64(round(rateSatVb * 1000.0))
  (perK * int64(vsize) + 999) div 1000

# Accept a transaction into the mempool
proc acceptTransactionWithArgs*(mp: Mempool, tx: Transaction,
                                crypto: CryptoEngine,
                                args: AtmpArgs): MempoolResult[AtmpAcceptInfo] =
  ## Validate (and optionally add) a single transaction.  Mirrors Bitcoin Core
  ## MemPoolAccept::AcceptSingleTransactionInternal (validation.cpp:1317-1431),
  ## composed from PreChecks + ReplacementChecks + PolicyScriptChecks +
  ## ConsensusScriptChecks.  Returns AtmpAcceptInfo so callers (RPC test_accept,
  ## package logic) can inspect vsize / fees / replaced txs without needing
  ## another lookup.

  # === PreChecks ===========================================================

  # Gate 6: after AbortNode the mempool accepts nothing (Core: shutdown in
  # progress). The fatal-error token is not a rejection reason — callers
  # must not record it in recentlyRejected or score the peer.
  if isFatal():
    return err(AtmpAcceptInfo, fatalRefusal())

  # Compute txid + wtxid.
  let txid = tx.txid()
  let wtxid = tx.wtxid()

  # Basic structural validation (CheckTransaction).
  let basicResult = checkTransaction(tx, mp.params)
  if not basicResult.isOk:
    # Surface the BARE Core reject token (rpc/mempool.cpp reports
    # state.GetRejectReason()), e.g. bad-txns-vin-empty / bad-txns-vout-empty /
    # bad-txns-vout-negative / bad-txns-inputs-duplicate / bad-txns-prevout-null,
    # not the human-readable enum string.
    return err(AtmpAcceptInfo, mempoolCheckTxToken(basicResult.error))

  # Coinbase txs cannot enter mempool. validation.cpp:803-804.
  if isCoinbase(tx):
    return err(AtmpAcceptInfo, "coinbase")

  # CVE-2017-12842: reject txs < 65 non-witness bytes. validation.cpp:813-814.
  const MinStandardTxNonwitnessSize = 65
  let nonwitnessSize = serializeLegacy(tx).len
  if nonwitnessSize < MinStandardTxNonwitnessSize:
    return err(AtmpAcceptInfo, "tx-size-small")

  # 400K WU policy limit.
  let weight = calculateWeight(tx)
  if weight > MaxStandardTxWeight:
    # Core policy IsStandardTx emits the bare token "tx-size" for the
    # oversize-weight case (policy/policy.cpp).
    return err(AtmpAcceptInfo, "tx-size")

  # IsStandardTx (policy/policy.cpp).  isStandardTx already returns the bare
  # Core reject token (dust / version / bare-multisig / scriptpubkey /
  # scriptsig-size / scriptsig-not-pushonly / datacarrier / tx-size); surface
  # it verbatim rather than wrapping it in "non-standard tx (...)".
  let stdRes = isStandardTx(tx)
  if not stdRes.ok:
    return err(AtmpAcceptInfo, stdRes.reason)

  # W96 GAP #1: BIP-141 exists-by-wtxid / same-txid-different-wtxid duplicate
  # detection.  Bitcoin Core validation.cpp:823-830 distinguishes:
  #   - exact wtxid match → "txn-already-in-mempool" (same witness data)
  #   - same txid, different wtxid → "txn-same-nonwitness-data-in-mempool"
  # Without this an attacker can flood the mempool with re-witnessed copies
  # of an in-mempool tx (cheap because the txid index doesn't catch them).
  if wtxid in mp.byWtxid:
    return err(AtmpAcceptInfo, "txn-already-in-mempool")
  if txid in mp.entries:
    # Same txid present but wtxid differs → witness was mutated.
    return err(AtmpAcceptInfo, "txn-same-nonwitness-data-in-mempool")

  # IsFinalTx (BIP-113): reject non-final txs at mempool admit.
  # NOTE: Core checks IsFinalTx BEFORE the exists check (validation.cpp:819
  # vs 823).  Order intentionally matches Core so error messages line up
  # with peer rejection-cache expectations.
  let tipHeight = mp.chainState.bestHeight
  let mtp = getMtpForHeight(mp.chainState.db, tipHeight)
  if not isFinalTx(tx, uint32(tipHeight + 1), mtp):
    return err(AtmpAcceptInfo, "non-final")

  # Conflict (RBF candidate) detection.  Track the conflicting outpoints so
  # the txn-already-known check below can distinguish "we already saw this
  # tx, output is in our cache" from "tx is missing inputs".
  # W96 GAP #2: respect allow_replacement — Core returns
  # "bip125-replacement-disallowed" when conflict exists but caller set
  # m_allow_replacement=false (e.g., package-RBF disabled context).
  let conflicts = mp.findConflicts(tx)
  if conflicts.len > 0 and not args.allowReplacement:
    return err(AtmpAcceptInfo, "bip125-replacement-disallowed")
  var conflictsToRemove = initHashSet[TxId]()

  # Walk inputs.  Three failure modes Core distinguishes:
  #   - txn-already-known   : any output of this tx already cached (UTXO set)
  #   - bad-txns-inputs-missingorspent : input prevout absent
  #   - bad-txns-premature-spend-of-coinbase (here folded into the coinbase
  #     maturity check)
  for input in tx.inputs:
    let utxo = mp.chainState.getUtxo(input.prevOut)
    if utxo.isNone:
      if input.prevOut.txid notin mp.entries:
        # W96 GAP #3: txn-already-known — if our coins cache already has
        # ANY output of this txid, it means we accepted the same tx
        # previously and the parent isn't really missing.  Core
        # validation.cpp:858-864.
        var alreadyKnown = false
        for vout in 0 ..< tx.outputs.len:
          if mp.chainState.getUtxo(OutPoint(txid: txid, vout: uint32(vout))).isSome:
            alreadyKnown = true
            break
        if alreadyKnown:
          return err(AtmpAcceptInfo, "txn-already-known")
        return errMissingInputs(AtmpAcceptInfo, $input.prevOut.txid)
      let parentEntry = mp.entries[input.prevOut.txid]
      if int(input.prevOut.vout) >= parentEntry.tx.outputs.len:
        return errMissingInputs(AtmpAcceptInfo, "bad vout " &
                   $input.prevOut.vout & " for mempool parent")
    else:
      let entry = utxo.get()
      if entry.isCoinbase:
        # Core spends mempool txs at the NEXT block height
        # (mempool_spend_height = m_chain.Tip()->nHeight + 1,
        # validation.cpp:374), so the maturity gate is
        #   (tipHeight + 1) - coinHeight >= COINBASE_MATURITY.
        # Using tipHeight alone was off-by-one too strict: it rejected a
        # coinbase one block before Core would, wedging a wallet spend of a
        # coin that is mature at the tip-the-block-will-extend.
        let age = (tipHeight + 1) - entry.height
        if age < int32(mp.params.coinbaseMaturity):
          # Core CheckTxInputs: Invalid(TX_PREMATURE_SPEND, token,
          # "tried to spend coinbase at depth N"); ToString() = "token, debug".
          return err(AtmpAcceptInfo, "bad-txns-premature-spend-of-coinbase, " &
                     "tried to spend coinbase at depth " & $age)

  # BIP-68 sequence locks (CheckSequenceLocksAtTip, validation.cpp:887).
  proc lookupForSeqLock(op: OutPoint): Option[UtxoEntry] =
    let confirmed = mp.chainState.getUtxo(op)
    if confirmed.isSome:
      return confirmed
    if op.txid in mp.entries:
      return some(UtxoEntry(output: TxOut(), height: int32(tipHeight + 1), isCoinbase: false))
    none(UtxoEntry)

  proc getMtpAt(h: int32): uint32 = getMtpForHeight(mp.chainState.db, h)

  let seqResult = checkSequenceLocksForTx(
    tx, lookupForSeqLock, tipHeight + 1, mtp, getMtpAt, mp.params)
  if not seqResult.isOk:
    return err(AtmpAcceptInfo, "non-BIP68-final: " & $seqResult.error)

  # CheckTxInputs — amounts in-range, accumulated MoneyRange, fee computation.
  # nimrod's calculateFee performs all three but does not surface the
  # individual error strings; preserve the message Core uses (validation.cpp
  # CheckTxInputs paths feed back through the state object).
  let feeOpt = calculateFee(tx, mp)
  if feeOpt.isNone:
    # calculateFee returns none only when sum(inputs) < sum(outputs); the
    # missing-prevout / bad-vout cases are already caught by the input walk
    # above.  Core CheckTxInputs (consensus/tx_verify.cpp:196) reports
    # "bad-txns-in-belowout" for this condition; the sibling
    # "bad-txns-fee-outofrange" is documented unreachable (tx_verify.cpp:204).
    return err(AtmpAcceptInfo, "bad-txns-in-belowout")
  let fee = feeOpt.get()

  # IsWitnessStandard (policy/policy.cpp:265-351).  Core orders this AFTER
  # CheckTxInputs because it walks the m_view cache for the prevouts.
  let witStdRes = isWitnessStandard(tx, proc(input: TxIn): seq[byte] =
    let utxo = mp.chainState.getUtxo(input.prevOut)
    if utxo.isSome:
      utxo.get().output.scriptPubKey
    else:
      let parentEntry = mp.entries[input.prevOut.txid]
      parentEntry.tx.outputs[input.prevOut.vout].scriptPubKey
  )
  if not witStdRes.ok:
    return err(AtmpAcceptInfo, "bad-witness-nonstandard: " & witStdRes.reason)

  # W96 GAP #4: ValidateInputsStandardness — Bitcoin Core policy/policy.cpp:214
  # enforces per-input "input non-standard" rules.  Two consequences relevant
  # in nimrod:
  #   (a) Bare NONSTANDARD inputs are rejected ("input X script unknown").
  #   (b) WITNESS_UNKNOWN inputs (well-formed witness program of unknown
  #       version, length 2..40 with version 2..16 or version 1 len != 32)
  #       are flagged early as bad-txns-nonstandard-inputs.
  #   (c) P2SH redeemscript sigops cap (MAX_P2SH_SIGOPS=15) — refuse if the
  #       redeemscript contains more than 15 sigops to prevent quadratic
  #       sighashing.
  for inputIdx, input in tx.inputs:
    var prevSpk: seq[byte]
    let confirmed = mp.chainState.getUtxo(input.prevOut)
    if confirmed.isSome:
      prevSpk = confirmed.get().output.scriptPubKey
    else:
      let parentEntry = mp.entries[input.prevOut.txid]
      prevSpk = parentEntry.tx.outputs[int(input.prevOut.vout)].scriptPubKey
    let kind = classifyStdTxout(prevSpk)
    if kind == stxNonStandard:
      return err(AtmpAcceptInfo,
                 "bad-txns-nonstandard-inputs: input " & $inputIdx & " script unknown")
    # Core's Solver returns TxoutType::ANCHOR for OP_1 <0x4e73> (checked
    # before WITNESS_UNKNOWN), which AreInputsStandard allows: a native P2A
    # spend is standard. classifyStdTxout files P2A under stxWitnessUnknown.
    if kind == stxWitnessUnknown and not isP2A(prevSpk):
      return err(AtmpAcceptInfo,
                 "bad-txns-nonstandard-inputs: input " & $inputIdx & " witness program is undefined")
    if kind == stxP2SH:
      # Parse scriptSig as a push-only sequence.  Last push is the redeemScript.
      let pushed = evalScriptSigPushes(input.scriptSig)
      if not pushed.ok:
        return err(AtmpAcceptInfo,
                   "bad-txns-nonstandard-inputs: p2sh scriptsig malformed (input " &
                   $inputIdx & ")")
      if pushed.stack.len == 0:
        return err(AtmpAcceptInfo,
                   "bad-txns-nonstandard-inputs: input " & $inputIdx &
                   " P2SH redeemscript missing")
      # MAX_P2SH_SIGOPS = 15; mirrors Core consensus/consensus.h.
      let redeem = pushed.stack[^1]
      const MaxP2shSigops = 15
      var sigops = 0
      var i = 0
      var lastOp: uint8 = 0
      while i < redeem.len:
        let op = redeem[i]
        if op == 0xac or op == 0xad:  # OP_CHECKSIG / OP_CHECKSIGVERIFY
          inc sigops
          inc i
          lastOp = op
        elif op == 0xae or op == 0xaf:  # OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY
          # Accurate variant: previous opcode 0x51..0x60 (OP_1..OP_16) gives N.
          if lastOp >= 0x51 and lastOp <= 0x60:
            sigops += int(lastOp - 0x50)
          else:
            sigops += 20  # MAX_PUBKEYS_PER_MULTISIG fallback
          inc i
          lastOp = op
        elif op >= 0x01 and op <= 0x4b:
          # Direct push
          i += 1 + int(op)
          lastOp = op
        elif op == 0x4c and i + 1 < redeem.len:
          let len1 = int(redeem[i + 1])
          i += 2 + len1
          lastOp = op
        elif op == 0x4d and i + 2 < redeem.len:
          let len2 = int(redeem[i + 1]) or (int(redeem[i + 2]) shl 8)
          i += 3 + len2
          lastOp = op
        elif op == 0x4e and i + 4 < redeem.len:
          let len4 = int(redeem[i + 1]) or (int(redeem[i + 2]) shl 8) or
                     (int(redeem[i + 3]) shl 16) or (int(redeem[i + 4]) shl 24)
          i += 5 + len4
          lastOp = op
        else:
          inc i
          lastOp = op
      if sigops > MaxP2shSigops:
        return err(AtmpAcceptInfo,
                   "bad-txns-nonstandard-inputs: p2sh redeemscript sigops exceed limit (input " &
                   $inputIdx & ": " & $sigops & " > " & $MaxP2shSigops & ")")

  # Sigop cost (validation.cpp:908).
  proc lookupForSigops(op: OutPoint): Option[UtxoEntry] =
    let confirmed = mp.chainState.getUtxo(op)
    if confirmed.isSome:
      return confirmed
    if op.txid in mp.entries:
      let parentEntry = mp.entries[op.txid]
      if int(op.vout) < parentEntry.tx.outputs.len:
        return some(UtxoEntry(
          output: parentEntry.tx.outputs[int(op.vout)],
          height: int32(tipHeight),
          isCoinbase: false
        ))
    none(UtxoEntry)

  let sigopResult = getTransactionSigOpCost(tx, lookupForSigops, useP2SH = true, useWitness = true)
  if sigopResult.isOk:
    if sigopResult.value > MaxStandardTxSigopsCost:
      return err(AtmpAcceptInfo, "bad-txns-too-many-sigops")

  # Retained for cluster accounting: Core stores sigops_cost on the mempool
  # entry (CTxMemPoolEntry::sigOpCost) and feeds
  # GetSigOpsAdjustedWeight(weight, sigops_cost, nBytesPerSigOp) to TxGraph as
  # the transaction's cluster-size contribution (txmempool.cpp:1017).  When the
  # sigop count could not be computed we fall back to 0, which makes the
  # contribution collapse to plain weight — never an under-count of the weight
  # term itself.
  let txSigopCost: int64 = if sigopResult.isOk: int64(sigopResult.value) else: 0'i64

  # W96 GAP #5: modified-fee aware vsize.  Core computes m_modified_fees from
  # m_base_fees plus PrioritiseTransaction deltas (Core validation.cpp:930):
  # PreChecks calls m_pool.ApplyDelta(hash, ws.m_modified_fees) so a delta set
  # before the tx arrives is folded into the fee used for block selection.
  # We apply the same: modifiedFee = base + any pre-existing prioritisation
  # delta.  When no delta is set getFeeDelta returns 0, preserving the prior
  # modified == base behaviour exactly.
  let baseFee = fee
  let feeDeltaSat = mp.getFeeDelta(txid)
  let modifiedFee = Satoshi(int64(baseFee) + feeDeltaSat)
  let vbytes = float64(weight) / 4.0
  let vsizeInt = (weight + 3) div 4
  let feeRate = float64(int64(modifiedFee)) / vbytes
  let feeRateSatKvB = feeRate * 1000.0  # convert sat/vB -> sat/kvB (Core unit)

  # PreCheckEphemeralTx — relay-only.  Core validation.cpp:935 gates this on
  # require_standard.  nimrod always runs in require_standard=true equivalent.
  let ephemeralPreCheck = preCheckEphemeralTx(tx, baseFee, modifiedFee)
  if not ephemeralPreCheck.isOk:
    return err(AtmpAcceptInfo, ephemeralPreCheck.error)

  # W96 GAP #6: min-fee gate honours bypass_limits + package_feerates.
  # validation.cpp:948: `if (!bypass_limits && !args.m_package_feerates &&
  # !CheckFeeRate(...)) return false;`
  if not args.bypassLimits and not args.packageFeerates:
    # Core CheckFeeRate (validation.cpp:699-712) runs TWO distinct gates with
    # TWO distinct bare reject tokens:
    #   1. the rolling mempool-min floor (GetMinFee), only when it is > 0,
    #      emits "mempool min fee not met";
    #   2. the static -minrelaytxfee floor emits "min relay fee not met".
    # The decision is identical to the previous fused check — reject iff
    # feeRate < max(minFeeRate, rollingFloor) — because feeRate >= 0 makes the
    # (rollingFloor <= 0 and feeRate < rollingFloor) sub-case vacuous; only the
    # surfaced token differs so the two Core reasons are reported separately.
    #
    # Each reject carries Core's debug string "%d < %d" (modified fee vs the
    # floor's CFeeRate::GetFee(vsize), rounded up -- policy/feerate.cpp:20), so
    # the reason reads like Core's state.ToString():
    # "min relay fee not met, 1 < 11".  testmempoolaccept splits it into
    # reject-reason + reject-details.
    let rollingFloor = mp.getMinFee()
    if rollingFloor > 0.0 and feeRate < rollingFloor:
      return err(AtmpAcceptInfo, "mempool min fee not met, " & $int64(modifiedFee) &
                 " < " & $floorFeeFor(rollingFloor, vsizeInt))
    if feeRate < mp.minFeeRate:
      return err(AtmpAcceptInfo, "min relay fee not met, " & $int64(modifiedFee) &
                 " < " & $floorFeeFor(mp.minFeeRate, vsizeInt))

  # W96 GAP #7: client_maxfeerate (validation.cpp:1368).
  # Core compares the effective feerate against the caller-supplied max
  # (e.g., -maxtxfee on sendrawtransaction).  Units are sat/kvB.
  if args.clientMaxFeeRateSatKvB > 0.0 and feeRateSatKvB > args.clientMaxFeeRateSatKvB:
    return err(AtmpAcceptInfo,
               "max feerate exceeded: tx feerate " & $feeRateSatKvB &
               " sat/kvB > caller max " & $args.clientMaxFeeRateSatKvB & " sat/kvB")

  # W96 GAP #8: bypass_limits also disables TRUC checks (validation.cpp:954).
  var trucSiblingToEvict: Option[TxId] = none(TxId)
  if not args.bypassLimits:
    let trucResult = mp.checkSingleTrucRules(tx, weight, conflicts)
    if not trucResult.isOk:
      return err(AtmpAcceptInfo, "TRUC-violation: " & trucResult.error)
    if trucResult.siblingToEvict.isSome:
      let siblingTxid = trucResult.siblingToEvict.get()
      if not args.allowSiblingEviction or not args.allowReplacement:
        return err(AtmpAcceptInfo, "TRUC-violation: sibling-eviction-disallowed")
      let siblingEvictionResult = mp.checkTrucSiblingEviction(tx, modifiedFee, siblingTxid)
      if not siblingEvictionResult.isOk:
        return err(AtmpAcceptInfo, "TRUC-violation: " & siblingEvictionResult.error)
      trucSiblingToEvict = some(siblingTxid)
      conflictsToRemove.incl(siblingTxid)

  # === ReplacementChecks ====================================================
  # (Core's MemPoolAccept::ReplacementChecks, validation.cpp:984.)

  if conflicts.len > 0:
    # FIX-69 (W120 BUG-2): pass mempool's configured incrementalRelayFeeRate
    # (sat/kvB → sat/vB via /1000) instead of relying on the static default.
    # Core: validation.cpp:1011 passes m_pool.m_opts.incremental_relay_feerate.
    let incrementalRelayFeeSatVb = mp.incrementalRelayFeeRate / 1000.0
    let rbfResult = mp.checkRbfRules(tx, modifiedFee, vsizeInt, conflicts,
                                     incrementalRelayFeeSatVb)
    if not rbfResult.isOk:
      # checkRbfRules already leads each failure with Core's reject-reason
      # TOKEN ("insufficient fee" for rules 3/4, "bad-txns-spends-conflicting-tx"
      # for rule 2, "too many potential replacements" for rule 5, and the
      # feerate-diagram detail otherwise).  Surface it verbatim so the
      # reject-reason CATEGORY matches Core instead of burying every RBF
      # failure under a single "replacement-failed:" prefix (validation.cpp
      # emits distinct tokens per ReplacementChecks branch, 998-1031).
      return err(AtmpAcceptInfo, rbfResult.error)
    for c in rbfResult.value:
      conflictsToRemove.incl(c)

    # W96 GAP #9: EntriesAndTxidsDisjoint for single-tx submission.
    # validation.cpp:1349-1361 — after collecting `all_conflicts`, Core
    # asserts that the tx's ancestor set is disjoint from the to-be-replaced
    # set.  Otherwise the tx would depend on something it conflicts with
    # (consensus-bad inconsistency).  This is *additional* to Rule #2 (which
    # checks direct inputs); the ancestor-disjoint check covers transitive
    # spend chains.
    let txAncestors = mp.calculateAncestors(tx)
    for ancestor in txAncestors:
      if ancestor in conflictsToRemove:
        return err(AtmpAcceptInfo,
                   "bad-txns-spends-conflicting-tx: ancestor " & $ancestor &
                   " is also being replaced")

  # === Cluster size guard ===================================================
  # Core's AcceptSingleTransactionInternal:1342 — even when no RBF, the new
  # tx must not push its cluster past the count or size limit.  Core measures
  # the POST-replacement cluster on a changeset whose removals are only
  # STAGED (CheckMemPoolPolicyLimits); they are applied in FinalizeSubpackage
  # (validation.cpp:1191), after every gate and after the m_test_accept return
  # (:1388).  So the conflicts are excluded from the walk here, not removed:
  # a tx rejected by this or any later gate, or a testmempoolaccept probe,
  # must leave the conflicts it would have replaced in the pool.
  # Core surfaces the BARE token with an empty debug string
  # (validation.cpp:1024, :1116, :1343, :1521), so pass the error through
  # verbatim rather than prefixing it.
  # A reorg re-add (bypassLimits) does not count in-mempool spenders of the
  # tx; maybeUpdateMempoolForReorg trims the merged cluster afterwards.
  let packageLimitsResult = mp.checkPackageLimits(tx, weight, txSigopCost,
                                                  countSpenders = not args.bypassLimits,
                                                  excluded = conflictsToRemove)
  if not packageLimitsResult.isOk:
    return err(AtmpAcceptInfo, packageLimitsResult.error)

  # Standalone-ephemeral guard (validation.cpp:1375 — CheckEphemeralSpends on
  # a 1-element package). Runs BEFORE PolicyScriptChecks, matching Core.
  # Package submissions already ran CheckEphemeralSpends on the whole package
  # (acceptPackage); skip the 1-tx form when packageFeerates is set.
  if hasEphemeralDust(tx) and not args.packageFeerates:
    return err(AtmpAcceptInfo,
               "ephemeral-dust-must-be-spent: standalone tx has ephemeral dust output but no child spending it; use package relay")

  # === PolicyScriptChecks ===================================================
  # Run with STANDARD_SCRIPT_VERIFY_FLAGS.  validation.cpp:1135.
  let consensusFlags = getBlockScriptFlags(mp.chainState.bestHeight, mp.params)
  let policyFlags = standardScriptVerifyFlags(consensusFlags)

  proc verifyAt(flags: set[ScriptFlags], token: string): MempoolResult[void] =
    ## On failure, the error is Core's CheckInputScripts state string
    ## (validation.cpp:2119-2123 + CScriptCheck debug, validation.cpp:2021):
    ##   "<token> (<ScriptErrorString>), input N of <txid> (wtxid <wtxid>),
    ##    spending <prevtxid>:<n>"
    ## The verdict is still verifyScript's bool; verifyScriptWithError is run
    ## only after a failure, to name the error for the text.
    ##
    ## Every input's spent output is resolved first and handed to the
    ## interpreter (Core's PrecomputedTransactionData m_spent_outputs,
    ## validation.cpp:1182): a BIP-341 signature commits to ALL input amounts
    ## and scriptPubKeys, so passing only the current input's made every
    ## multi-input taproot spend fail here.
    var allAmounts = newSeq[Satoshi](tx.inputs.len)
    var allSpks = newSeq[seq[byte]](tx.inputs.len)
    for inputIdx, input in tx.inputs:
      let utxo = mp.chainState.getUtxo(input.prevOut)
      if utxo.isSome:
        allSpks[inputIdx] = utxo.get().output.scriptPubKey
        allAmounts[inputIdx] = utxo.get().output.value
      else:
        let parentEntry = mp.entries[input.prevOut.txid]
        let parentOutput = parentEntry.tx.outputs[input.prevOut.vout]
        allSpks[inputIdx] = parentOutput.scriptPubKey
        allAmounts[inputIdx] = parentOutput.value
    # Core PrecomputedTransactionData (ws.m_precomputed_txdata): the
    # whole-tx sighash digests are hashed once here, not once per signature.
    var txdata = initPrecomputedTxData(tx, allAmounts, allSpks)
    for inputIdx, input in tx.inputs:
      let scriptPubKey = allSpks[inputIdx]
      let amount = allAmounts[inputIdx]
      var witness: seq[seq[byte]] = @[]
      if inputIdx < tx.witnesses.len:
        witness = tx.witnesses[inputIdx]
      let verified = verifyScript(
        input.scriptSig, scriptPubKey, tx, inputIdx, amount, flags, witness,
        allAmounts, allSpks, addr txdata)
      if not verified:
        let se = verifyScriptWithError(
          input.scriptSig, scriptPubKey, tx, inputIdx, amount, flags, witness,
          allAmounts, allSpks, addr txdata)
        # Core's ScriptError starts as SCRIPT_ERR_UNKNOWN_ERROR ("unknown
        # error"); keep that if the error-reporting twin disagrees.
        let errText = if se == seOk: "unknown error"
                      else: coreScriptErrorString(se)
        return MempoolResult[void](isOk: false,
          error: token & " (" & errText & "), input " & $inputIdx & " of " &
                 $tx.txid() & " (wtxid " & $tx.wtxid() & "), spending " &
                 $input.prevOut.txid & ":" & $input.prevOut.vout)
    MempoolResult[void](isOk: true)

  # Core: flags with any STANDARD_NOT_MANDATORY bit -> "mempool-script-verify-
  # flag-failed", otherwise "block-script-verify-flag-failed"
  # (validation.cpp:2119-2123).  PolicyScriptChecks always runs the standard
  # set; ConsensusScriptChecks runs the block flags.
  let policyVer = verifyAt(policyFlags, "mempool-script-verify-flag-failed")
  if not policyVer.isOk:
    # TX_WITNESS_STRIPPED (validation.cpp:1147-1151): Core only re-labels the
    # result class and keeps the same reject reason and debug message, so the
    # text is the same.  nimrod has no separate result class for it; the
    # former "witness-stripped: " prefix was read by nothing.
    return err(AtmpAcceptInfo, policyVer.error)

  # === ConsensusScriptChecks ================================================
  # Re-verify with the current block's flags (consensus only).  validation.cpp
  # :1158.  If this differs from policy verification (e.g., a policy-flag
  # bug accepted a tx that consensus rejects), we have a serious bug; Core
  # logs "BUG! PLEASE REPORT THIS!" and asserts.  Here we surface a hard
  # error.
  let consensusVer = verifyAt(consensusFlags, "block-script-verify-flag-failed")
  if not consensusVer.isOk:
    return err(AtmpAcceptInfo, consensusVer.error)

  # === Submission ===========================================================

  let info = AtmpAcceptInfo(
    txid: txid,
    wtxid: wtxid,
    vsize: vsizeInt,
    baseFee: baseFee,
    modifiedFee: modifiedFee,
    replaced: conflictsToRemove,
    sigopVsize: int((clusterSizeContribution(weight, txSigopCost) + 3) div 4),
  )

  # W96 GAP #11: m_test_accept — return AFTER all checks pass but BEFORE
  # any state mutation (validation.cpp:1388).
  if args.testAccept:
    return ok[AtmpAcceptInfo](info)

  # Core FinalizeSubpackage (validation.cpp:1191): every gate has passed and
  # this is not a test_accept, so the staged replacement is applied now.
  if conflictsToRemove.len > 0:
    mp.removeConflicts(conflictsToRemove)

  let (ancestorFee, ancestorWeight) = mp.calculateAncestorFeesAndWeight(tx, modifiedFee, weight)
  let (ancestorCount, ancestorSize) = mp.calculateAncestorStats(tx, vsizeInt)

  let entry = MempoolEntry(
    tx: tx,
    txid: txid,
    wtxid: wtxid,
    fee: baseFee,
    weight: weight,
    feeRate: feeRate,
    timeAdded: mempoolTime(),
    height: mp.chainState.bestHeight,
    ancestorFee: ancestorFee,
    ancestorWeight: ancestorWeight,
    ancestorCount: ancestorCount,
    ancestorSize: ancestorSize,
    sigopCost: txSigopCost,
    graphIndex: mp.nextGraphIndex,
    # Core validation.cpp:921-923: entry_sequence is 0 under bypass_limits
    # (a reorg re-add), so a tx from a disconnected block is servable to any
    # peer; otherwise the pool's current sequence number.
    entrySequence: (if args.bypassLimits: 0'u64 else: mp.sequenceNumber)
  )
  inc mp.nextGraphIndex
  # Core GetAndIncrementSequence (validation.cpp:1312/1418) on every add.
  inc mp.sequenceNumber

  # Usage accounting needs the cluster the new tx joins, measured before and
  # after it is linked in (a child can bridge several clusters on reorg).
  let neighbours = mp.poolNeighbours(tx, txid)
  let termBefore = mp.componentsTerm(neighbours)

  mp.entries[txid] = entry
  mp.byWtxid[wtxid] = txid
  for input in tx.inputs:
    mp.spentBy[input.prevOut] = txid

  mp.totalVsize += int((clusterSizeContribution(weight, txSigopCost) + 3) div 4)
  if mp.entries.len > mp.randCap:
    let oldCap = mp.randCap
    mp.randCap = if oldCap == 0: 1 else: oldCap * 2
    mp.currentSize += randVectorUsage(mp.randCap) - randVectorUsage(oldCap)
  mp.currentSize += EntryOverhead + txDynamicUsage(tx) +
                    MapNextTxNode * tx.inputs.len +
                    mp.clusterTermOf(txid) - termBefore

  # BUG-1 fix (W114 FIX-47): wire fee estimator on successful accept.
  # feeRate here is sat/vbyte; bestHeight is the chain tip height at entry time.
  if mp.feeEstimator != nil:
    mp.feeEstimator.trackTransaction(txid, feeRate, mp.chainState.bestHeight)

  # Core Finalize (validation.cpp:1394-1404): LimitMempoolSize -- expire, then
  # trim to -maxmempool -- AFTER the tx is in, then check that the tx itself
  # survived.  The trim can evict the new tx (it may be the worst chunk), which
  # raises the rolling floor.  Package members skip all of it (Core
  # m_package_submission): acceptPackage limits the pool once, after every
  # member is in.  Reorg replays (bypassLimits) are limited by the caller.
  if not args.bypassLimits and not args.packageSubmission:
    mp.limitMempoolSize()
    if txid notin mp.entries:
      return err(AtmpAcceptInfo, "mempool full")

  ok[AtmpAcceptInfo](info)

# Convenience wrapper for the historical signature — preserves callers that
# expect `MempoolResult[TxId]` and don't care about the extra info.
proc acceptTransaction*(mp: Mempool, tx: Transaction,
                        crypto: CryptoEngine,
                        args: AtmpArgs = defaultAtmpArgs()): MempoolResult[TxId] =
  let res = acceptTransactionWithArgs(mp, tx, crypto, args)
  if res.isOk:
    return ok[TxId](res.value.txid)
  MempoolResult[TxId](isOk: false, error: res.error,
                      missingInputs: res.missingInputs)

# Remove a transaction from the mempool
proc removeTransaction*(mp: Mempool, txid: TxId, evictEphemeral: bool = true) =
  ## Remove a transaction from the mempool
  ## If evictEphemeral is true (default), also evict parent transactions
  ## that have ephemeral dust which is no longer being spent
  if txid notin mp.entries:
    return

  let entry = mp.entries[txid]

  # Get ephemeral dust parents before removing (for cascade)
  var ephemeralParents: seq[TxId]
  if evictEphemeral:
    ephemeralParents = mp.getEphemeralDustParents(txid)

  # Cluster accounting: the tx's whole cluster goes, whatever is left of it is
  # re-measured as the neighbours' (possibly split) components.
  let neighbours = mp.poolNeighbours(entry.tx, txid)
  let termBefore = mp.clusterTermOf(txid)

  # Remove from spentBy tracking
  for input in entry.tx.inputs:
    mp.spentBy.del(input.prevOut)

  # W96: drop wtxid index entry as well (BIP141 same-txid-different-witness
  # exists-check requires keeping byWtxid in sync with entries).
  if mp.byWtxid.getOrDefault(entry.wtxid, TxId(default(array[32, byte]))) == txid:
    mp.byWtxid.del(entry.wtxid)
  # Core removeUnchecked: txns_randomized is swapped-and-popped and shrunk
  # once it is under half full; a lone element is only clear()ed, which keeps
  # the capacity.
  let sizeBefore = mp.entries.len
  mp.entries.del(txid)
  mp.unbroadcast.excl(txid)
  mp.totalVsize -= int((clusterSizeContribution(entry.weight, entry.sigopCost) + 3) div 4)
  if sizeBefore > 1 and (sizeBefore - 1) * 2 < mp.randCap:
    let oldCap = mp.randCap
    mp.randCap = sizeBefore - 1
    mp.currentSize += randVectorUsage(mp.randCap) - randVectorUsage(oldCap)
  mp.currentSize -= EntryOverhead + txDynamicUsage(entry.tx) +
                    MapNextTxNode * entry.tx.inputs.len +
                    termBefore - mp.componentsTerm(neighbours)

  # BUG-12 fix (W114 FIX-47): notify fee estimator of eviction/removal.
  if mp.feeEstimator != nil:
    mp.feeEstimator.removeTransaction(txid)

  # Cascade eviction for ephemeral dust parents
  if evictEphemeral:
    for parentTxid in ephemeralParents:
      if parentTxid notin mp.entries:
        continue
      # Check if this parent has any remaining children spending its ephemeral dust
      var hasOtherChild = false
      let parentEntry = mp.entries[parentTxid]
      let ephemeralOutputs = getEphemeralDustOutputs(parentEntry.tx)

      for epIdx in ephemeralOutputs:
        let outpoint = OutPoint(txid: parentTxid, vout: epIdx)
        if outpoint in mp.spentBy:
          hasOtherChild = true
          break

      if not hasOtherChild and ephemeralOutputs.len > 0:
        # No child spends this parent's ephemeral dust, evict it too
        mp.removeTransaction(parentTxid, evictEphemeral = false)  # Prevent infinite recursion

# ----------------------------------------------------------------------------
# Mempool <-> active chain (Core txmempool.cpp removeForBlock / removeRecursive
# / removeForReorg, validation.cpp MaybeUpdateMempoolForReorg,
# kernel/disconnected_transactions.cpp)
# ----------------------------------------------------------------------------

proc descendantsBySpend(mp: Mempool, txid: TxId, nOutputs: int,
                        seen: var HashSet[TxId]): seq[TxId] =
  ## In-mempool descendants of `txid` (not including it), found through the
  ## spentBy index — O(descendants), unlike calculateDescendants which scans
  ## every entry per step. `txid` itself need not be in the pool (a tx that
  ## was confirmed, or that failed to re-enter after a reorg).
  ##
  ## `seen` is shared across calls: a descendant already in it is neither
  ## returned nor walked again, so expanding several roots whose descendant
  ## sets overlap visits each tx once (Core CalculateDescendants' setDescendants
  ## argument, txmempool.cpp).
  var queue: seq[(TxId, int)] = @[(txid, nOutputs)]
  while queue.len > 0:
    let (t, n) = queue.pop()
    inc mempoolScanSteps
    for v in 0 ..< n:
      let op = OutPoint(txid: t, vout: uint32(v))
      if op in mp.spentBy:
        let child = mp.spentBy[op]
        if child notin seen and child in mp.entries:
          seen.incl(child)
          result.add(child)
          queue.add((child, mp.entries[child].tx.outputs.len))

proc descendantsBySpend(mp: Mempool, txid: TxId, nOutputs: int): seq[TxId] =
  var seen = initHashSet[TxId]()
  mp.descendantsBySpend(txid, nOutputs, seen)

proc refreshAncestorState(mp: Mempool, txid: TxId) =
  ## Recompute an entry's cached ancestor aggregates after a parent entered or
  ## left the pool (Core UpdateTransactionsFromBlock / UpdateForRemoveFromMempool).
  if txid notin mp.entries:
    return
  var e = mp.entries[txid]
  let selfFee = Satoshi(int64(e.fee) + mp.getFeeDelta(txid))
  let (aFee, aWeight) = mp.calculateAncestorFeesAndWeight(e.tx, selfFee, e.weight)
  let (aCount, aSize) = mp.calculateAncestorStats(e.tx, (e.weight + 3) div 4)
  e.ancestorFee = aFee
  e.ancestorWeight = aWeight
  e.ancestorCount = aCount
  e.ancestorSize = aSize
  mp.entries[txid] = e

proc removeRecursive*(mp: Mempool, txid: TxId, nOutputs: int) =
  ## Core CTxMemPool::removeRecursive: `txid` (if present) and every in-mempool
  ## descendant. `nOutputs` is the tx's output count (the tx may not be in the
  ## pool any more, so it cannot be looked up).
  let desc = mp.descendantsBySpend(txid, nOutputs)
  if txid in mp.entries:
    mp.removeTransaction(txid)
  for d in desc:
    if d in mp.entries:
      mp.removeTransaction(d)

proc removeRecursive*(mp: Mempool, tx: Transaction) =
  mp.removeRecursive(tx.txid(), tx.outputs.len)

# Remove transactions confirmed in a block
proc removeForBlock*(mp: Mempool, blk: Block) =
  ## Core CTxMemPool::removeForBlock (txmempool.cpp:405) + the
  ## DisconnectedBlockTransactions::removeForBlock ConnectTip pairs with it.
  ## Called for EVERY connected block from inside the chainstate connect (the
  ## mempoolConnectHook), under the chain lock:
  ##   * each block tx leaves the pool (its in-mempool children stay — they
  ##     now spend a confirmed output — with their ancestor state refreshed),
  ##   * every pool tx that spends an input a block tx spends is a CONFLICT
  ##     and leaves WITH ALL ITS DESCENDANTS (removeConflicts ->
  ##     removeRecursive; it used to drop only the direct conflict),
  ##   * each block tx leaves the disconnect pool.
  ## Sets blockSinceLastRollingFeeBump = true so GetMinFee decays the rolling
  ## floor after the next update interval (txmempool.cpp:426-427).
  mp.lastRollingFeeUpdate = mempoolUnixTime()
  mp.blockSinceLastRollingFeeBump = true
  # Nothing to do for an empty pool (IBD): skip hashing every tx.
  if mp.entries.len == 0 and mp.disconnectPool.len == 0:
    return

  var confirmed = initHashSet[TxId]()
  var childrenToRefresh: seq[TxId]
  for tx in blk.txs:
    let txid = tx.txid()
    confirmed.incl(txid)
    if txid in mp.entries:
      childrenToRefresh.add(mp.descendantsBySpend(txid, tx.outputs.len))
      mp.removeTransaction(txid)
    # Conflicts: pool txs spending an outpoint this block tx spends.
    for input in tx.inputs:
      if input.prevOut in mp.spentBy:
        let conflictTxid = mp.spentBy[input.prevOut]
        if conflictTxid != txid and conflictTxid in mp.entries:
          mp.removeRecursive(conflictTxid,
                             mp.entries[conflictTxid].tx.outputs.len)

  for c in childrenToRefresh:
    mp.refreshAncestorState(c)

  if mp.disconnectPool.len > 0:
    var kept: seq[Transaction]
    var keptBytes = 0
    for tx in mp.disconnectPool:
      if tx.txid() notin confirmed:
        kept.add(tx)
        keptBytes += serialize(tx).len
    mp.disconnectPool = kept
    mp.disconnectPoolBytes = keptBytes

proc addDisconnectedBlock*(mp: Mempool, blk: Block) =
  ## Core DisconnectTip -> DisconnectedBlockTransactions::AddTransactionsFromBlock.
  ## Blocks are disconnected tip-first, so each one's txs go IN FRONT of what is
  ## already queued: the pool stays earliest-confirmed first. Over
  ## MaxDisconnectedTxPoolBytes, the most recently confirmed txs are dropped
  ## (Core LimitMemoryUsage evicts the first-added, i.e. tip-most, entries).
  var txs: seq[Transaction]
  var bytes = 0
  for i, tx in blk.txs:
    if i == 0:
      continue  # coinbase never re-enters the pool
    txs.add(tx)
    bytes += serialize(tx).len
  if txs.len == 0:
    return
  mp.disconnectPool = txs & mp.disconnectPool
  mp.disconnectPoolBytes += bytes
  while mp.disconnectPoolBytes > MaxDisconnectedTxPoolBytes and
        mp.disconnectPool.len > 0:
    let dropped = mp.disconnectPool.pop()
    mp.disconnectPoolBytes -= serialize(dropped).len
    # Core removeRecursive's whatever spends a tx it gives up on.
    mp.removeRecursive(dropped)

proc isFinalAndMatureAtTip(mp: Mempool, tx: Transaction): bool =
  ## The removeForReorg filter Core builds in MaybeUpdateMempoolForReorg
  ## (validation.cpp:345-381): a pool tx survives only if, at tip+1, it is
  ## final (CheckFinalTxAtTip, BIP113), its BIP68 sequence locks are met
  ## (CheckSequenceLocksAtTip; in-pool parents count as height tip+1) and no
  ## confirmed coinbase it spends is immature.
  let tipHeight = mp.chainState.bestHeight
  let mtp = getMtpForHeight(mp.chainState.db, tipHeight)
  if not isFinalTx(tx, uint32(tipHeight + 1), mtp):
    return false
  for input in tx.inputs:
    if input.prevOut.txid in mp.entries:
      continue
    let utxo = mp.chainState.getUtxo(input.prevOut)
    if utxo.isNone:
      return false  # input gone: cannot stay (Core asserts this never happens)
    let coin = utxo.get()
    if coin.isCoinbase and
       (tipHeight + 1) - coin.height < int32(mp.params.coinbaseMaturity):
      return false
  proc lookupForSeqLock(op: OutPoint): Option[UtxoEntry] =
    let confirmed = mp.chainState.getUtxo(op)
    if confirmed.isSome:
      return confirmed
    if op.txid in mp.entries:
      return some(UtxoEntry(output: TxOut(), height: int32(tipHeight + 1),
                            isCoinbase: false))
    none(UtxoEntry)
  proc getMtpAt(h: int32): uint32 = getMtpForHeight(mp.chainState.db, h)
  checkSequenceLocksForTx(tx, lookupForSeqLock, tipHeight + 1, mtp, getMtpAt,
                          mp.params).isOk

proc removeForReorg*(mp: Mempool) =
  ## Core CTxMemPool::removeForReorg (txmempool.cpp:360) with the
  ## filter_final_and_mature predicate: every entry that is no longer valid at
  ## the new tip+1 leaves the pool with all its descendants.
  var drop: seq[TxId]
  for txid, entry in mp.entries:
    if not mp.isFinalAndMatureAtTip(entry.tx):
      drop.add(txid)
  for txid in drop:
    if txid in mp.entries:
      mp.removeRecursive(txid, mp.entries[txid].tx.outputs.len)

proc limitMempoolSize*(mp: Mempool) =
  ## Core LimitMempoolSize (validation.cpp:268): expire, then trim to size.
  mp.expire()
  mp.trimToSize()

proc trimToSize*(mp: Mempool) =
  ## Core TrimToSize: evict the worst chunk (worstMainChunk) until the pool's
  ## dynamic memory usage fits -maxmempool.
  while mp.entries.len > 0 and mp.dynamicMemoryUsage() > mp.maxSize:
    mp.evictLowestFee()

proc hasInPoolChild(mp: Mempool, txid: TxId): bool =
  let e = mp.entries[txid]
  for vout in 0 ..< e.tx.outputs.len:
    let op = OutPoint(txid: txid, vout: uint32(vout))
    if op in mp.spentBy and mp.spentBy[op] in mp.entries:
      return true
  false

proc addUnbroadcast*(mp: Mempool, txid: TxId) =
  ## Core CTxMemPool::AddUnbroadcastTx: only a tx that is in the pool.
  if txid in mp.entries:
    mp.unbroadcast.incl(txid)

proc removeUnbroadcast*(mp: Mempool, txid: TxId) =
  mp.unbroadcast.excl(txid)

proc isUnbroadcast*(mp: Mempool, txid: TxId): bool =
  txid in mp.unbroadcast

proc inPoolParents*(mp: Mempool, txid: TxId): seq[TxId] =
  ## Distinct in-pool parents (txs whose outputs `txid` spends), input order.
  if txid notin mp.entries:
    return
  for input in mp.entries[txid].tx.inputs:
    let p = input.prevOut.txid
    if p in mp.entries and p notin result:
      result.add(p)

proc txidByteCmp(a, b: TxId): int =
  ## uint256::operator< : memcmp over the internal-order bytes.
  let x = array[32, byte](a)
  let y = array[32, byte](b)
  for i in 0 ..< 32:
    if x[i] != y[i]:
      return int(x[i]) - int(y[i])
  0

proc inPoolChildren*(mp: Mempool, txid: TxId): seq[TxId] =
  ## Distinct in-pool children, found through the spentBy index, ordered like
  ## Core's CTxMemPool::GetChildren (sorted by CompareIteratorByHash).
  if txid notin mp.entries:
    return
  for vout in 0 ..< mp.entries[txid].tx.outputs.len:
    let op = OutPoint(txid: txid, vout: uint32(vout))
    if op in mp.spentBy:
      let c = mp.spentBy[op]
      if c in mp.entries and c notin result:
        result.add(c)
  result.sort(txidByteCmp)

proc descendantTotals*(mp: Mempool, txid: TxId): tuple[count: int, vsize: int, modFee: int64] =
  ## Core GetCountWithDescendants / GetSizeWithDescendants /
  ## GetModFeesWithDescendants: the tx itself plus every in-pool descendant.
  var seen = initHashSet[TxId]()
  var stack = @[txid]
  while stack.len > 0:
    let cur = stack.pop()
    if cur in seen or cur notin mp.entries:
      continue
    seen.incl(cur)
    result.count.inc
    result.vsize += (mp.entries[cur].weight + 3) div 4
    result.modFee += mp.getModifiedFee(cur)
    for c in mp.inPoolChildren(cur):
      stack.add(c)

type ChunkInfo* = tuple[fee: int64, weight: int64]

proc clusterChunks*(mp: Mempool, seed: TxId): Table[TxId, ChunkInfo] =
  ## Map every member of `seed`'s cluster to the (modified fee, weight) of the
  ## linearization chunk it falls in (Core getmempoolentry fees.chunk /
  ## chunkweight). Linearization is the ancestor-set-feerate greedy: repeatedly
  ## take the highest-feerate ancestor-closed remaining set, then merge a chunk
  ## into its predecessor while it pays strictly more (the feerate diagram).
  let members = mp.clusterMembers(seed)
  var remaining = initHashSet[TxId]()
  for m in members:
    remaining.incl(m)
  var fee = initTable[TxId, int64]()
  var size = initTable[TxId, int64]()
  for m in members:
    fee[m] = mp.getModifiedFee(m)
    let e = mp.entries[m]
    size[m] = clusterSizeContribution(e.weight, e.sigopCost)
  type Chunk = object
    txs: seq[TxId]
    fee, size: int64
  var chunks: seq[Chunk]
  while remaining.len > 0:
    var best: Chunk
    var haveBest = false
    for m in members:
      if m notin remaining:
        continue
      var anc = initHashSet[TxId]()
      var stack = @[m]
      while stack.len > 0:
        let cur = stack.pop()
        if cur in anc or cur notin remaining:
          continue
        anc.incl(cur)
        for par in mp.inPoolParents(cur):
          stack.add(par)
      var c = Chunk()
      for t in anc:
        c.txs.add(t)
        c.fee += fee[t]
        c.size += size[t]
      if not haveBest or c.fee * best.size > best.fee * c.size or
         (c.fee * best.size == best.fee * c.size and c.size < best.size):
        best = c
        haveBest = true
    for t in best.txs:
      remaining.excl(t)
    chunks.add(best)
    while chunks.len >= 2 and
          chunks[^1].fee * chunks[^2].size > chunks[^2].fee * chunks[^1].size:
      let last = chunks.pop()
      chunks[^1].txs.add(last.txs)
      chunks[^1].fee += last.fee
      chunks[^1].size += last.size
  for c in chunks:
    for t in c.txs:
      result[t] = (fee: c.fee, weight: c.size)

type TrimFrac = tuple[fee, size: int64]

proc trimBetter(a, b: TrimFrac): bool =
  ## Core FeeFrac operator<=> (util/feefrac.h:178-183): a > b by feerate,
  ## and at equal feerate the SMALLER size is the greater one.
  let x = a.fee * b.size
  let y = b.fee * a.size
  if x != y: x > y else: a.size < b.size

proc trimLess(a, b: TrimFrac): bool =
  ## Core FeeFrac operator< (util/feefrac.h:178-183), the Trim heap's cmp_fn.
  trimBetter(b, a)

proc trimReorgClusters*(mp: Mempool, readded: seq[TxId]) =
  ## Core UpdateTransactionsFromBlock (txmempool.cpp:91-118) -> TxGraph::Trim()
  ## (txgraph.cpp:3285-3533), with the GroupClusters pass Trim runs first
  ## (txgraph.cpp:1856-2065). `readded` is Core's vHashUpdate: every tx the
  ## reorg re-accepted, in acceptance order.
  ##
  ## UpdateTransactionsFromBlock walks `readded` in reverse and queues a
  ## dependency for every in-pool spend of each tx's outputs (m_deps_to_add).
  ## Trim works on the PRE-MERGE clusters, i.e. without those dependencies.
  ## Each pre-merge cluster is linearized and chunked, and every tx carries its
  ## chunk's feerate (AppendTrimData, txgraph.cpp:1398-1436) plus an implicit
  ## dependency on its predecessor in that linearization. Txs then leave a
  ## max-heap ordered by chunk FeeFrac (cmp_fn, txgraph.cpp:3336-3341) once all
  ## their dependencies are included. A tx is kept if the would-be cluster it
  ## joins stays within the count and size limits, and skipped otherwise
  ## (txgraph.cpp:3485-3497). A skipped tx never satisfies its dependents, so
  ## they are dropped too (txgraph.cpp:3518-3527).
  ##
  ## Core has no rule for equal FeeFracs. The survivor among them falls out of
  ## libstdc++'s std::sort (GroupClusters' an_deps / an_clusters, Trim's
  ## deps_by_child / deps_by_parent) and std heap algorithms over equal keys,
  ## so this port runs the same steps on the same keys with the same
  ## algorithms (cxxorder.nim). The keys are Core's GraphIndex (here
  ## MempoolEntry.graphIndex, insertion order) and Cluster::m_sequence (here the
  ## highest graphIndex in the pre-merge cluster, i.e. when it last changed).
  ## Both stand-ins are exact for a pool without earlier removals, which is what
  ## the KB-192 tie cases measure. After removals Core compacts GraphIndexes
  ## (txgraph.cpp Compact), which this does not model.
  var readdedSet = initHashSet[TxId]()
  for t in readded: readdedSet.incl(t)
  # m_deps_to_add, in the order UpdateTransactionsFromBlock adds them: one per
  # spent outpoint (mapNextTx), parents in reverse acceptance order.
  var addDeps: seq[(TxId, TxId)]
  for k in countdown(readded.high, 0):
    let p = readded[k]
    if p notin mp.entries:
      continue
    for vout in 0 ..< mp.entries[p].tx.outputs.len:
      let op = OutPoint(txid: p, vout: uint32(vout))
      if op in mp.spentBy and mp.spentBy[op] in mp.entries:
        addDeps.add((p, mp.spentBy[op]))
  if addDeps.len == 0:
    return
  # Every tx in a would-be cluster, indexed in graphIndex order, so comparing
  # indices compares GraphIndexes.
  var members: seq[TxId]
  var seenM = initHashSet[TxId]()
  for (p, _) in addDeps:
    if p notin seenM:
      for m in mp.clusterMembers(p):
        if m notin seenM:
          seenM.incl(m)
          members.add(m)
  members.sort(proc(a, b: TxId): int =
    cmp(mp.entries[a].graphIndex, mp.entries[b].graphIndex))
  let n = members.len
  var idx = initTable[TxId, int]()
  for i, m in members: idx[m] = i
  let countLimit = mp.clusterLimit
  let sizeLimit = mp.maxClusterSizeWeight()
  var fr = newSeq[TrimFrac](n)
  var oldParents = newSeq[seq[int]](n)   # dependencies present before m_deps_to_add
  for i, m in members:
    let e = mp.entries[m]
    fr[i] = (int64(e.fee) + mp.getFeeDelta(m), clusterSizeContribution(e.weight, e.sigopCost))
    for input in e.tx.inputs:
      let p = input.prevOut.txid
      if p in idx and idx[p] notin oldParents[i] and
         not (p in readdedSet and m notin readdedSet):
        oldParents[i].add(idx[p])
  # Pre-merge clusters: connected components over the old dependencies.
  var comp = newSeq[int](n)
  for i in 0 ..< n: comp[i] = i
  proc root(x: int): int =
    var r = x
    while comp[r] != r: r = comp[r]
    r
  for i in 0 ..< n:
    for p in oldParents[i]:
      let a = root(i)
      let b = root(p)
      if a != b: comp[a] = b
  var groups = initTable[int, seq[int]]()
  for i in 0 ..< n: groups.mgetOrPut(root(i), @[]).add(i)
  # Linearize a pre-merge cluster (ancestor-set selection; optimal for the
  # small shapes a reorg re-add produces) and chunk it like Core's
  # ChunkLinearization: merge while the new chunk has a strictly higher
  # feerate. Only clusters in an oversized group need this (AppendTrimData).
  var chunkFr = newSeq[TrimFrac](n)
  var clSeq = initTable[int, int]()      # pre-merge cluster root -> m_sequence stand-in
  for r, g in groups: clSeq[r] = max(g)
  proc linearize(r: int): seq[int] =
    let g = groups[r]
    var remaining = initHashSet[int]()
    for i in g: remaining.incl(i)
    var order: seq[int]
    while remaining.len > 0:
      var best = -1
      var bestSet: seq[int]
      var bestFr: TrimFrac
      for i in g:
        if i notin remaining: continue
        var anc: seq[int]
        var stack = @[i]
        var seen = initHashSet[int]()
        while stack.len > 0:
          let c = stack.pop()
          if c in seen or c notin remaining: continue
          seen.incl(c)
          anc.add(c)
          for p in oldParents[c]: stack.add(p)
        var f: TrimFrac = (0'i64, 0'i64)
        for a in anc: f = (f.fee + fr[a].fee, f.size + fr[a].size)
        if best < 0 or trimBetter(f, bestFr):
          best = i
          bestSet = anc
          bestFr = f
      # Emit the ancestor set parents-first.
      var depth = initTable[int, int]()
      proc depthOf(x: int): int =
        if x in depth: return depth[x]
        var d = 0
        for p in oldParents[x]:
          if p in remaining: d = max(d, depthOf(p) + 1)
        depth[x] = d
        d
      bestSet.sort(proc(a, b: int): int =
        let da = depthOf(a)
        let db = depthOf(b)
        if da != db: cmp(da, db) else: cmp(a, b))
      for a in bestSet:
        order.add(a)
        remaining.excl(a)
    var chunks: seq[(seq[int], TrimFrac)]
    for i in order:
      var c = (@[i], fr[i])
      while chunks.len > 0 and
            c[1].fee * chunks[^1][1].size > chunks[^1][1].fee * c[1].size:
        let last = chunks.pop()
        c = (last[0] & c[0], (last[1].fee + c[1].fee, last[1].size + c[1].size))
      chunks.add(c)
    for (txs, f) in chunks:
      for t in txs: chunkFr[t] = f
    order
  # GroupClusters (txgraph.cpp:1856-2065): an_clusters / an_deps, union-find
  # over the clusters each dependency joins, then both re-sorted by the
  # representative's sequence. The re-sorts compare equal keys, so their
  # permutation is libstdc++'s and decides m_deps_to_add's order in Trim.
  type AnCl = tuple[cl, sq: int]
  type AnDep = tuple[p, c, sq: int]
  var anCl: seq[AnCl]
  var anDeps: seq[AnDep]
  for (p, c) in addDeps:
    let ip = idx[p]
    let ic = idx[c]
    let pc = root(ip)
    let cc = root(ic)
    anCl.add((pc, clSeq[pc]))
    if cc != pc: anCl.add((cc, clSeq[cc]))
    anDeps.add((ip, ic, clSeq[cc]))
  let clLess: CxxLess[AnCl] = proc(a, b: AnCl): bool = a.sq < b.sq
  let depLess: CxxLess[AnDep] = proc(a, b: AnDep): bool = a.sq < b.sq
  cxxSort(anCl, clLess)
  var uniq: seq[AnCl]
  for x in anCl:
    if uniq.len == 0 or uniq[^1] != x: uniq.add(x)
  anCl = uniq
  cxxSort(anDeps, depLess)
  var pdSeq = newSeq[int](anCl.len)
  var pdParent = newSeq[int](anCl.len)
  var pdRank = newSeq[int](anCl.len)
  for i in 0 ..< anCl.len:
    pdSeq[i] = anCl[i].sq
    pdParent[i] = i
  proc locate(sq: int): int = lowerBound(pdSeq, sq)
  proc findRoot(x0: int): int =
    var x = x0
    while pdParent[x] != x:
      let par = pdParent[x]
      pdParent[x] = pdParent[par]
      x = par
    x
  proc unite(a, b: int): int =
    var r1 = findRoot(a)
    var r2 = findRoot(b)
    if r1 == r2: return r1
    if pdRank[r1] < pdRank[r2]: swap(r1, r2)
    pdParent[r2] = r1
    if pdRank[r1] == pdRank[r2]: inc pdRank[r1]
    r1
  var lastChl = -1
  var lastPart = -1
  for d in anDeps:
    let pc = root(d.p)
    let cc = root(d.c)
    if pc == cc: continue
    if cc == lastChl:
      lastPart = unite(locate(clSeq[pc]), lastPart)
    else:
      lastChl = cc
      lastPart = unite(locate(clSeq[pc]), locate(clSeq[cc]))
  var di = 0
  for i in 0 ..< anCl.len:
    let repSq = pdSeq[findRoot(i)]
    anCl[i].sq = repSq
    while di < anDeps.len:
      if clSeq[root(anDeps[di].c)] > pdSeq[i]: break
      anDeps[di].sq = repSq
      inc di
  cxxSort(anDeps, depLess)
  cxxSort(anCl, clLess)
  # Trim, one would-be cluster (group) at a time.
  let heapLess: CxxLess[int] = proc(a, b: int): bool = trimLess(chunkFr[a], chunkFr[b])
  let byChild: CxxLess[(int, int)] = proc(a, b: (int, int)): bool = a[1] < b[1]
  let byParent: CxxLess[(int, int)] = proc(a, b: (int, int)): bool = a[0] < b[0]
  var included = newSeq[bool](n)
  var trimmed = newSeq[bool](n)
  var ci = 0
  var dj = 0
  while ci < anCl.len:
    let rep = anCl[ci].sq
    var clusters: seq[int]
    while ci < anCl.len and anCl[ci].sq == rep:
      clusters.add(anCl[ci].cl)
      inc ci
    var groupDeps: seq[(int, int)]
    while dj < anDeps.len and anDeps[dj].sq == rep:
      groupDeps.add((anDeps[dj].p, anDeps[dj].c))
      inc dj
    var count = 0
    var total = 0'i64
    for cl in clusters:
      for t in groups[cl]:
        inc count
        total += fr[t].size
    if count <= countLimit and total <= sizeLimit:
      continue
    var td: seq[int]
    var depsByChild: seq[(int, int)]
    for cl in clusters:
      let order = linearize(cl)
      for k, t in order:
        td.add(t)
        if k > 0: depsByChild.add((order[k - 1], t))
    td.sort()
    for t in td: trimmed[t] = true
    depsByChild.add(groupDeps)
    cxxSort(depsByChild, byChild)
    var parentOff = initTable[int, int]()
    var parentCnt = initTable[int, int]()
    var left = initTable[int, int]()
    var heap: seq[int]
    var pos = 0
    for t in td:
      parentOff[t] = pos
      var cnt = 0
      while pos < depsByChild.len and depsByChild[pos][1] == t:
        inc cnt
        inc pos
      parentCnt[t] = cnt
      left[t] = cnt
      if cnt == 0 and fr[t].size <= sizeLimit: heap.add(t)
    var depsByParent = depsByChild
    cxxSort(depsByParent, byParent)
    var childOff = initTable[int, int]()
    var childCnt = initTable[int, int]()
    pos = 0
    for t in td:
      childOff[t] = pos
      var cnt = 0
      while pos < depsByParent.len and depsByParent[pos][0] == t:
        inc cnt
        inc pos
      childCnt[t] = cnt
    cxxMakeHeap(heap, 0, heap.len, heapLess)
    var uf = newSeq[int](n)
    var ufCount = newSeq[int](n)
    var ufSize = newSeq[int64](n)
    proc find(x0: int): int =
      var x = x0
      while uf[x] != x:
        let par = uf[x]
        uf[x] = uf[par]
        x = par
      x
    while heap.len > 0:
      let e = cxxPopHeap(heap, heapLess)
      uf[e] = e
      ufCount[e] = 1
      ufSize[e] = fr[e].size
      var cur: seq[int]
      for k in parentOff[e] ..< parentOff[e] + parentCnt[e]:
        cur.add(find(depsByChild[k][0]))
      cur.sort()
      var uniqueReps: seq[int]
      for r in cur:
        if uniqueReps.len == 0 or uniqueReps[^1] != r: uniqueReps.add(r)
      cur = uniqueReps
      var newCount = 1
      var newSize = fr[e].size
      for r in cur:
        newCount += ufCount[r]
        newSize += ufSize[r]
      if newCount > countLimit or newSize > sizeLimit:
        continue
      var r = e
      for c in cur:
        var r1 = find(c)
        var r2 = find(r)
        if r1 != r2:
          if ufCount[r1] < ufCount[r2]: swap(r1, r2)
          uf[r2] = r1
          ufSize[r1] += ufSize[r2]
          ufCount[r1] += ufCount[r2]
        r = r1
      included[e] = true
      for k in childOff[e] ..< childOff[e] + childCnt[e]:
        let c = depsByParent[k][1]
        dec left[c]
        if left[c] == 0:
          heap.add(c)
          cxxPushHeap(heap, heapLess)
  # Drop everything Trim did not include, descendants first.
  var drop: seq[int]
  for i in 0 ..< n:
    if trimmed[i] and not included[i]: drop.add(i)
  drop.sort(proc(a, b: int): int =
    cmp(mp.entries[members[b]].ancestorCount, mp.entries[members[a]].ancestorCount))
  for i in drop:
    mp.removeTransaction(members[i])

proc maybeUpdateMempoolForReorg*(mp: Mempool, addToMempool: bool = true) =
  ## Core MaybeUpdateMempoolForReorg (validation.cpp:294-386), run under the
  ## chain lock after InvalidateBlock's each DisconnectTip and once at the end
  ## of a reorg:
  ##   1. re-accept the disconnect pool EARLIEST FIRST with bypass_limits
  ##      (no fee floor / size limit, every other check); a tx that fails is
  ##      removeRecursive'd so its in-pool descendants (e.g. a child of a tx
  ##      the new branch double-spent) go too; a re-added tx's in-pool
  ##      descendants are kept and their ancestor state refreshed
  ##      (UpdateTransactionsFromBlock);
  ##   2. removeForReorg: drop non-final / BIP68-locked / immature-coinbase
  ##      spends at the new tip+1, with descendants;
  ##   3. LimitMempoolSize.
  let queued = mp.disconnectPool
  var readded: seq[TxId]
  mp.disconnectPool.setLen(0)
  mp.disconnectPoolBytes = 0
  if addToMempool and queued.len > 0 and not mp.reorgCryptoReady:
    try:
      mp.reorgCrypto = newCryptoEngine()
      mp.reorgCryptoReady = true
    except CatchableError:
      discard
  for tx in queued:
    let txid = tx.txid()
    var accepted = txid in mp.entries
    if not accepted and addToMempool and mp.reorgCryptoReady:
      var args = defaultAtmpArgs()
      args.bypassLimits = true
      var r: MempoolResult[TxId]
      try:
        r = mp.acceptTransaction(tx, mp.reorgCrypto, args)
        accepted = r.isOk
      except CatchableError:
        accepted = false
      if accepted:
        let desc = mp.descendantsBySpend(txid, tx.outputs.len)
        for d in desc:
          mp.refreshAncestorState(d)
        readded.add(txid)
    if not accepted:
      mp.removeRecursive(txid, tx.outputs.len)
  # Core UpdateTransactionsFromBlock(vHashUpdate): enforce cluster limits on
  # the clusters the re-added txs merged with their in-mempool children.
  mp.trimReorgClusters(readded)
  mp.removeForReorg()
  mp.limitMempoolSize()

proc attachToChainState*(mp: Mempool) {.gcsafe, raises: [].} =
  ## Install the chainstate hooks that keep this pool consistent with the
  ## active chain from inside every connect / disconnect / reorg, under the
  ## chain lock (see ChainState.mempoolConnectHook).
  if mp.chainState == nil:
    return
  let pool = mp
  mp.chainState.mempoolConnectHook = proc(blk: Block) {.gcsafe, raises: [].} =
    try:
      {.cast(gcsafe).}:
        pool.removeForBlock(blk)
    except Exception:
      discard
  mp.chainState.mempoolDisconnectHook = proc(blk: Block) {.gcsafe, raises: [].} =
    try:
      {.cast(gcsafe).}:
        pool.addDisconnectedBlock(blk)
    except Exception:
      discard
  mp.chainState.mempoolUpdateHook = proc() {.gcsafe, raises: [].} =
    try:
      {.cast(gcsafe).}:
        pool.maybeUpdateMempoolForReorg(true)
    except Exception:
      discard

# Re-admit transactions that came back from a disconnected block during a reorg.
# Mirrors Bitcoin Core's `MaybeUpdateMempoolForReorg`
# (validation.cpp::DisconnectTip → DisconnectedBlockTransactions → mempool
# re-validation), and the camlcoin reference at
# `lib/sync.ml:2354-2363`.  Pattern B closure for nimrod (see
# CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md).
#
# Each tx is fed back through `acceptTransaction`, which re-runs all the
# normal mempool admit checks (signatures, BIP-68 sequence locks,
# coinbase maturity at the new tip height, fee/size policy, RBF
# conflicts, ...).  Failures are silently dropped — the tx simply
# disappears from the mempool, exactly like Core.  Returns the count
# successfully re-admitted so callers can log a single summary line.
proc blockDisconnected*(mp: Mempool, txs: seq[Transaction],
                        crypto: CryptoEngine): int =
  ## Re-admit non-coinbase transactions from a disconnected block.
  ##
  ## txs MUST already exclude coinbase transactions — caller is responsible.
  ## See `chainstate.handleReorg` (3-arg overload) for the canonical source.
  result = 0
  for tx in txs:
    let txid = tx.txid()
    # Already in mempool (e.g. arrived via P2P relay during the reorg
    # window) — skip; acceptTransaction would reject with "already in
    # mempool" anyway, but doing the cheap check first avoids the noise.
    if txid in mp.entries:
      continue
    let res = mp.acceptTransaction(tx, crypto)
    if res.isOk:
      inc result

# Get transactions sorted by fee rate
proc getTransactionsByFeeRate*(mp: Mempool, maxWeight: int): seq[MempoolEntry] =
  ## Get transactions sorted by ancestor fee rate (highest first)
  ## Limited by total weight

  # Collect all entries
  var entries: seq[MempoolEntry]
  for entry in mp.entries.values:
    entries.add(entry)

  # Sort by ancestor fee rate (ancestor fee / ancestor vbytes).
  # FIX-72 parity (mirrors rustoshi mempool.rs:2379 get_sorted_for_mining):
  # fold each entry's OWN prioritisetransaction delta into the rank so an
  # operator-prioritised tx surfaces ahead of equally-feed peers.  Core does
  # this via SetTransactionFee(*it, GetModifiedFee()) in PrioritiseTransaction
  # (txmempool.cpp:642).  We have no cached per-entry modified fee, so read the
  # live feeDeltas map here.  Full ancestor-delta aggregation (a parent's delta
  # raising a descendant's ancestor-score) is the W106 G8 follow-up and is NOT
  # done here — only the entry's own delta folds into its own ancestor fee.
  # An un-prioritised entry has delta 0, so its rank is byte-identical to before.
  entries.sort(proc(a, b: MempoolEntry): int =
    let aFee = float64(int64(a.ancestorFee) + mp.getFeeDelta(a.txid))
    let bFee = float64(int64(b.ancestorFee) + mp.getFeeDelta(b.txid))
    let aRate = aFee / (float64(a.ancestorWeight) / 4.0)
    let bRate = bFee / (float64(b.ancestorWeight) / 4.0)
    if aRate > bRate: -1
    elif aRate < bRate: 1
    else: 0
  )

  # Select transactions up to maxWeight
  var totalWeight = 0
  for entry in entries:
    if totalWeight + entry.weight <= maxWeight:
      result.add(entry)
      totalWeight += entry.weight

# ============================================================================
# Rolling Minimum Fee Rate — CTxMemPool::GetMinFee / trackPackageRemoved
# Bitcoin Core: txmempool.cpp:829-859
# ============================================================================

proc trackPackageRemoved*(mp: Mempool, removedFeeRateSatKvB: float64) =
  ## Bump the rolling minimum fee when a package is evicted by TrimToSize.
  ## Core reference: txmempool.cpp:853-859
  ##
  ## Gate: only bump if the removed rate exceeds the current floor.
  ## Sets blockSinceLastRollingFeeBump = false so decay is paused until
  ## the next block is mined.
  if removedFeeRateSatKvB > mp.rollingMinimumFeeRate:
    mp.rollingMinimumFeeRate = removedFeeRateSatKvB
    mp.blockSinceLastRollingFeeBump = false

proc getMinFee*(mp: Mempool): float64 =
  ## Compute the current minimum fee rate for mempool admission (sat/kvB).
  ## Mirrors CTxMemPool::GetMinFee(sizelimit), txmempool.cpp:829-851.
  ##
  ## When no eviction has bumped the floor (rollingMinimumFeeRate == 0) OR
  ## a block has not been mined since the last bump, return the raw rolling
  ## value immediately (no decay yet).
  ##
  ## Once blockSinceLastRollingFeeBump is true the fee decays exponentially
  ## with a 12-hour halflife.  The halflife is accelerated when the pool is
  ## less than half-full (÷2) or less than quarter-full (÷4) — this lets
  ## the floor drop faster when there's plenty of room.
  ##
  ## The floor is cleared to zero when it falls below half of the configured
  ## incrementalRelayFeeRate.  The returned value is always at least
  ## incrementalRelayFeeRate when non-zero.
  if not mp.blockSinceLastRollingFeeBump or mp.rollingMinimumFeeRate == 0:
    # No block yet or no eviction floor: Core returns CFeeRate(llround(rate)).
    return round(mp.rollingMinimumFeeRate) / 1000.0

  let now = mempoolUnixTime()
  if now > mp.lastRollingFeeUpdate + 10:
    var halflife = float64(RollingFeeHalflife)
    # Accelerate decay when pool is far below its size limit (Core compares
    # DynamicMemoryUsage(), not the byte total).
    let usage = mp.dynamicMemoryUsage()
    if usage < mp.maxSize div 4:
      halflife = halflife / 4.0
    elif usage < mp.maxSize div 2:
      halflife = halflife / 2.0

    let elapsed = float64(now - mp.lastRollingFeeUpdate)
    mp.rollingMinimumFeeRate = mp.rollingMinimumFeeRate / pow(2.0, elapsed / halflife)
    mp.lastRollingFeeUpdate = now

    # Clear floor when it drops below half of incrementalRelayFeeRate
    if mp.rollingMinimumFeeRate < mp.incrementalRelayFeeRate / 2.0:
      mp.rollingMinimumFeeRate = 0.0
      return 0.0

  # max(CFeeRate(llround(rolling)), incremental), both in sat/kvB -> sat/vB
  max(round(mp.rollingMinimumFeeRate), mp.incrementalRelayFeeRate) / 1000.0

proc txidAfter(a, b: TxId): bool =
  ## Core's mempool fallback order (txmempool.cpp:183-187): Txid operator<=>,
  ## a memcmp of the stored hash bytes.
  let x = array[32, byte](a)
  let y = array[32, byte](b)
  for i in 0 ..< 32:
    if x[i] != y[i]:
      return x[i] > y[i]
  false

proc worstMainChunk*(mp: Mempool): tuple[txs: seq[TxId], fee, size: int64] =
  ## Core TxGraph::GetWorstMainChunk (txgraph.cpp:3258-3283): the last entry
  ## of the main chunk index.  Every cluster is linearized and chunked
  ## (chunkLinearization), and chunks are ordered as CompareMainTransactions
  ## (txgraph.cpp:492-523) orders them: by chunk feerate, then by the size of
  ## the run of equal-feerate chunks up to and including this one within its
  ## cluster (larger is worse), then by the greatest txid in the chunk
  ## (greater is worse).  Fees are modified fees, sizes sigop-adjusted weight.
  ## A cluster's chunks fall in feerate, so the worst chunk is always the
  ## low-feerate tail of its cluster, never a parent without its descendants.
  # Clusters: union-find over in-pool parent links.
  var ids: seq[TxId]
  var pos = initTable[TxId, int]()
  for txid in mp.entries.keys:
    pos[txid] = ids.len
    ids.add(txid)
  var up = newSeq[int](ids.len)
  for i in 0 ..< ids.len: up[i] = i
  proc find(x0: int): int =
    var x = x0
    while up[x] != x:
      up[x] = up[up[x]]
      x = up[x]
    x
  for i, txid in ids:
    for input in mp.entries[txid].tx.inputs:
      let p = pos.getOrDefault(input.prevOut.txid, -1)
      if p >= 0:
        let a = find(i)
        let b = find(p)
        if a != b: up[a] = b
  var clusters = initTable[int, seq[TxId]]()
  for i, txid in ids:
    clusters.mgetOrPut(find(i), @[]).add(txid)
  var found = false
  var worstPrefix = 0'i64
  var worstMax: TxId
  for members in clusters.values:
    var prefixFee = 0'i64
    var prefixSize = 0'i64
    for ch in chunkLinearization(mp.chunkTxsOf(members)):
      # Core: restart the equal-feerate run when this chunk's feerate is
      # strictly lower than the run's, otherwise extend it.
      if prefixSize == 0 or ch.fee * prefixSize < prefixFee * ch.size:
        prefixFee = ch.fee
        prefixSize = ch.size
      else:
        prefixFee += ch.fee
        prefixSize += ch.size
      var maxTxid = members[ch.txs[0]]
      for k in ch.txs:
        if txidAfter(members[k], maxTxid):
          maxTxid = members[k]
      var worse = not found
      if found:
        let x = ch.fee * result.size
        let y = result.fee * ch.size
        worse =
          if x != y: x < y
          elif prefixSize != worstPrefix: prefixSize > worstPrefix
          else: txidAfter(maxTxid, worstMax)
      if worse:
        found = true
        result.txs.setLen(0)
        for k in ch.txs:
          result.txs.add(members[k])
        result.fee = ch.fee
        result.size = ch.size
        worstPrefix = prefixSize
        worstMax = maxTxid

proc evictLowestFee*(mp: Mempool) =
  ## One step of Core CTxMemPool::TrimToSize (txmempool.cpp:861-906): remove
  ## the worst chunk and raise the rolling minimum fee to its feerate plus the
  ## incremental relay feerate.
  if mp.entries.len == 0:
    return
  let worst = mp.worstMainChunk()
  # Core ToFeePerVSize + CFeeRate(fee, vsize): whole sat/kvB.
  let vsize = (worst.size + 3) div 4
  let removedRateSatKvB =
    if vsize > 0: float64(worst.fee * 1000 div vsize) else: 0.0
  mp.trackPackageRemoved(removedRateSatKvB + mp.incrementalRelayFeeRate)
  for txid in worst.txs:
    mp.removeTransaction(txid, evictEphemeral = false)

# Select transactions for a new block
proc selectTransactionsForBlock*(mp: Mempool, maxWeight: int = MaxBlockWeight): seq[Transaction] =
  ## Ancestor-feerate list, capped by maxWeight. Not used for block templates:
  ## buildBlockTemplate packages by ancestor feerate and emits parents first.
  let entries = mp.getTransactionsByFeeRate(maxWeight)
  for entry in entries:
    result.add(entry.tx)

# Expire old transactions and their descendants.
# Core reference: txmempool.cpp:811-827 — Expire() calls CalculateDescendants
# on each expired tx and removes the whole stage (expired + all descendants).
proc expire*(mp: Mempool, maxAgeOverride: int = -1) =
  ## Remove transactions older than the configured expiry (default 336 hours = 14 days).
  ## Also removes all descendants of expired transactions.
  ## maxAgeOverride: if >= 0, override expiryHours for this call (for testing).
  ## Core reference: CTxMemPool::Expire, txmempool.cpp:811-827.
  let hours = if maxAgeOverride >= 0: maxAgeOverride else: mp.expiryHours
  let cutoff = mempoolTime() - initDuration(hours = hours)

  # Collect directly-expired txids
  var directlyExpired: seq[TxId]
  for txid, entry in mp.entries:
    if entry.timeAdded < cutoff:
      directlyExpired.add(txid)

  # For each expired tx, also collect all descendants (they must go too).
  # Use a set to deduplicate across multiple expired roots.
  var toRemove: HashSet[TxId]
  for txid in directlyExpired:
    toRemove.incl(txid)
    let descendants = mp.calculateDescendants(txid)
    for descTxid in descendants:
      toRemove.incl(descTxid)

  for txid in toRemove:
    if txid in mp.entries:
      mp.removeTransaction(txid, evictEphemeral = false)

# Update ancestor fees after a transaction is added/removed
proc updateDescendantFees*(mp: Mempool, txid: TxId) =
  ## Update ancestor fees for all descendants of a transaction
  ## Called after a parent is added or removed

  var toUpdate: seq[TxId]

  # Find direct children
  for otherTxid, entry in mp.entries:
    for input in entry.tx.inputs:
      if input.prevOut.txid == txid:
        toUpdate.add(otherTxid)
        break

  # Update each child
  for childTxid in toUpdate:
    if childTxid in mp.entries:
      var entry = mp.entries[childTxid]
      let (ancestorFee, ancestorWeight) = mp.calculateAncestorFeesAndWeight(
        entry.tx, entry.fee, entry.weight)
      entry.ancestorFee = ancestorFee
      entry.ancestorWeight = ancestorWeight
      mp.entries[childTxid] = entry

      # Recursively update grandchildren
      mp.updateDescendantFees(childTxid)

# ============================================================================
# Replace-by-Fee (BIP125)
# Reference: Bitcoin Core src/util/rbf.h, src/util/rbf.cpp, src/policy/rbf.cpp
# ============================================================================

proc signalsOptInRBF*(tx: Transaction): bool =
  ## Gate 1 — BIP-125 opt-in RBF signaling.
  ## A transaction signals opt-in RBF when at least one input has
  ## nSequence <= MAX_BIP125_RBF_SEQUENCE (0xfffffffd).
  ## UNSIGNED comparison: 0xfffffffd < 0xfffffffe < 0xffffffff (SEQUENCE_FINAL).
  ## Reference: Bitcoin Core src/util/rbf.cpp SignalsOptInRBF()
  for input in tx.inputs:
    if input.sequence <= MaxBip125RbfSequence:
      return true
  false

proc isRbfOptIn*(mp: Mempool, tx: Transaction): bool =
  ## Check whether tx opts in to RBF, considering both the tx itself and
  ## any in-mempool ancestors (Gate 1 + Gate 2).
  ## Reference: Bitcoin Core src/policy/rbf.cpp IsRBFOptIn()
  ##
  ## Gate 1: tx itself signals (any input nSequence <= 0xfffffffd).
  ## Gate 2: any unconfirmed ancestor in the mempool signals.
  ## Full-RBF mode (fullRbf=true): always returns true.
  if mp.fullRbf:
    return true
  # Gate 1: direct signaling
  if signalsOptInRBF(tx):
    return true
  # Gate 2: ancestor inheritance — walk mempool ancestors of tx
  let ancestors = mp.calculateAncestors(tx)
  for ancestorTxid in ancestors:
    if ancestorTxid in mp.entries:
      if signalsOptInRBF(mp.entries[ancestorTxid].tx):
        return true
  false

proc findConflicts*(mp: Mempool, tx: Transaction): HashSet[TxId] =
  ## Find all mempool transactions that conflict with tx (spend the same inputs)
  ## Full RBF: all mempool transactions are replaceable regardless of signaling
  result = initHashSet[TxId]()
  for input in tx.inputs:
    if input.prevOut in mp.spentBy:
      result.incl(mp.spentBy[input.prevOut])

proc getAllConflictsWithDescendants*(mp: Mempool, conflicts: HashSet[TxId]): HashSet[TxId] =
  ## Get all conflicts and their descendants (transactions that would be evicted).
  ##
  ## Core GetEntriesForConflicts (policy/rbf.cpp) calls
  ## CalculateDescendants(it, all_conflicts) once per direct conflict with ONE
  ## shared set, walking children through the mempool graph, so the cost is
  ## O(evicted set).  This runs before the replacement's fee rules and script
  ## checks, so a full-pool scan per descendant here (the old
  ## calculateDescendants loop) let an unpaid replacement buy
  ## conflicts x descendants x pool-size work.  Walk the spentBy index instead,
  ## sharing `result` as the visited set: a conflict that is already a
  ## descendant of an earlier one is not walked twice.
  result = initHashSet[TxId]()
  for conflictTxid in conflicts:
    if conflictTxid in result:
      continue   # reached as a descendant of an earlier conflict: already walked
    result.incl(conflictTxid)
    if conflictTxid in mp.entries:
      discard mp.descendantsBySpend(conflictTxid,
                                    mp.entries[conflictTxid].tx.outputs.len, result)

proc calculateConflictFees*(mp: Mempool, allConflicts: HashSet[TxId]): (Satoshi, int) =
  ## Calculate total fee and vsize of all conflicting transactions
  var totalFee: int64 = 0
  var totalVsize: int = 0
  for conflictTxid in allConflicts:
    if conflictTxid in mp.entries:
      let entry = mp.entries[conflictTxid]
      totalFee += int64(entry.fee)
      totalVsize += (entry.weight + 3) div 4  # Round up to vsize
  (Satoshi(totalFee), totalVsize)

proc rbfDiagramImproves(mp: Mempool, conflicts, allConflicts: HashSet[TxId],
                        replacementFee: int64, replacementVsize: int,
                        replacementParents: seq[TxId],
                        sigopAdjusted = false): bool =
  ## Rule #8 (ImprovesFeerateDiagram): true when replacing `allConflicts` by a
  ## chunk of `replacementFee` / `replacementVsize` strictly improves the
  ## feerate diagram.  `sigopAdjusted` sizes the evicted entries the way Core's
  ## TxGraph does (GetSigOpsAdjustedWeight); the package-RBF path uses it.
  var cm = newClusterManager()
  # Collect the universe of txids whose topology matters for this RBF:
  #  - every directly conflicting tx + every descendant (allConflicts)
  #  - every in-mempool ancestor of each conflicting tx (so CPFP /
  #    chain context is preserved when validateRbfDiagram simulates
  #    removing the conflicts)
  var universe = initHashSet[TxId]()
  for txid in allConflicts:
    universe.incl(txid)
  for conflictTxid in conflicts:
    if conflictTxid in mp.entries:
      let conflictTx = mp.entries[conflictTxid].tx
      for ancTxid in mp.calculateAncestors(conflictTx):
        universe.incl(ancTxid)
  # Add each tx to the transient cluster manager in a topological order
  # (parents before children). Since `addTransaction` infers cluster
  # membership from already-present parent txids, we iterate until every
  # tx whose parents are present has been added.
  var pending: seq[TxId]
  for txid in universe:
    pending.add(txid)
  var added = initHashSet[TxId]()
  # Bounded passes — universe.len is at most MaxReplacementCandidates +
  # ancestor count, well below any pathological loop bound.
  for _ in 0 ..< (universe.len + 1):
    if pending.len == 0:
      break
    var nextPending: seq[TxId]
    for txid in pending:
      if txid notin mp.entries:
        continue
      let entry = mp.entries[txid]
      # Determine in-universe parents (only edges that survive within the
      # transient cluster contribute to the diagram).
      var parents: seq[TxId]
      var allParentsReady = true
      for input in entry.tx.inputs:
        let parentTxid = input.prevOut.txid
        if parentTxid in universe:
          if parentTxid notin added:
            allParentsReady = false
            break
          parents.add(parentTxid)
      if not allParentsReady:
        nextPending.add(txid)
        continue
      let vsize =
        if sigopAdjusted: int((clusterSizeContribution(entry.weight, entry.sigopCost) + 3) div 4)
        else: (entry.weight + 3) div 4
      if vsize <= 0:
        added.incl(txid)
        continue
      discard cm.addTransaction(txid, int64(entry.fee), vsize, parents)
      added.incl(txid)
    if nextPending.len == pending.len:
      # No progress (cycle or missing parent edge) — bail out of the loop
      # and let validateRbfDiagram work with what we managed to add.
      break
    pending = nextPending
  # Replacement's parents in the universe (in-mempool ancestors of the
  # new tx that aren't being evicted).
  var inUniverseParents: seq[TxId]
  for parentTxid in replacementParents:
    if parentTxid in universe and parentTxid notin allConflicts:
      inUniverseParents.add(parentTxid)
  let conflictTxidsSeq = block:
    var s: seq[TxId]
    for txid in allConflicts: s.add(txid)
    s
  let diagRes = cm.validateRbfDiagram(conflictTxidsSeq,
                                      replacementFee, replacementVsize,
                                      inUniverseParents)
  # Strict-gt: validateRbfDiagram returns Ok(true) only when the new
  # diagram is dcrBetter (strictly improves at some point with no chunk
  # worse). Equal-feerate ties resolve to dcrEquivalent → Ok(false) →
  # REJECT, matching Core's CompareChunks std::is_gt semantic.
  diagRes.isOk and diagRes.value

proc checkRbfRules*(mp: Mempool, tx: Transaction, txFee: Satoshi, txVsize: int,
                    conflicts: HashSet[TxId], incrementalRelayFee: float64 = DefaultIncrementalRelayFee): MempoolResult[HashSet[TxId]] =
  ## Check if tx can replace the conflicting transactions.
  ## Returns the set of all transactions to be evicted (conflicts + descendants) or an error.
  ##
  ## BIP-125 gates (reference: Bitcoin Core src/policy/rbf.cpp):
  ## Gate 1  — tx (or ancestor) signals opt-in via nSequence <= 0xfffffffd; skipped in fullRbf mode.
  ## Gate 2  — ancestor inheritance: any mempool ancestor that signals makes tx replaceable.
  ## Rule #5 — directly conflicted clusters must not exceed MAX_REPLACEMENT_CANDIDATES (100).
  ## Rule #2 — replacement must not spend outputs from transactions it is evicting.
  ## Rule #3 — replacement fees >= original fees (>= not >; equal is allowed).
  ## Rule #4 — additional fees >= min_relay_fee * replacement_vsize (pays for bandwidth).
  ##
  ## Rule #8 — ImprovesFeerateDiagram (Core 27+): replacement must strictly improve feerate diagram.

  # Gate 1 + Gate 2: BIP-125 opt-in signaling (skipped in fullRbf mode).
  # In standard mode, at least one directly-conflicting tx must be replaceable —
  # i.e., it or one of its ancestors signals opt-in.
  # Reference: Bitcoin Core src/policy/rbf.cpp IsRBFOptIn()
  if not mp.fullRbf:
    var anySignals = false
    for conflictTxid in conflicts:
      if conflictTxid in mp.entries:
        let conflictTx = mp.entries[conflictTxid].tx
        if signalsOptInRBF(conflictTx):
          anySignals = true
          break
        # Gate 2: check ancestors of the conflicting tx for inherited signaling
        let conflictAncestors = mp.calculateAncestors(conflictTx)
        for ancestorTxid in conflictAncestors:
          if ancestorTxid in mp.entries and signalsOptInRBF(mp.entries[ancestorTxid].tx):
            anySignals = true
            break
      if anySignals:
        break
    if not anySignals:
      return err(HashSet[TxId], "rejecting replacement: original transaction does not signal RBF opt-in (BIP-125)")

  # Rule #5 (GetEntriesForConflicts, policy/rbf.cpp, Core v31 cluster mempool):
  # at most MAX_REPLACEMENT_CANDIDATES distinct *clusters* directly conflicted.
  # The descendants are then added without a count: a 105-tx eviction across
  # five clusters is accepted.  Counting evicted txs (the pre-cluster rule)
  # rejects replacements Core accepts.
  var seenCluster = initHashSet[TxId]()
  var numClusters = 0
  for c in conflicts:
    if c in seenCluster: continue
    inc numClusters
    for m in mp.clusterMembers(c): seenCluster.incl(m)
  if numClusters > MaxReplacementCandidates:
    return err(HashSet[TxId], "rejecting replacement: too many potential replacements (" &
               $numClusters & " > " & $MaxReplacementCandidates & ")")
  let allConflicts = mp.getAllConflictsWithDescendants(conflicts)

  # Rule #2 (HasNoNewUnconfirmed): replacement must not spend outputs from any evicted tx.
  # Reference: Bitcoin Core src/policy/rbf.cpp EntriesAndTxidsDisjoint().  Core's
  # reject-reason TOKEN for this is "bad-txns-spends-conflicting-tx"
  # (validation.cpp:1359); we lead with that token so the category matches.
  for input in tx.inputs:
    if input.prevOut.txid in allConflicts:
      return err(HashSet[TxId], "bad-txns-spends-conflicting-tx: replacement spends output from conflicting transaction " &
                 $input.prevOut.txid)

  # Calculate total fees of all conflicting transactions.
  let (conflictFees, conflictTotalVsize) = mp.calculateConflictFees(allConflicts)
  discard conflictTotalVsize  # vsize of replaced txs; unused — replacement vsize drives Rule #4

  # Rule #3 (PaysForRBF part 1): replacement fees >= original fees.
  # Core: "if (replacement_fees < original_fees) → reject"  (< not <=; equal is allowed).
  # Reference: Bitcoin Core src/policy/rbf.cpp PaysForRBF() line 109.
  #
  # Reject-reason TOKEN must match Core's category: ReplacementChecks emits
  # state.Invalid(..., "insufficient fee", err_string) for BOTH PaysForRBF
  # failures (validation.cpp:1013-1014), and err_string is PaysForRBF's own
  # text (policy/rbf.cpp:110-121): it names the replacement's txid and prints
  # both amounts with FormatMoney, so state.ToString() reads
  # "insufficient fee, rejecting replacement <txid>, less fees than
  # conflicting txs; 0.00006 < 0.00021".
  if int64(txFee) < int64(conflictFees):
    return err(HashSet[TxId], "insufficient fee, rejecting replacement " & $tx.txid() &
               ", less fees than conflicting txs; " &
               coreFormatMoney(int64(txFee)) & " < " & coreFormatMoney(int64(conflictFees)))

  # Rule #4 (PaysForRBF part 2): additional fees >= incremental relay fee * replacement vsize.
  # Reference: Bitcoin Core src/policy/rbf.cpp PaysForRBF() line 118.
  let additionalFee = int64(txFee) - int64(conflictFees)
  let requiredAdditionalFee = int64(incrementalRelayFee * float64(txVsize))
  if additionalFee < requiredAdditionalFee:
    return err(HashSet[TxId], "insufficient fee, rejecting replacement " & $tx.txid() &
               ", not enough additional fees to relay; " &
               coreFormatMoney(additionalFee) & " < " & coreFormatMoney(requiredAdditionalFee))

  # Rule #8 (ImprovesFeerateDiagram, Core 27+): the replacement must strictly improve
  # the feerate diagram vs. the evicted set.
  # Reference: Bitcoin Core src/policy/rbf.cpp ImprovesFeerateDiagram() (line 127-140);
  # src/util/feefrac.cpp CompareChunks (strict-gt — equal-feerate ties REJECT).
  #
  # FIX-79 (W120 #7 dead-helper closure): delegate to the cluster-aware
  # validateRbfDiagram in cluster.nim. We build a TRANSIENT ClusterManager
  # populated with each direct conflict + its in-mempool ancestors AND its
  # full descendant chain (everything in `allConflicts`). Edges are wired
  # from mp.spentBy / mp.entries so the simulated linearization preserves
  # CPFP / parent-child topology and matches Core's cluster-aware behaviour.
  var replacementParents: seq[TxId]
  for input in tx.inputs:
    replacementParents.add(input.prevOut.txid)
  if not mp.rbfDiagramImproves(conflicts, allConflicts, int64(txFee), txVsize,
                               replacementParents):
    # Core ReplacementChecks: state.Invalid(TX_RECONSIDERABLE,
    # "replacement-failed", "insufficient feerate: does not improve feerate
    # diagram") (validation.cpp); ToString() = "<token>, <debug>".
    return err(HashSet[TxId],
      "replacement-failed, insufficient feerate: does not improve feerate diagram")

  ok(allConflicts)

proc removeConflicts*(mp: Mempool, conflicts: HashSet[TxId]) =
  ## Remove all conflicting transactions and their descendants from the mempool
  for conflictTxid in conflicts:
    mp.removeTransaction(conflictTxid)

proc isBip125Replaceable*(mp: Mempool, txid: TxId): bool =
  ## Check if a transaction in the mempool is replaceable according to BIP-125.
  ## Gate 1: tx itself signals opt-in (any input nSequence <= 0xfffffffd).
  ## Gate 2: any in-mempool ancestor signals opt-in.
  ## Full-RBF mode: all mempool txs are replaceable regardless of signaling.
  ## Reference: Bitcoin Core src/policy/rbf.cpp IsRBFOptIn()
  if txid notin mp.entries:
    return false
  if mp.fullRbf:
    return true
  let tx = mp.entries[txid].tx
  if signalsOptInRBF(tx):
    return true
  # Gate 2: walk ancestors for inherited signaling
  let ancestors = mp.calculateAncestors(tx)
  for ancestorTxid in ancestors:
    if ancestorTxid in mp.entries and signalsOptInRBF(mp.entries[ancestorTxid].tx):
      return true
  false

# ============================================================================
# Package Relay (CPFP)
# ============================================================================

proc pad8(n: int64): string =
  result = $n
  while result.len < 8: result = "0" & result

proc coreFormatMoney*(sats: int64): string =
  ## Core FormatMoney (util/moneystr.cpp): "%d.%08d", trailing zeros trimmed
  ## down to two decimals.
  let q = abs(sats) div 100_000_000
  let r = abs(sats) mod 100_000_000
  var s = $q & "." & pad8(r)
  while s.len > 0 and s[^1] == '0' and s[^3] in {'0' .. '9'}:
    s.setLen(s.len - 1)
  if sats < 0: "-" & s else: s

proc feePerK(fee: int64, vsize: int64): int64 =
  ## Core CFeeRate(fee, vsize).GetFeePerK(): sat/kvB, rounded toward zero.
  if vsize <= 0: 0'i64 else: fee * 1000 div vsize

proc feeRateString(perK: int64): string =
  ## Core CFeeRate::ToString (FeeRateFormat::BTC_KVB).
  $(perK div 100_000_000) & "." & pad8(perK mod 100_000_000) & " BTC/kvB"

proc txidSetOrder*(ids: var seq[TxId]) =
  ## Core std::set<Txid> order: memcmp over the internal byte order.
  ids.sort(proc(a, b: TxId): int =
    let x = array[32, byte](a)
    let y = array[32, byte](b)
    for i in 0 ..< 32:
      if x[i] != y[i]: return cmp(x[i], y[i])
    0)

proc packageRbfChecks(mp: Mempool, txns: seq[Transaction],
                      directConflicts: HashSet[TxId]): MempoolResult[HashSet[TxId]] =
  ## Core MemPoolAccept::PackageRBFChecks (validation.cpp:1037-1121) for the
  ## package members not yet in the pool, at least one of which conflicts with
  ## the pool.  Returns every tx the package would evict (direct conflicts and
  ## their descendants), or the package-level reject string Core reports as
  ## package_msg (PackageValidationState::ToString: "reason, debug").
  ##
  ## Sizes are Core's ws.m_vsize: GetVirtualTransactionSize with the sigop
  ## adjustment, the same contribution TxGraph uses for the cluster limit.
  ## Nothing here mutates the pool.
  if txns.len != 2 or not isChildWithParents(txns):
    return err(HashSet[TxId], "package RBF failed: package must be 1-parent-1-child")

  # A package RBF may not have in-mempool parents: the new cluster must be
  # exactly the two package txs.
  for tx in txns:
    for input in tx.inputs:
      if input.prevOut.txid in mp.entries:
        return err(HashSet[TxId], "package RBF failed: new transaction cannot have mempool ancestors")

  let parent = txns[0]
  let child = txns[1]
  let childTxid = child.txid()

  # Fees and sigop-adjusted sizes.  The parent's outputs feed the child.
  var created = initTable[OutPoint, TxOut]()
  for j, output in parent.outputs:
    created[OutPoint(txid: parent.txid(), vout: uint32(j))] = output
  proc lookup(op: OutPoint): Option[UtxoEntry] =
    let confirmed = mp.chainState.getUtxo(op)
    if confirmed.isSome:
      return confirmed
    if op in created:
      return some(UtxoEntry(output: created[op], height: mp.chainState.bestHeight,
                            isCoinbase: false))
    none(UtxoEntry)
  var modFees: seq[int64]
  var vsizes: seq[int64]
  for tx in txns:
    var inValue: int64 = 0
    for input in tx.inputs:
      let u = lookup(input.prevOut)
      if u.isNone:
        return errMissingInputs(HashSet[TxId], $input.prevOut.txid)
      inValue += int64(u.get().output.value)
    var outValue: int64 = 0
    for output in tx.outputs:
      outValue += int64(output.value)
    modFees.add(inValue - outValue + mp.getFeeDelta(tx.txid()))
    let sigops = getTransactionSigOpCost(tx, lookup, useP2SH = true, useWitness = true)
    let sigopCost = if sigops.isOk: int64(sigops.value) else: 0'i64
    vsizes.add((clusterSizeContribution(calculateWeight(tx), sigopCost) + 3) div 4)
  let totalFee = modFees[0] + modFees[1]
  let totalVsize = vsizes[0] + vsizes[1]

  # Rule #5 (GetEntriesForConflicts): at most MAX_REPLACEMENT_CANDIDATES
  # distinct clusters directly conflicted.  Not raised for a package.
  var seen = initHashSet[TxId]()
  var numClusters = 0
  for c in directConflicts:
    if c in seen: continue
    inc numClusters
    for m in mp.clusterMembers(c): seen.incl(m)
  if numClusters > MaxReplacementCandidates:
    return err(HashSet[TxId], "package RBF failed: too many potential replacements, " &
               "rejecting replacement " & $childTxid & "; too many conflicting clusters (" &
               $numClusters & " > " & $MaxReplacementCandidates & ")")
  let allConflicts = mp.getAllConflictsWithDescendants(directConflicts)

  # PaysForRBF over the whole package, attributed to the child.
  var conflictFees: int64 = 0
  for c in allConflicts:
    if c in mp.entries:
      conflictFees += int64(mp.entries[c].fee) + mp.getFeeDelta(c)
  if totalFee < conflictFees:
    return err(HashSet[TxId], "package RBF failed: insufficient anti-DoS fees, " &
               "rejecting replacement " & $childTxid & ", less fees than conflicting txs; " &
               coreFormatMoney(totalFee) & " < " & coreFormatMoney(conflictFees))
  # CFeeRate::GetFee rounds up (EvaluateFeeUp).
  let incrementalPerK = int64(mp.incrementalRelayFeeRate)
  let relayFee = (incrementalPerK * totalVsize + 999) div 1000
  if totalFee - conflictFees < relayFee:
    return err(HashSet[TxId], "package RBF failed: insufficient anti-DoS fees, " &
               "rejecting replacement " & $childTxid & ", not enough additional fees to relay; " &
               coreFormatMoney(totalFee - conflictFees) & " < " & coreFormatMoney(relayFee))

  # The package must be a chunk on its own: the child may not just pay the
  # anti-DoS fees for a parent that does not pay for itself.
  let parentPerK = feePerK(modFees[0], vsizes[0])
  let packagePerK = feePerK(totalFee, totalVsize)
  if packagePerK <= parentPerK:
    return err(HashSet[TxId], "package RBF failed: package feerate is less than or equal to parent feerate, " &
               "package feerate " & feeRateString(packagePerK) &
               " <= parent feerate is " & feeRateString(parentPerK))

  # Cluster limits after the conflicts are gone: the new cluster is the two
  # package txs alone.
  var clusterWeight: int64 = 0
  for i, tx in txns:
    let sigops = getTransactionSigOpCost(tx, lookup, useP2SH = true, useWitness = true)
    clusterWeight += clusterSizeContribution(calculateWeight(tx),
                                             if sigops.isOk: int64(sigops.value) else: 0'i64)
  if 2 > mp.clusterLimit or clusterWeight > mp.maxClusterSizeWeight():
    return err(HashSet[TxId], "too-large-cluster")

  # ImprovesFeerateDiagram: the package forms one chunk (checked above).
  if not mp.rbfDiagramImproves(directConflicts, allConflicts, totalFee,
                               int(totalVsize), @[], sigopAdjusted = true):
    return err(HashSet[TxId], "package RBF failed: insufficient feerate: does not improve feerate diagram")

  ok(allConflicts)

proc topoOrder(mp: Mempool, ids: HashSet[TxId]): seq[Transaction] =
  ## The pool txs in `ids`, parents before children.
  var done = initHashSet[TxId]()
  var pending: seq[TxId]
  for id in ids:
    if id in mp.entries: pending.add(id)
  while pending.len > 0:
    var next: seq[TxId]
    for id in pending:
      var ready = true
      for input in mp.entries[id].tx.inputs:
        if input.prevOut.txid in ids and input.prevOut.txid notin done and
           input.prevOut.txid in mp.entries:
          ready = false
          break
      if ready:
        result.add(mp.entries[id].tx)
        done.incl(id)
      else:
        next.add(id)
    if next.len == pending.len:
      for id in next: result.add(mp.entries[id].tx)
      break
    pending = next


proc acceptPackage*(mp: Mempool, txns: seq[Transaction],
                    crypto: CryptoEngine,
                    usePackageFeerates: bool = true,
                    limitSize: bool = true,
                    allowReplacement: bool = true): PackageResult =
  ## Validate and accept a package of transactions into the mempool
  ## Package validation allows CPFP: a child can pay for its parent's inclusion
  ##
  ## Key behavior:
  ## - Package must be topologically sorted (parents before children)
  ## - Package fee rate = sum(fees) / sum(vsizes)
  ## - Individual txs may have fee rate below minimum if package rate is sufficient
  ## - Max 25 transactions, max 101 kvB total size
  ##
  ## Returns PackageResult with per-tx results and overall status
  ##
  ## `limitSize` = false skips the final LimitMempoolSize; testmempoolaccept
  ## uses it because it rolls the package back afterwards and Core's
  ## test_accept never touches the pool.
  ##
  ## `allowReplacement` = false refuses any member that conflicts with the
  ## pool and skips package RBF (Core ATMPArgs::PackageTestAccept): a
  ## package RBF evicts its conflicts, which a test must never do.

  result = PackageResult(
    valid: false,
    state: pvUnset,
    error: "",
    txResults: @[],
    packageFeerate: 0.0
  )

  if txns.len == 0:
    result.valid = true
    return result

  # Context-free package validation
  let wellFormed = isWellFormedPackage(txns)
  if not wellFormed.isOk:
    result.state = pvPolicy
    result.error = wellFormed.error
    return result

  # Check total vsize limit (101 kvB)
  var totalVsize = 0
  var totalWeight = 0
  var weights: seq[int]
  for tx in txns:
    let weight = validation.calculateTransactionWeight(tx)
    weights.add(weight)
    totalWeight += weight
    totalVsize += (weight + 3) div 4

  if totalVsize > MaxPackageSize:
    result.state = pvPolicy
    result.error = "package-too-large: vsize " & $totalVsize & " > " & $MaxPackageSize
    return result

  # Check TRUC (v3) package policy rules
  # mempoolParentAncestorCount(txid): ancestor count INCLUDING self (matches Core's GetAncestorCount)
  # mempoolParentDescendantCount(txid): descendant count INCLUDING self (matches Core's GetDescendantCount)
  let trucResult = checkPackageTrucRules(
    txns,
    proc(txid: TxId): bool = txid in mp.entries,
    proc(txid: TxId): bool = (if txid in mp.entries: mp.entries[txid].isTruc else: false),
    proc(txid: TxId): int =
      if txid in mp.entries:
        # calculateAncestors returns ancestors WITHOUT self, so add 1 for self
        mp.calculateAncestors(mp.entries[txid].tx).len + 1
      else: 1,
    proc(txid: TxId): int = (if txid in mp.entries: mp.calculateDescendantStats(txid)[0] else: 1)
  )
  if not trucResult.isOk:
    result.state = pvPolicy
    result.error = trucResult.error
    return result

  # Check ephemeral dust policy: all dust from parents must be spent by children
  let ephemeralResult = checkEphemeralSpends(
    txns,
    proc(txid: TxId): Option[Transaction] =
      if txid in mp.entries:
        some(mp.entries[txid].tx)
      else:
        none(Transaction)
  )
  if not ephemeralResult.isOk:
    result.state = pvPolicy
    result.error = "missing-ephemeral-spends: " & ephemeralResult.error
    return result

  # Phase 1 -- Core MemPoolAccept::AcceptPackage (validation.cpp:1622-1700):
  # every member that is not yet in the pool is first submitted ON ITS OWN, in
  # package order.  Members that pass stay in the mempool for good (their fees
  # are used once, so they are not part of the package evaluation).  Only a
  # member that fails for feerate (TX_RECONSIDERABLE) or missing inputs is
  # retried below as part of a sub-package; any other failure cannot be cured by
  # a child, so the package is marked failed ("transaction failed") and the
  # remaining members are still tried on their own.
  let singleArgs = AtmpArgs(
    testAccept: false,
    bypassLimits: false,
    allowReplacement: allowReplacement,
    allowSiblingEviction: false,  # Core: sibling-eviction is single-tx only
    packageFeerates: false,
    packageSubmission: true,      # no per-member LimitMempoolSize, see below
    clientMaxFeeRateSatKvB: 0.0,
  )
  # Sub-package members: same flags as Core ATMPArgs::PackageChildWithParents
  # (validation.cpp:515-528) -- packageFeerates skips the per-tx fee floor
  # (GAP #6/#12) because the aggregate feerate is checked against it first.
  let memberArgs = AtmpArgs(
    testAccept: false,
    bypassLimits: false,
    allowReplacement: allowReplacement,
    allowSiblingEviction: false,
    packageFeerates: true,
    packageSubmission: true,
    clientMaxFeeRateSatKvB: 0.0,
  )
  # Re-admit what a failed package RBF removed, parents first.  They were in
  # the pool a moment ago against the same tip, so bypass the fee floor and
  # limits the way a reorg re-add does.
  let restoreArgs = AtmpArgs(
    testAccept: false,
    bypassLimits: true,
    allowReplacement: false,
    allowSiblingEviction: false,
    packageFeerates: true,
    packageSubmission: true,
    clientMaxFeeRateSatKvB: 0.0,
  )
  # A package-level reject from the sub-package (Core's package_state of
  # AcceptSubPackage, e.g. a PackageRBFChecks failure) is the package_msg.
  var subPackageError = ""

  var txids: seq[TxId]
  var deferred: seq[int]
  var quitEarly = false
  var anyFailed = false

  for i, tx in txns:
    let txid = tx.txid()
    txids.add(txid)
    result.txResults.add(TxResult(
      txid: txid, wtxid: tx.wtxid(), allowed: false,
      vsize: (weights[i] + 3) div 4, fees: Satoshi(0), error: ""))

    if txid in mp.entries:
      # Core: exact wtxid in the pool -> MempoolTx; same txid, other witness
      # -> MempoolTxDifferentWitness.  Neither is re-validated.
      let entry = mp.entries[txid]
      if entry.tx.wtxid() == result.txResults[i].wtxid:
        result.txResults[i].allowed = true
        result.txResults[i].inMempool = true
        result.txResults[i].fees = entry.fee
        result.txResults[i].vsize =
          int((clusterSizeContribution(entry.weight, entry.sigopCost) + 3) div 4)
      else:
        result.txResults[i].differentWitness = true
        result.txResults[i].otherWtxid = entry.tx.wtxid()
      continue

    let res = acceptTransactionWithArgs(mp, tx, crypto, singleArgs)
    if res.isOk:
      let info = res.value
      result.txResults[i].allowed = true
      result.txResults[i].fees = info.baseFee
      # Core reports the sigop-adjusted vsize (ws.m_vsize) and prices the
      # effective feerate on it.
      result.txResults[i].vsize = info.sigopVsize
      result.txResults[i].hasEffective = true
      result.txResults[i].effectiveFeerate =
        if info.sigopVsize > 0: int64(info.modifiedFee) * 1000 div int64(info.sigopVsize)
        else: 0'i64
      result.txResults[i].effectiveIncludes = @[result.txResults[i].wtxid]
      continue

    let reason = res.error
    result.txResults[i].error = reason
    anyFailed = true
    let reconsiderable = reason.startsWith("min relay fee not met") or
                         reason.startsWith("mempool min fee not met") or
                         reason.startsWith("insufficient fee")
    let missing = reason.startsWith(MissingInputsToken)
    if txns.len == 1 or not (reconsiderable or missing):
      quitEarly = true
    else:
      deferred.add(i)

  # Phase 2 -- evaluate the deferred members together (Core AcceptSubPackage on
  # txns_package_eval).  A single deferred member is just its phase-1 result.
  if usePackageFeerates and not quitEarly and deferred.len > 1:
    var subFees: seq[Satoshi]
    var subWeights: seq[int]
    var subUtxos = initTable[OutPoint, TxOut]()
    var preChecksOk = true
    for i in deferred:
      let tx = txns[i]
      var inputValue: int64 = 0
      var missingInput = false
      for input in tx.inputs:
        let utxo = mp.chainState.getUtxo(input.prevOut)
        if utxo.isSome:
          inputValue += int64(utxo.get().output.value)
        elif input.prevOut in subUtxos:
          inputValue += int64(subUtxos[input.prevOut].value)
        elif input.prevOut.txid in mp.entries and
             int(input.prevOut.vout) < mp.entries[input.prevOut.txid].tx.outputs.len:
          inputValue += int64(mp.entries[input.prevOut.txid].tx.outputs[input.prevOut.vout].value)
        else:
          missingInput = true
          break
      if missingInput:
        # Core PreChecks fails fast: only this member gets a fresh result.
        result.txResults[i].error = MissingInputsToken
        preChecksOk = false
        break
      var outputValue: int64 = 0
      for output in tx.outputs:
        outputValue += int64(output.value)
      if inputValue < outputValue:
        result.txResults[i].error = "bad-txns-in-belowout"
        preChecksOk = false
        break
      subFees.add(Satoshi(inputValue - outputValue))
      subWeights.add(weights[i])
      for j, output in tx.outputs:
        subUtxos[OutPoint(txid: txids[i], vout: uint32(j))] = output

    if preChecksOk:
      let subFeerate = calculatePackageFeerate(subFees, subWeights)
      result.packageFeerate = subFeerate
      let rollingFloor = mp.getMinFee()
      let effectiveMin = max(mp.minFeeRate, rollingFloor)
      if subFeerate < effectiveMin:
        # Core: FeeFailure recorded on the LAST sub-package member only.
        result.txResults[deferred[^1]].error =
          if subFeerate < rollingFloor: "mempool min fee not met"
          else: "min relay fee not met"
      else:
        # Package RBF -- Core AcceptMultipleTransactionsInternal runs
        # PackageRBFChecks when a sub-package member conflicts with the pool
        # (m_subpackage.m_rbf), instead of the per-tx ReplacementChecks: a
        # parent that cannot replace on its own fees may replace on the
        # package's.  The checks run before anything is touched; once they
        # pass, the conflicts are removed (Core stages them in the changeset)
        # and the members go in on the post-replacement pool.  If a member
        # then fails, the conflicts are put back.
        var subTxns: seq[Transaction]
        var directConflicts = initHashSet[TxId]()
        for i in deferred:
          subTxns.add(txns[i])
          for c in mp.findConflicts(txns[i]):
            directConflicts.incl(c)
        var replacedIds = initHashSet[TxId]()
        var restoreOnFailure: seq[Transaction]
        var restoreSeq = initTable[TxId, uint64]()
        var rbfOk = true
        if allowReplacement and directConflicts.len > 0:
          let rbf = mp.packageRbfChecks(subTxns, directConflicts)
          if not rbf.isOk:
            # Core returns no per-tx results here: the phase-1 ones stand.
            rbfOk = false
            subPackageError = rbf.error
          else:
            replacedIds = rbf.value
            # Removing a conflict can cascade to an ephemeral-dust parent;
            # snapshot the conflicts and their ancestors so a rollback
            # restores whatever went.
            var watch = replacedIds
            for c in replacedIds:
              if c in mp.entries:
                for a in mp.calculateAncestors(mp.entries[c].tx):
                  watch.incl(a)
            let snapshot = mp.topoOrder(watch)
            for tx in snapshot:
              let id = tx.txid()
              if id in mp.entries:
                restoreSeq[id] = mp.entries[id].entrySequence
            mp.removeConflicts(replacedIds)
            for tx in snapshot:
              if tx.txid() notin mp.entries:
                restoreOnFailure.add(tx)
        # Admit the sub-package atomically: on a mid-package rejection undo the
        # sub-package members (children first); phase-1 acceptances stay.
        var inserted: seq[TxId]
        var failedAt = -1
        for i in (if rbfOk: deferred else: @[]):
          let memberRes = acceptTransactionWithArgs(mp, txns[i], crypto, memberArgs)
          if not memberRes.isOk:
            result.txResults[i].error = memberRes.error
            failedAt = i
            break
          result.txResults[i].fees = memberRes.value.baseFee
          result.txResults[i].vsize = memberRes.value.sigopVsize
          inserted.add(txids[i])
        if not rbfOk:
          discard
        elif failedAt >= 0:
          for k in countdown(inserted.high, 0):
            mp.removeTransaction(inserted[k])
          for removedTx in restoreOnFailure:
            discard acceptTransactionWithArgs(mp, removedTx, crypto, restoreArgs)
            # The restore re-adds under bypassLimits (sequence 0); give each
            # entry back the sequence it had, so the rollback does not make
            # a tx no peer was told about servable to every peer.
            let id = removedTx.txid()
            if id in mp.entries and id in restoreSeq:
              mp.entries[id].entrySequence = restoreSeq[id]
        else:
          for id in replacedIds:
            result.replaced.add(id)
          txidSetOrder(result.replaced)
          var totalFee: int64 = 0
          var totalVsize: int64 = 0
          var includes: seq[TxId]
          for i in deferred:
            totalFee += int64(result.txResults[i].fees)
            totalVsize += int64(result.txResults[i].vsize)
            includes.add(result.txResults[i].wtxid)
          let effective = if totalVsize > 0: totalFee * 1000 div totalVsize else: 0'i64
          for i in deferred:
            result.txResults[i].allowed = true
            result.txResults[i].error = ""
            result.txResults[i].hasEffective = true
            result.txResults[i].effectiveFeerate = effective
            result.txResults[i].effectiveIncludes = includes
          anyFailed = false
          for r in result.txResults:
            if not r.allowed and not r.differentWitness:
              anyFailed = true

  # Package feerate over every member whose fee is computable (the RPC maxfeerate
  # gate reads it; it is reported even when admission failed).  Members already
  # in the pool contribute their entry fee; the rest are priced from their
  # inputs (confirmed UTXOs, pool parents, earlier package outputs).
  if result.packageFeerate == 0.0:
    var allFees: seq[Satoshi]
    var allWeights: seq[int]
    var pkgOutputs = initTable[OutPoint, TxOut]()
    for i, tx in txns:
      var fee = -1'i64
      if result.txResults[i].inMempool:
        fee = int64(result.txResults[i].fees)
      else:
        var inputValue: int64 = 0
        var known = true
        for input in tx.inputs:
          let utxo = mp.chainState.getUtxo(input.prevOut)
          if utxo.isSome:
            inputValue += int64(utxo.get().output.value)
          elif input.prevOut in pkgOutputs:
            inputValue += int64(pkgOutputs[input.prevOut].value)
          elif input.prevOut.txid in mp.entries and
               int(input.prevOut.vout) < mp.entries[input.prevOut.txid].tx.outputs.len:
            inputValue += int64(mp.entries[input.prevOut.txid].tx.outputs[input.prevOut.vout].value)
          else:
            known = false
            break
        if known:
          var outputValue: int64 = 0
          for output in tx.outputs:
            outputValue += int64(output.value)
          if inputValue >= outputValue:
            fee = inputValue - outputValue
      for j, output in tx.outputs:
        pkgOutputs[OutPoint(txid: txids[i], vout: uint32(j))] = output
      if fee >= 0:
        allFees.add(Satoshi(fee))
        allWeights.add(weights[i])
    if allFees.len > 0:
      result.packageFeerate = calculatePackageFeerate(allFees, allWeights)

  result.valid = not anyFailed
  if anyFailed and subPackageError.len > 0:
    result.state = pvPolicy
    result.error = subPackageError
  elif anyFailed:
    result.state = pvTx
    result.error = "transaction failed"
  else:
    result.state = pvUnset

  # Core AcceptPackage (validation.cpp:1727-1765): LimitMempoolSize ONCE, after
  # every member is in, so a child's fee counts for its parent's chunk.  Any
  # package tx that is gone afterwards -- submitted now or already in the pool
  # -- is "mempool full" and the package fails with "transaction failed".
  if limitSize:
    mp.limitMempoolSize()
    for i, txid in txids:
      if result.txResults[i].allowed and txid notin mp.entries:
        result.txResults[i].allowed = false
        result.txResults[i].hasEffective = false
        result.txResults[i].inMempool = false
        result.txResults[i].error = "mempool full"
        result.valid = false
        result.state = pvTx
        result.error = "transaction failed"
