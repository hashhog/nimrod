## Block and transaction validation
## Full consensus rules implementation per Bitcoin protocol

import std/[times, options, algorithm, tables, strutils]
import ../primitives/[types, serialize]
import ../crypto/[hashing, secp256k1]
import ../storage/chainstate
import ../script/interpreter
import ../perf/sig_cache
import ../perf/verify_pool
import ../util/fatal
import ./params
from ./pow import nil

export params

# Re-exports `globalSigCache` (the process-wide signature cache, see
# `perf/sig_cache.nim`). Previously this module owned the global directly;
# moving it into `sig_cache.nim` lets `script/interpreter.nim` consult the
# same cache without an import cycle (validation already imports interpreter).
export sig_cache

type
  ValidationError* = enum
    veOk = "ok"
    veDuplicateTx = "duplicate transaction in block"
    veBadMerkleRoot = "merkle root mismatch"
    veBadPow = "proof of work check failed"
    veExceedsTarget = "block hash exceeds target"
    veBadTimestamp = "block timestamp invalid"
    veBadCoinbaseSize = "coinbase script size invalid"
    veBlockOverweight = "block exceeds maximum weight"
    veSigopExceeded = "block exceeds sigop limit"
    veInputsMissing = "transaction inputs missing"
    veDoubleSpend = "double spend detected"
    veBadAmount = "invalid transaction amount"
    veImmatureCoinbase = "spending immature coinbase"
    veBadWitnessCommitment = "witness commitment mismatch"
    veWitnessNonceSize = "invalid witness reserved value size"
    veUnexpectedWitness = "unexpected witness data"
    veScriptVerifyFailed = "script verification failed"
    veBadCoinbase = "invalid coinbase transaction"
    veNoCoinbase = "missing coinbase transaction"
    veBadTxVersion = "invalid transaction version"
    veDuplicateInput = "duplicate transaction input"
    veBadOutputValue = "invalid output value"
    # CheckTransaction structural gates (consensus/tx_check.cpp) — distinct from
    # the UTXO-context "missing inputs" case so an empty-vin/vout tx surfaces the
    # correct bare Core reject token (bad-txns-vin-empty / bad-txns-vout-empty)
    # instead of bad-txns-inputs-missingorspent.
    veVinEmpty = "transaction has no inputs (bad-txns-vin-empty)"
    veVoutEmpty = "transaction has no outputs (bad-txns-vout-empty)"
    veNegativeOutput = "negative output value"
    veOutputTooLarge = "output value exceeds MAX_MONEY"
    veFeeTooLow = "transaction fee too low"
    veBadBlockVersion = "invalid block version"
    vePrevBlockMissing = "previous block not found"
    veSequenceLockNotSatisfied = "BIP68 relative lock-time not satisfied"
    veCheckpointMismatch = "block hash does not match checkpoint"
    veForkBelowCheckpoint = "cannot fork before the last checkpoint"
    veInsufficientChainWork = "chain does not meet minimum work requirement"
    veNonFinalTx = "non-final transaction: bad-txns-nonfinal"
    veBip30DuplicateOutput = "bad-txns-BIP30: tried to overwrite transaction"
    veOutputsBelowInputs = "transaction outputs exceed inputs (in-belowout)"
    veTxOversize = "transaction exceeds maximum size (bad-txns-oversize)"
    veTxOutTotalTooLarge = "sum of outputs exceeds MAX_MONEY (bad-txns-txouttotal-toolarge)"
    veNullPrevout = "non-coinbase input has null prevout (bad-txns-prevout-null)"
    veFeesOutOfRange = "accumulated block fees out of range (bad-txns-accumulated-fee-outofrange)"
    veIncorrectProofOfWork = "incorrect proof of work (bad-diffbits)"
    veTimeWarpAttack = "block timestamp too early on diff adjustment block (time-timewarp-attack)"
    veTimeTooNew = "block timestamp too far in the future (time-too-new)"
    veTooFarAhead = "block too far ahead of active tip (fTooFarAhead)"
    # CVE-2012-2459: merkle tree mutated by duplicate-txid construction.
    # Core CheckMerkleRoot rejects bad-txns-duplicate when ComputeMerkleRoot's
    # `mutated` flag is set (identical adjacent pair at some level).
    veMutatedMerkleTree = "merkle tree mutated (bad-txns-duplicate)"
    # Core CheckBlock size limits (validation.cpp:3947): empty vtx, tx count
    # * 4 over the weight cap, or base (no-witness) serialized size * 4 over
    # the weight cap → "bad-blk-length" ("size limits failed"). Fires BEFORE
    # the coinbase presence check, so an empty block is bad-blk-length, NOT
    # bad-cb-missing (corpus bwmc/A2-empty-block).
    veBadBlockLength = "block size limits failed (bad-blk-length)"
    # Core CheckBlock (validation.cpp:3953-3955): a coinbase at index >= 1
    # → "bad-cb-multiple" ("more than one coinbase"). Distinct from
    # veBadCoinbase (BIP-34 height mismatch → bad-cb-height); reusing that
    # enum here made two-coinbase blocks report bad-cb-height (corpus
    # bwmc/A5-two-coinbases, A6-coinbase-at-index2).
    veMultipleCoinbase = "more than one coinbase (bad-cb-multiple)"
    # NOT a consensus result: a UTXO / chain-DB READ FAILED while the block was
    # being checked (I/O error, corrupt coin record). Core's
    # CCoinsViewErrorCatcher::GetCoin turns a coins-DB read failure into
    # "Error reading from database, shutting down." + abort — never into a
    # block-validity verdict. A lookup adapter that cannot raise records the
    # failure in a UtxoReadGuard and the caller reports THIS instead of the
    # "missing input" the adapter had to return. blockFailureKind -> undecided.
    veUtxoReadError = "UTXO database read failed (local error, not a block verdict)"
    # NOT a consensus result either (gate 6): a script check produced no
    # result at all — it raised (OOM, an FFI / secp context fault, an
    # interpreter bug) on the re-run too, so verifyScripts latched AbortNode.
    # Core: a CCheckQueue job never reports anything but a ScriptError;
    # bad_alloc terminates the process. blockFailureKind -> undecided.
    veScriptInternalError = "script check internal error (local error, not a block verdict)"

  ValidationResult*[T] = object
    case isOk*: bool
    of true:
      value*: T
    of false:
      error*: ValidationError

  # Consensus-only script verification flags (not policy flags)
  ConsensusFlags* {.pure.} = enum
    P2SH           # BIP16
    DERSig         # BIP66
    CheckLockTimeVerify  # BIP65
    CheckSequenceVerify  # BIP112
    Witness        # BIP141
    NullDummy      # BIP147
    Taproot        # BIP341/342

  # Generic SigopResult type for sigop counting functions
  SigopResult*[T] = object
    case isOk*: bool
    of true:
      value*: T
    of false:
      error*: string

# Result constructors for SigopResult type
proc sigopOk*[T](val: T): SigopResult[T] =
  SigopResult[T](isOk: true, value: val)

proc sigopErr*[T](e: string): SigopResult[T] =
  SigopResult[T](isOk: false, error: e)

# Result constructors
proc ok*[T](val: T): ValidationResult[T] =
  ValidationResult[T](isOk: true, value: val)

proc ok*(): ValidationResult[void] =
  ValidationResult[void](isOk: true)

proc err*(T: typedesc, e: ValidationError): ValidationResult[T] =
  ValidationResult[T](isOk: false, error: e)

template voidErr*(e: ValidationError): ValidationResult[void] =
  ValidationResult[void](isOk: false, error: e)

proc badVersionToken*(nVersion: int32): string =
  ## Format the Core "bad-version(0x%08x)" reject reason.
  ##
  ## Core ContextualCheckBlockHeader (validation.cpp:4116) emits
  ##   strprintf("bad-version(0x%08x)", block.nVersion)
  ## where nVersion is a signed int32 reinterpreted as UNSIGNED and printed
  ## lowercase, zero-padded to exactly 8 hex digits. The discriminating cases
  ## are the high-bit (0x80000000) and -1 (0xffffffff) versions — a signed
  ## print would emit "0x-80000000" / "0x000000-1". Reinterpret via cast so both
  ## match Core byte-for-byte.
  const hexd = "0123456789abcdef"
  let u = cast[uint32](nVersion)
  var s = newString(8)
  for i in 0 ..< 8:
    s[7 - i] = hexd[int((u shr (uint32(i) * 4)) and 0xF'u32)]
  "bad-version(0x" & s & ")"

proc bip22String*(e: ValidationError, blockVersion: int32 = 0'i32): string =
  ## Map a ValidationError to the canonical BIP-22 result string.
  ##
  ## Per BIP-22 and Bitcoin Core BIP22ValidationResult() in
  ## src/rpc/mining.cpp, submitblock must return short ASCII strings for
  ## known rejection reasons.  Unknown or structural errors map to "rejected".
  ##
  ## `blockVersion` supplies the header nVersion for the bad-version case, which
  ## Core prints as "bad-version(0x%08x)". Callers that can surface
  ## veBadBlockVersion (the block-acceptance pipeline) pass blk.header.version;
  ## for every other error the argument is ignored.
  case e
  of veBadPow, veExceedsTarget: "high-hash"
  of veBadMerkleRoot: "bad-txnmrklroot"
  # CVE-2012-2459: Core CheckMerkleRoot sets state Invalid "bad-txns-duplicate"
  # when ComputeMerkleRoot reports the tree was mutated (validation.cpp).
  of veMutatedMerkleTree: "bad-txns-duplicate"
  of veBadWitnessCommitment: "bad-witness-merkle-match"
  of veWitnessNonceSize: "bad-witness-nonce-size"
  of veUnexpectedWitness: "unexpected-witness"
  of veBadAmount: "bad-cb-amount"
  of veSigopExceeded: "bad-blk-sigops"
  # Core parity: in-block dup-txid → bad-txns-inputs-missingorspent (ConnectBlock prevout path).
  # BIP-30 cross-block case stays bad-txns-BIP30 via veBip30DuplicateOutput.
  of veDuplicateTx: "bad-txns-inputs-missingorspent"
  # BIP-68 SequenceLocks failure maps to the same string as IsFinalTx per
  # Core validation.cpp:2558.
  of veNonFinalTx, veSequenceLockNotSatisfied: "bad-txns-nonfinal"
  of veBip30DuplicateOutput: "bad-txns-BIP30"
  of veBadCoinbase: "bad-cb-height"
  # First transaction is not a coinbase. Core CheckBlock (validation.cpp:3952)
  # emits "bad-cb-missing" / "first tx is not coinbase". veNoCoinbase had no
  # arm here, so it fell through to the `else: "rejected"` catch-all below.
  #
  # Found by the 2026-08-02 corpus sweep, entry F-coinbase-prevout-nonnull: a
  # coinbase with a non-null prevout fails IsCoinBase(). SEVEN of ten impls
  # answered the generic form on that entry — only beamchain and rustoshi were
  # correct — so this is a shared gap, not a nimrod quirk. Equivalents:
  # blockbrew 72a5519, ouroboros a8f40ab, hotbuns 7c8a950.
  #
  # Decision unchanged (rejected either way): R2 reason-code parity.
  of veNoCoinbase: "bad-cb-missing"
  # More than one coinbase in the block. Core CheckBlock (validation.cpp:3955)
  # emits "bad-cb-multiple" / "more than one coinbase".
  of veMultipleCoinbase: "bad-cb-multiple"
  # Size limits failed (empty vtx / too many txs / oversized base
  # serialization). Core CheckBlock (validation.cpp:3948) → "bad-blk-length".
  of veBadBlockLength: "bad-blk-length"
  of veBadCoinbaseSize: "bad-cb-length"
  of veInputsMissing: "bad-txns-inputs-missingorspent"
  # CVE-2018-17144: a tx listing the same prevout twice. Core CheckTransaction
  # (consensus/tx_check.cpp:44) → state.Invalid(TX_CONSENSUS,
  # "bad-txns-inputs-duplicate"), BEFORE any UTXO/double-spend check. Without
  # this arm veDuplicateInput fell through to the catch-all "rejected".
  of veDuplicateInput: "bad-txns-inputs-duplicate"
  of veScriptVerifyFailed: "block-script-verify-flag-failed"
  of veDoubleSpend: "bad-txns-inputs-spent"
  of veBadTimestamp: "time-too-old"
  # Coinbase maturity violation (consensus/tx_verify.cpp::CheckTxInputs).
  # Core: state.Invalid(TX_PREMATURE_SPEND, "bad-txns-premature-spend-of-coinbase")
  of veImmatureCoinbase: "bad-txns-premature-spend-of-coinbase"
  # Negative output value (consensus/tx_check.cpp::CheckTransaction — Core parity)
  of veNegativeOutput: "bad-txns-vout-negative"
  # Output value > MAX_MONEY (consensus/tx_check.cpp::CheckTransaction — Core parity)
  of veOutputTooLarge: "bad-txns-vout-toolarge"
  # Non-coinbase tx where sum(inputs) < sum(outputs).
  # Core consensus/tx_verify.cpp::CheckTxInputs:
  #   state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout", ...)
  of veOutputsBelowInputs: "bad-txns-in-belowout"
  # bad-txns-oversize: single tx base-size * 4 > MAX_BLOCK_WEIGHT (tx_check.cpp:19)
  of veTxOversize: "bad-txns-oversize"
  # bad-txns-txouttotal-toolarge: running sum of outputs exceeds MAX_MONEY (tx_check.cpp:33)
  of veTxOutTotalTooLarge: "bad-txns-txouttotal-toolarge"
  # bad-txns-prevout-null: non-coinbase input references null outpoint (tx_check.cpp:56)
  of veNullPrevout: "bad-txns-prevout-null"
  # Empty vin/vout (consensus/tx_check.cpp:11-13, CheckTransaction).
  of veVinEmpty: "bad-txns-vin-empty"
  of veVoutEmpty: "bad-txns-vout-empty"
  # bad-txns-accumulated-fee-outofrange: sum of tx fees in block out of range (validation.cpp:2543)
  of veFeesOutOfRange: "bad-txns-accumulated-fee-outofrange"
  # incorrect proof of work: nBits doesn't match GetNextWorkRequired (validation.cpp:4089)
  of veIncorrectProofOfWork: "bad-diffbits"
  # time-timewarp-attack: BIP94 diff-adjustment block too far back (validation.cpp:4102)
  of veTimeWarpAttack: "time-timewarp-attack"
  # time-too-new: block timestamp too far in the future (validation.cpp:4109)
  of veTimeTooNew: "time-too-new"
  # bad-version: obsolete block version after BIP34/66/65 activation (validation.cpp:4116).
  # Core prints the offending nVersion: strprintf("bad-version(0x%08x)", block.nVersion).
  of veBadBlockVersion: badVersionToken(blockVersion)
  # fTooFarAhead: block height > ActiveHeight + MIN_BLOCKS_TO_KEEP (validation.cpp:4334)
  # Core returns false (not an error string) for this case; map to "rejected" per BIP-22.
  of veTooFarAhead: "rejected"
  # too-little-chainwork: header accepted before PRESYNC verified chain meets
  # nMinimumChainWork (validation.cpp:4229, BLOCK_HEADER_LOW_WORK).
  of veInsufficientChainWork: "too-little-chainwork"
  # Unknown parent. Core AcceptBlockHeader (validation.cpp) ->
  # state.Invalid(BLOCK_MISSING_PREV, "prev-blk-not-found").
  of vePrevBlockMissing: "prev-blk-not-found"
  of veUtxoReadError: "utxo-read-error"
  of veScriptInternalError: "script-check-internal-error"
  of veOk: ""
  else: "rejected"

type
  BlockFailureKind* = enum
    ## What a block-acceptance failure says about the BLOCK HASH (not just this
    ## copy of the body). Bitcoin Core: InvalidBlockFound marks
    ## BLOCK_FAILED_VALID for every result except BLOCK_MUTATED, and only real
    ## verdicts reach it — a missing parent, a future timestamp, low-work
    ## headers and local errors never mark anything (validation.cpp
    ## InvalidBlockFound / AcceptBlock / ConnectTip; net_processing.cpp
    ## MaybePunishNodeForBlock).
    bfkInvalid   ## consensus verdict: mark failed (+descendants), punish sender
    bfkMutated   ## BLOCK_MUTATED: this body does not match the header's
                 ## commitments; punish the sender, do NOT mark the hash
    bfkUndecided ## not a verdict about the block: no mark, no punishment

proc blockFailureKind*(e: ValidationError): BlockFailureKind =
  ## Classify a block-acceptance ValidationError (see BlockFailureKind).
  ## Callers must ALSO confirm the body matches its header commitments
  ## (`bodyMatchesCommitments`) before acting on bfkInvalid: nimrod's
  ## validateBlock checks weight and sigop cost BEFORE the witness commitment,
  ## so a witness-stuffed copy of a valid block can surface as
  ## veBlockOverweight / veSigopExceeded (Core orders CheckWitnessMalleation
  ## first for exactly this reason, validation.cpp ContextualCheckBlock).
  ##
  ## Gate 6: EXHAUSTIVE — no `else`. A new ValidationError that nobody
  ## classified is a compile error here, never a silent verdict.
  case e
  of veBadMerkleRoot, veMutatedMerkleTree, veBadWitnessCommitment,
     veWitnessNonceSize, veUnexpectedWitness:
    bfkMutated
  of veOk, vePrevBlockMissing, veTooFarAhead, veTimeTooNew,
     veInsufficientChainWork, veCheckpointMismatch, veForkBelowCheckpoint,
     veFeeTooLow, veUtxoReadError, veScriptInternalError:
    bfkUndecided
  of veDuplicateTx, veBadPow, veExceedsTarget, veBadTimestamp,
     veBadCoinbaseSize, veBlockOverweight, veSigopExceeded, veInputsMissing,
     veDoubleSpend, veBadAmount, veImmatureCoinbase, veScriptVerifyFailed,
     veBadCoinbase, veNoCoinbase, veBadTxVersion, veDuplicateInput,
     veBadOutputValue, veVinEmpty, veVoutEmpty, veNegativeOutput,
     veOutputTooLarge, veBadBlockVersion, veSequenceLockNotSatisfied,
     veNonFinalTx, veBip30DuplicateOutput, veOutputsBelowInputs, veTxOversize,
     veTxOutTotalTooLarge, veNullPrevout, veFeesOutOfRange,
     veIncorrectProofOfWork, veTimeWarpAttack, veBadBlockLength,
     veMultipleCoinbase:
    bfkInvalid

const localErrorToken* = "local-error"
  ## Prefix for a side-branch / reorg hook failure that is not a statement
  ## about the block (an exception inside the hook). Never a verdict.

proc blockFailureKindOfToken*(tok: string): BlockFailureKind =
  ## Same classification for a BIP-22 reject token (the side-branch /
  ## reorg path only carries bip22String / bip22RejectToken output).
  ## A UTXO read failure ("utxo-read-error..."), a hook exception
  ## ("local-error...") or a fatal system fault ("fatal-error...") is local,
  ## never a verdict.
  ##
  ## Gate 6: STRICT ALLOW-LIST. A token is a verdict only if it is the exact
  ## bip22String of a ValidationError that blockFailureKind calls a verdict
  ## (or one of the two script-verify tokens the reorg hook can lead with);
  ## anything else — an unknown token, a free-form exception message — is
  ## undecided. (It used to be `else: bfkInvalid`, so any string a fault
  ## produced was a verdict by default.)
  if tok.startsWith(bip22String(veUtxoReadError)) or
     tok.startsWith(bip22String(veScriptInternalError)) or
     tok.startsWith(localErrorToken) or
     tok.startsWith(fatalErrorToken):
    return bfkUndecided
  case tok
  of "", "rejected", "inconclusive", "duplicate", "prev-blk-not-found",
     "bad-prevblk":
    return bfkUndecided
  of "block-script-verify-flag-failed", "mandatory-script-verify-flag-failed":
    return bfkInvalid
  else: discard
  if tok.startsWith("bad-version(0x") and tok.endsWith(")"):
    return blockFailureKind(veBadBlockVersion)
  var kind = bfkUndecided
  var seen = false
  for e in ValidationError:
    if e == veBadBlockVersion or e == veOk:
      continue
    let t = bip22String(e)
    if t == "rejected" or t != tok:
      continue
    let k = blockFailureKind(e)
    if not seen:
      kind = k
      seen = true
    elif k != kind:
      # Two errors share this token but disagree: not a verdict.
      return bfkUndecided
  kind

proc blockFailureKindOfApplyError*(err: string): BlockFailureKind =
  ## Classify the string acceptAndConnectBlock returns. Only its
  ## "acceptBlock rejected: <ValidationError>" form is a statement about the
  ## block; every other failure (missing prev index, connect / I/O errors,
  ## exceptions) is local and undecided.
  const prefix = "acceptBlock rejected: "
  if not err.startsWith(prefix):
    return bfkUndecided
  let rest = err[prefix.len .. ^1]
  for e in ValidationError:
    if rest == $e:
      return blockFailureKind(e)
  bfkUndecided

type
  UtxoReadGuard* = ref object
    ## Records a READ FAILURE seen by a UTXO / chain-DB lookup adapter whose
    ## signature cannot raise (`proc(op): Option[UtxoEntry] {.raises: [].}`).
    ## Such an adapter must return SOMETHING, and "none" is read downstream as
    ## a missing coin — bad-txns-inputs-missingorspent, a consensus verdict that
    ## nimrod persists as BLOCK_FAILED_VALID. So the adapter returns none AND
    ## sets `failed`; the caller then discards whatever verdict the check
    ## produced and reports veUtxoReadError (a local error) instead. A coin
    ## that is genuinely absent reads cleanly as none and leaves `failed`
    ## false, so it stays a verdict.
    failed*: bool
    msg*: string

proc newUtxoReadGuard*(): UtxoReadGuard = UtxoReadGuard()

proc noteReadFailure*(g: UtxoReadGuard, what: string) {.gcsafe, raises: [].} =
  if not g.failed:
    g.failed = true
    g.msg = what

proc guardedUtxoLookup*(
    lookup: proc(op: OutPoint): Option[UtxoEntry] {.gcsafe.},
    g: UtxoReadGuard): proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].} =
  ## Wrap a raising UTXO lookup (normally `ChainState.getUtxo`) for an API that
  ## needs a non-raising one; a raise is recorded in `g`, not swallowed.
  result = proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].} =
    try:
      lookup(op)
    except Exception as e:
      g.noteReadFailure("UTXO read " & $op.txid & ":" & $op.vout & ": " & e.msg)
      none(UtxoEntry)

proc guardedUtxoLookup*(cs: ChainState, g: UtxoReadGuard):
    proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].} =
  let csRef = cs
  guardedUtxoLookup(proc(op: OutPoint): Option[UtxoEntry] {.gcsafe.} =
                      csRef.getUtxo(op), g)

proc mempoolCheckTxToken*(e: ValidationError): string =
  ## Map a CheckTransaction (consensus/tx_check.cpp) ValidationError to the
  ## BARE Bitcoin Core reject token surfaced on the mempool RPC paths
  ## (sendrawtransaction / testmempoolaccept, where Core reports
  ## state.GetRejectReason()).  Only the errors that checkTransaction() can
  ## actually return are enumerated; anything else falls back to bip22String.
  case e
  of veVinEmpty: "bad-txns-vin-empty"
  of veVoutEmpty: "bad-txns-vout-empty"
  of veTxOversize: "bad-txns-oversize"
  of veNegativeOutput: "bad-txns-vout-negative"
  of veOutputTooLarge: "bad-txns-vout-toolarge"
  of veTxOutTotalTooLarge: "bad-txns-txouttotal-toolarge"
  of veDuplicateInput: "bad-txns-inputs-duplicate"
  of veNullPrevout: "bad-txns-prevout-null"
  of veBadCoinbaseSize: "bad-cb-length"
  else: bip22String(e)

# Merkle root computation with Bitcoin's duplicate-last-if-odd rule.
#
# CVE-2012-2459 mutation detection (Core consensus/merkle.cpp:46-63,
# ComputeMerkleRoot with bool* mutated): at the TOP of each level-collapse
# iteration — BEFORE the odd-tail duplication and BEFORE the pairwise hash —
# scan every COMPLETE adjacent pair (pos, pos+1) and set `mutated` if the two
# hashes are equal:
#     for pos in 0, 2, 4 ... while pos+1 < size: if h[pos]==h[pos+1] -> mutated
# The lone trailing element at an odd level is NOT compared at this level
# (pos+1 < size excludes it) — but once it is duplicated for the next level it
# becomes an identical adjacent pair caught on the NEXT level's scan. This is
# exactly Core's ordering; doing the scan AFTER the odd-dup (or comparing the
# lone tail against itself) would false-reject honest odd-N blocks.
#
# CheckBlock (Core validation.cpp CheckMerkleRoot) rejects bad-txns-duplicate
# when `mutated` is set, treating it identically to a bad merkle root.
proc computeMerkleRootMutated*(txids: seq[array[32, byte]],
                               mutated: var bool): array[32, byte] =
  ## Compute merkle root AND report CVE-2012-2459 mutation. `mutated` is set to
  ## true iff any complete adjacent pair at any level is identical (the
  ## duplicate-txid mutation), per Core ComputeMerkleRoot's `bool* mutated`.
  mutated = false
  if txids.len == 0:
    return default(array[32, byte])

  if txids.len == 1:
    return txids[0]

  var level = txids
  while level.len > 1:
    # Core merkle.cpp:49-53 — scan complete adjacent pairs at the TOP of the
    # level, BEFORE the odd-tail duplication below. Only pairs with pos+1 <
    # size are compared (the lone tail is excluded here, caught next level).
    var pos = 0
    while pos + 1 < level.len:
      if level[pos] == level[pos + 1]:
        mutated = true
      pos += 2

    var nextLevel: seq[array[32, byte]]
    var i = 0
    while i < level.len:
      var combined: array[64, byte]
      copyMem(addr combined[0], unsafeAddr level[i][0], 32)
      if i + 1 < level.len:
        copyMem(addr combined[32], unsafeAddr level[i + 1][0], 32)
      else:
        # Duplicate last hash if odd number
        copyMem(addr combined[32], unsafeAddr level[i][0], 32)
      nextLevel.add(doubleSha256(combined))
      i += 2
    level = nextLevel

  result = level[0]

proc computeMerkleRoot*(txids: seq[array[32, byte]]): array[32, byte] =
  ## Compute merkle root from a list of transaction hashes
  ## If odd number of elements, duplicate the last one.
  ## Mutation-agnostic wrapper over computeMerkleRootMutated (mutation is
  ## checked explicitly on the block-acceptance path; see checkBlock /
  ## validateBlock).
  var mutated = false
  computeMerkleRootMutated(txids, mutated)

proc computeWitnessCommitment*(wtxids: seq[array[32, byte]], reserved: array[32, byte]): array[32, byte] =
  ## Compute witness commitment for SegWit blocks
  ## witnessCommitment = SHA256d(witnessRoot || reserved)
  ## Reserved value is typically all zeros
  let witnessRoot = computeMerkleRoot(wtxids)
  var combined: array[64, byte]
  copyMem(addr combined[0], unsafeAddr witnessRoot[0], 32)
  copyMem(addr combined[32], unsafeAddr reserved[0], 32)
  doubleSha256(combined)

# Block subsidy calculation
proc getBlockSubsidy*(height: int32, params: ConsensusParams): Satoshi =
  ## Calculate block subsidy at given height
  ## Subsidy halves every 210,000 blocks (on mainnet)
  ## Returns 0 when halvings >= 64 (prevents overflow)
  let halvings = height div int32(params.subsidyHalvingInterval)
  if halvings >= 64:
    return Satoshi(0)
  var subsidy = 5_000_000_000'i64  # 50 BTC in satoshis
  subsidy = subsidy shr halvings
  Satoshi(subsidy)

# Block weight calculation
# IMPORTANT: weight = (non_witness_bytes * 3) + total_bytes
# This is equivalent to: (base_size * 4) + (witness_size * 1) - base_size
# = base_size * 3 + witness_size + base_size = non_witness * 3 + total
proc calculateBlockWeight*(blk: Block): int =
  ## Calculate block weight in weight units
  ## Weight = non-witness bytes * 3 + total bytes
  ## Max weight: 4,000,000 WU

  # Serialize block header (always 80 bytes, no witness)
  let headerWeight = 80 * 4

  # Transaction count varint (no witness)
  var txCountSize = 1
  if blk.txs.len >= 0xFD:
    if blk.txs.len <= 0xFFFF:
      txCountSize = 3
    elif blk.txs.len <= 0xFFFFFFFF:
      txCountSize = 5
    else:
      txCountSize = 9

  var totalWeight = headerWeight + (txCountSize * 4)

  for tx in blk.txs:
    let fullSize = serialize(tx, includeWitness = true).len
    let baseSize = serializeLegacy(tx).len

    # Weight = (baseSize * 3) + fullSize
    # This is the correct formula per BIP141
    let txWeight = (baseSize * 3) + fullSize
    totalWeight += txWeight

  totalWeight

proc calculateTransactionWeight*(tx: Transaction): int =
  ## Calculate transaction weight in weight units
  let fullSize = serialize(tx, includeWitness = true).len
  let baseSize = serializeLegacy(tx).len
  (baseSize * 3) + fullSize

proc getSigOpsAdjustedWeight*(weight: int64, sigopCost: int64, bytesPerSigop: int = DefaultBytesPerSigop): int64 =
  ## Return the weight adjusted upward for expensive sigops, matching
  ## Bitcoin Core GetSigOpsAdjustedWeight (policy/policy.cpp:390-393).
  ## weight_adjusted = max(weight, sigopCost * bytesPerSigop)
  ## When bytesPerSigop == 0 the sigop term is ignored (no adjustment).
  if bytesPerSigop == 0:
    return weight
  max(weight, sigopCost * int64(bytesPerSigop))

proc getVirtualTransactionSize*(weight: int64, sigopCost: int64, bytesPerSigop: int = DefaultBytesPerSigop): int64 =
  ## Compute the virtual transaction size (weight reinterpreted as vbytes)
  ## with optional sigop-cost adjustment.
  ## Mirrors Bitcoin Core GetVirtualTransactionSize (policy/policy.cpp:395-398):
  ##   vsize = ceil(max(weight, sigopCost * bytesPerSigop) / WITNESS_SCALE_FACTOR)
  ##         = (getSigOpsAdjustedWeight(...) + 3) / 4
  ## When sigopCost == 0 and bytesPerSigop == 0 this reduces to ceil(weight/4).
  (getSigOpsAdjustedWeight(weight, sigopCost, bytesPerSigop) + int64(WitnessScaleFactor) - 1) div int64(WitnessScaleFactor)

proc getVirtualTransactionSize*(tx: Transaction, sigopCost: int64 = 0, bytesPerSigop: int = DefaultBytesPerSigop): int64 =
  ## Convenience overload: compute vsize directly from a Transaction.
  ## Mirrors Bitcoin Core GetVirtualTransactionSize(const CTransaction&, ...)
  ## (policy/policy.cpp:400-403 and policy/policy.h:186-189).
  getVirtualTransactionSize(int64(calculateTransactionWeight(tx)), sigopCost, bytesPerSigop)

# Coinbase validation
proc isCoinbase*(tx: Transaction): bool =
  ## Check if transaction is a coinbase transaction
  tx.inputs.len == 1 and
  tx.inputs[0].prevOut.txid == TxId(default(array[32, byte])) and
  tx.inputs[0].prevOut.vout == 0xffffffff'u32

proc encodeBip34Height*(height: int32): seq[byte] =
  ## Build the canonical BIP-34 byte encoding for a block height.
  ## Mirrors Bitcoin Core's CScript() << nHeight (script.h:433-448):
  ##   height == 0  → OP_0 (0x00), single byte
  ##   1..16        → OP_1..OP_16 (0x51..0x60), single byte
  ##   otherwise    → length-prefixed sign-magnitude CScriptNum
  if height == 0:
    return @[byte(0x00)]
  if height >= 1 and height <= 16:
    return @[byte(0x50'u8 + uint8(height))]
  # CScriptNum: minimal little-endian sign-magnitude with length prefix.
  var h = uint32(height)
  var le: seq[byte]
  while h > 0:
    le.add(byte(h and 0xff))
    h = h shr 8
  # If high bit of last byte is set, append zero sign byte.
  if (le[^1] and 0x80'u8) != 0:
    le.add(0x00'u8)
  result = newSeq[byte](1 + le.len)
  result[0] = byte(le.len)
  for i, b in le:
    result[1 + i] = b

proc validateCoinbaseSizeOnly*(tx: Transaction): ValidationResult[void] =
  ## Context-free coinbase scriptSig length check.
  ## Bitcoin Core consensus/tx_check.cpp:49: 2 <= scriptSig.size() <= 100.
  ## Called from checkBlock (no height available); BIP-34 prefix check is
  ## deferred to validateCoinbase (called from validateBlock with height).
  if tx.inputs.len == 0:
    return voidErr(veNoCoinbase)
  let scriptSigLen = tx.inputs[0].scriptSig.len
  if scriptSigLen < 2 or scriptSigLen > 100:
    return voidErr(veBadCoinbaseSize)
  ok()

proc validateCoinbase*(tx: Transaction, height: int32, params: ConsensusParams): ValidationResult[void] =
  ## Validate coinbase transaction structure
  if not isCoinbase(tx):
    return voidErr(veNoCoinbase)

  # BIP34: coinbase scriptSig must start with the byte-exact canonical encoding
  # of the block height. Bitcoin Core validation.cpp:4151-4159:
  #   CScript expect = CScript() << nHeight;
  #   sig.size() >= expect.size() && equal(expect, sig[:expect.size()])
  if height >= int32(params.bip34Height):
    let scriptSig = tx.inputs[0].scriptSig
    let expect = encodeBip34Height(height)
    if scriptSig.len < expect.len:
      return voidErr(veBadCoinbase)
    for i in 0 ..< expect.len:
      if scriptSig[i] != expect[i]:
        return voidErr(veBadCoinbase)

  # Check scriptSig size (2-100 bytes per protocol)
  let scriptSigLen = tx.inputs[0].scriptSig.len
  if scriptSigLen < 2 or scriptSigLen > 100:
    return voidErr(veBadCoinbaseSize)

  ok()

# Locktime / sequence constants (mirror blocktemplate.nim to avoid import cycle)
const LocktimeThreshold* = 500_000_000'u32  ## Below: block height; at/above: Unix timestamp
const SequenceFinal* = 0xFFFFFFFF'u32       ## Disables relative locktime enforcement

# Witness commitment extraction and validation
const WitnessCommitmentPrefix* = [0x6a'u8, 0x24, 0xaa, 0x21, 0xa9, 0xed]

proc findWitnessCommitment*(tx: Transaction): Option[array[32, byte]] =
  ## Find witness commitment in coinbase transaction
  ## Returns the 32-byte commitment if found
  ## Commitment format: OP_RETURN OP_PUSHBYTES_36 0xaa21a9ed <32-byte commitment>
  for i in countdown(tx.outputs.len - 1, 0):
    let script = tx.outputs[i].scriptPubKey
    if script.len >= 38:
      var matches = true
      for j in 0 ..< 6:
        if script[j] != WitnessCommitmentPrefix[j]:
          matches = false
          break
      if matches:
        var commitment: array[32, byte]
        copyMem(addr commitment[0], unsafeAddr script[6], 32)
        return some(commitment)
  none(array[32, byte])

proc getWitnessReservedValue*(tx: Transaction): array[32, byte] =
  ## Get witness reserved value from coinbase witness.
  ## Returns all-zeros if no witness or wrong size (caller must validate size separately).
  if tx.witnesses.len > 0 and tx.witnesses[0].len > 0:
    let stack = tx.witnesses[0]
    if stack.len > 0 and stack[0].len == 32:
      copyMem(addr result[0], unsafeAddr stack[0][0], 32)

proc checkWitnessMalleation*(blk: Block, segwitActive: bool): ValidationResult[void] =
  ## CheckWitnessMalleation — BIP-141 witness commitment validation.
  ##
  ## Mirrors Bitcoin Core validation.cpp:3864-3916 (CheckWitnessMalleation)
  ## as called from ContextualCheckBlock (validation.cpp:4169).
  ##
  ## Gates (12):
  ##   G1  segwitActive controls the two branches below.
  ##   G2  Scan coinbase outputs, keep the LAST one matching the 6-byte magic
  ##       (OP_RETURN 0x24 0xaa 0x21 0xa9 0xed) with size >= 38 bytes.
  ##   G3  MINIMUM_WITNESS_COMMITMENT = 38 bytes enforced in findWitnessCommitment.
  ##   G4  Magic bytes: 0x6a 0x24 0xaa 0x21 0xa9 0xed enforced in findWitnessCommitment.
  ##   G5  If segwit active and commitment found:
  ##         coinbase witness[0] (per-input stack 0) must have exactly 1 item …
  ##   G6  … of exactly 32 bytes (= witness nonce). → "bad-witness-nonce-size"
  ##   G7  Coinbase wtxid is all-zeros; non-coinbase wtxids are GetWitnessHash().
  ##   G8  Witness merkle root = ComputeMerkleRoot(wtxids) (same alg as txid root).
  ##   G9  commitment = SHA256d(witnessRoot || nonce) must match the 32 bytes at
  ##       script offset [6..37]. → "bad-witness-merkle-match"
  ##   G10 If segwit active but NO commitment present: OK (no error).
  ##   G11 If segwit NOT active: any transaction with non-empty witness data
  ##       is illegal. → "unexpected-witness"
  ##   G12 Block has at least 1 tx (coinbase) — asserted before this call.
  let commitmentOpt = findWitnessCommitment(blk.txs[0])
  if segwitActive and commitmentOpt.isSome:
    # G5+G6: coinbase witness[input 0] must be a stack of exactly 1 item of 32 bytes.
    # Core validation.cpp:3878-3885.
    let witnessStack =
      if blk.txs[0].witnesses.len > 0: blk.txs[0].witnesses[0]
      else: newSeq[seq[byte]]()
    if witnessStack.len != 1 or witnessStack[0].len != 32:
      return voidErr(veWitnessNonceSize)

    # G7+G8+G9: compute witness merkle root, then SHA256d(root || nonce).
    # Core validation.cpp:3890-3898.
    var wtxids: seq[array[32, byte]]
    wtxids.add(default(array[32, byte]))  # coinbase wtxid is all-zeros
    for i in 1 ..< blk.txs.len:
      wtxids.add(array[32, byte](blk.txs[i].wtxid()))

    var nonce: array[32, byte]
    copyMem(addr nonce[0], unsafeAddr witnessStack[0][0], 32)
    let computedCommitment = computeWitnessCommitment(wtxids, nonce)

    if computedCommitment != commitmentOpt.get():
      return voidErr(veBadWitnessCommitment)
    # Commitment validated: return early (Core validation.cpp:3900-3902 `return true`).
    return ok()

  # No witness commitment was found (segwit inactive, OR segwit active but
  # coinbase has no 0xaa21a9ed output).  Core validation.cpp:3905-3913:
  # "No witness data is allowed in blocks that don't commit to witness data."
  # This scan runs for BOTH the segwit-inactive case (G11) AND the
  # segwit-active-no-commitment case (fixes the previous G10 false-accept).
  for tx in blk.txs:
    for inputIdx in 0 ..< tx.witnesses.len:
      if tx.witnesses[inputIdx].len > 0:
        return voidErr(veUnexpectedWitness)

  ok()

proc isNoCoinbase64ByteMutated*(blk: Block): bool =
  ## Core IsBlockMutated (validation.cpp), the clause after CheckMerkleRoot:
  ## a body whose first transaction is not a coinbase is MUTATED if any of
  ## its transactions serializes to exactly 64 bytes without witness.
  ##
  ## A 64-byte transaction has the size of an inner merkle node (two 32-byte
  ## hashes), so for a real 2-tx block whose cbTxid||tx2Txid happens to parse
  ## as a legacy transaction, the one-"transaction" body holding that parse
  ## reproduces the header's merkle root ("Weaknesses in Bitcoin's Merkle
  ## Root Construction", section 3.1). That forged body fails with
  ## bad-cb-missing, and pinning the failure on the block HASH would condemn
  ## the real block and its descendants.
  ##
  ## Not a consensus change: it only fires for bodies without a coinbase
  ## first, which can never be valid; it changes the verdict from "this hash
  ## is invalid" to "this copy is mutated". A body that starts with a
  ## coinbase is never caught here (Core neglects a 64-byte coinbase: it
  ## needs at least 224 bits of work), so a valid block that contains a
  ## 64-byte transaction is unaffected.
  if blk.txs.len > 0 and blk.txs[0].isCoinbase():
    return false
  for tx in blk.txs:
    if serializeLegacy(tx).len == 64:
      return true
  false

proc bodyMatchesCommitments*(blk: Block, segwitActive: bool): bool =
  ## True when this body is the one the header commits to: merkle root matches
  ## and is not CVE-2012-2459-mutated, it is not a no-coinbase body holding a
  ## 64-byte transaction (an inner merkle node passed off as a transaction),
  ## and the witness data matches the coinbase commitment (or there is none
  ## and no witness). Only then can a validation failure be pinned on the
  ## block HASH rather than on this copy. Core's IsBlockMutated clauses in
  ## its order; unlike Core, witness malleation is still checked for a
  ## no-coinbase body without a 64-byte tx (pre-existing, stricter only in
  ## downgrading a never-valid body to "mutated").
  if blk.txs.len == 0:
    return false
  var txHashes: seq[array[32, byte]]
  for tx in blk.txs:
    txHashes.add(array[32, byte](tx.txid()))
  var mutated = false
  let root = computeMerkleRootMutated(txHashes, mutated)
  if mutated or root != blk.header.merkleRoot:
    return false
  if isNoCoinbase64ByteMutated(blk):
    return false
  checkWitnessMalleation(blk, segwitActive).isOk

# Median Time Past (MTP) calculation
proc getMedianTimePast*(prevHeaders: seq[BlockHeader]): uint32 =
  ## Calculate Median Time Past from previous 11 block headers
  ## If fewer than 11 blocks, use what's available
  var timestamps: seq[uint32]
  for header in prevHeaders:
    timestamps.add(header.timestamp)

  if timestamps.len == 0:
    return 0

  timestamps.sort()
  timestamps[timestamps.len div 2]

proc getMtpForHeight*(utxos: ChainDb, height: int32): uint32 =
  ## Get Median Time Past for a given block height
  ## Uses the previous 11 block headers (or fewer if near genesis)
  ## This is the MTP at the tip of the chain when block `height` is being mined
  if height < 0:
    return 0

  var headers: seq[BlockHeader]
  var h = height
  for i in 0 ..< MedianTimeSpan:
    if h < 0:
      break
    let idxOpt = utxos.getBlockHashByHeight(h)
    if idxOpt.isNone:
      break
    let blockIdxOpt = utxos.getBlockIndex(idxOpt.get())
    if blockIdxOpt.isNone:
      break
    headers.add(blockIdxOpt.get().header)
    dec h

  getMedianTimePast(headers)

proc getMtpForBlockIndex*(utxos: ChainDb, prevIndex: BlockIndex): uint32 =
  ## Get Median Time Past by walking the hash-linked parent chain from prevIndex.
  ##
  ## This mirrors Core's GetMedianTimePast (chain.h:233-245) which walks
  ## `pindex->pprev`, giving the correct MTP for any block — including side-branch
  ## blocks whose ancestors are not at the expected active-chain heights.
  ##
  ## getMtpForHeight is unreliable for side-branch contexts because the height->hash
  ## index is last-writer-wins per height and may point to a different block than
  ## the one being validated.  Use this function wherever chain-context MTP is
  ## needed for block-header or block validation (time-too-old, BIP-113 cutoff).
  var headers: seq[BlockHeader]
  var cur = prevIndex
  for i in 0 ..< MedianTimeSpan:
    headers.add(cur.header)
    let parentOpt = utxos.getBlockIndex(cur.header.prevBlock)
    if parentOpt.isNone:
      break
    cur = parentOpt.get()
  getMedianTimePast(headers)

proc extendAncestorPath*(utxos: ChainDb, path: var seq[BlockIndex],
                         targetHeight: int32): Option[BlockIndex] =
  ## `path` is a hash-linked ancestor path: path[0] is the start block and
  ## path[i] is its ancestor at height path[0].height - i.  Extend it by
  ## following header.prevBlock until it reaches `targetHeight`, and return the
  ## ancestor there.  Already-walked heights are answered from `path`, so a
  ## caller resolving several heights below the same start walks each block once.
  ##
  ## Never consults the height->hash index.  That index is not a description of
  ## `path[0]`'s chain: inside handleReorg the new branch's rows are only staged
  ## in the uncommitted WriteBatch, and header sync (network/sync.nim) fills
  ## EMPTY slots with header-only blocks of whatever branch it saw first, so a
  ## row that names a block on the branch does not imply that the rows below it
  ## do.  none() if `targetHeight` is above path[0] or negative, or if a parent
  ## row is missing or has an inconsistent height (caller decides how to fail).
  if path.len == 0 or targetHeight < 0 or targetHeight > path[0].height:
    return none(BlockIndex)
  let want = int(path[0].height - targetHeight)
  while path.len <= want:
    let cur = path[^1]
    let parentOpt = utxos.getBlockIndex(cur.header.prevBlock)
    if parentOpt.isNone:
      return none(BlockIndex)
    let parent = parentOpt.get()
    if parent.height != cur.height - 1:
      return none(BlockIndex)
    path.add parent
  some(path[want])

proc getAncestorIndex*(utxos: ChainDb, start: BlockIndex,
                       targetHeight: int32): Option[BlockIndex] =
  ## The ancestor of `start` at `targetHeight` on `start`'s OWN chain — Core's
  ## CBlockIndex::GetAncestor (chain.cpp), which follows pprev/pskip and never
  ## consults the active chain.  Pure hash-linked walk; see extendAncestorPath.
  var path = @[start]
  extendAncestorPath(utxos, path, targetHeight)

# ============================================================================
# Per-block script verification flags — faithful port of Bitcoin Core
# GetBlockScriptFlags (validation.cpp:2249-2289).
#
# Core's sequence is THREE steps and the ORDER IS LOAD-BEARING:
#
#   1. BASE      seed P2SH | WITNESS | TAPROOT unconditionally, for every
#                block at every height (validation.cpp:2262).  Core has had no
#                BIP16Height and no taprootHeight in this path since v23 — the
#                two historical rule violators are handled by step 2, NOT by a
#                height gate.  Any height gate on these three is a consensus bug.
#   2. EXCEPTION on a block-hash hit in consensusparams.script_flag_exceptions,
#                REPLACE the whole flag set with the table's value
#                (validation.cpp:2264-2267).  This is an assignment, NOT an
#                early return.
#   3. HEIGHT    OR the four still-height-gated flags ON TOP of step 2's result
#                (validation.cpp:2268-2286): DERSIG (BIP66), CLTV (BIP65),
#                CSV (BIP68/112/113) and NULLDUMMY (BIP147, rides SegWit).
#
# Why step 3 must run AFTER step 2: block 692261's exception value is
# P2SH|WITNESS.  Returning early there would drop DERSIG|CLTV|CSV|NULLDUMMY,
# all four of which ARE active at height 692261 — a false-accept of scripts
# Core rejects under BIP-66/65/112/147.
#
# NEVER add policy flags here.  NULLFAIL, CLEANSTACK, LOW_S, STRICTENC,
# MINIMALDATA, MINIMALIF and WITNESS_PUBKEYTYPE are STANDARD_SCRIPT_VERIFY_FLAGS
# (policy/policy.h:125) and belong only in mempool policy checks.
# ============================================================================

## SCRIPT_VERIFY_NONE — the empty consensus flag set.
const ScriptVerifyNone*: set[ScriptFlags] = {}

## Bitcoin Core script_flag_exceptions: historical blocks that violate a rule
## which is otherwise enforced unconditionally (kernel/chainparams.cpp:85-88,
## 210-211).
##
## BYTE ORDER: these keys are in DISPLAY order (big-endian hex, leading zeros
## first) because that is exactly what `$BlockHash` emits — it walks the
## internal little-endian array backwards (primitives/types.nim:28-31).  Every
## production caller derives its key with `$BlockHash(doubleSha256(...))`, so
## the orientations match.  Do not "byte-swap" these constants; see the
## reversed-hash negative control in tests/test_script_flag_exceptions.nim.

## BIP16 exception block (mainnet height 170060): contains a P2SH-violating tx
## mined before P2SH enforcement.  Core maps it to SCRIPT_VERIFY_NONE.
const BIP16_EXCEPTION_HASH* = "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22"

## Taproot exception block (mainnet height 692261): violated the Taproot rules
## before activation.  Core maps it to SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS.
const TAPROOT_EXCEPTION_HASH* = "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad"

## BIP16 exception block (testnet3): the same P2SH violation, retroactively
## applied to testnet (kernel/chainparams.cpp:210-211).  Core maps it to
## SCRIPT_VERIFY_NONE.
const TESTNET3_BIP16_EXCEPTION_HASH* = "00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105"

proc scriptFlagException*(network: Network, blockHash: string): Option[set[ScriptFlags]] =
  ## Look up `blockHash` in this network's script_flag_exceptions table.
  ## Returns the REPLACEMENT flag set when the block is an exception, else none.
  ## Mainnet and testnet3 are the only networks with entries in Core.
  if blockHash.len == 0:
    return none(set[ScriptFlags])
  case network
  of Mainnet:
    if blockHash == BIP16_EXCEPTION_HASH:
      return some(ScriptVerifyNone)
    if blockHash == TAPROOT_EXCEPTION_HASH:
      return some({sfP2SH, sfWitness})
  of Testnet3:
    if blockHash == TESTNET3_BIP16_EXCEPTION_HASH:
      return some(ScriptVerifyNone)
  else:
    discard
  none(set[ScriptFlags])

proc getBlockScriptFlags*(height: int32, params: ConsensusParams,
                          blockHash: string = ""): set[ScriptFlags] =
  ## Consensus-only script verification flags for the block at `height` whose
  ## hash is `blockHash` (display-order hex, i.e. `$BlockHash(...)`).
  ##
  ## `blockHash` defaults to "" ONLY so the mempool can ask for "the flags the
  ## next block will enforce" (Core MemPoolAccept::ConsensusScriptChecks passes
  ## the tip index, which is never an exception block).  Every BLOCK-validation
  ## caller MUST pass the real hash — omitting it silently skips step 2.

  # Step 1 — BASE.  Unconditional; no height gate on any of these three.
  result = {sfP2SH, sfWitness, sfTaproot}

  # Step 2 — EXCEPTION.  Replaces the entire set; does NOT return early.
  let exception = scriptFlagException(params.network, blockHash)
  if exception.isSome:
    result = exception.get()

  # Step 3 — HEIGHT gates, OR-ed on top of step 2's result.

  # DERSIG (BIP66)
  if height >= int32(params.bip66Height):
    result.incl(sfDERSig)

  # CHECKLOCKTIMEVERIFY (BIP65)
  if height >= int32(params.bip65Height):
    result.incl(sfCheckLockTimeVerify)

  # CHECKSEQUENCEVERIFY (BIP112) — activated with CSV (BIP68/112/113)
  if height >= int32(params.csvHeight):
    result.incl(sfCheckSequenceVerify)

  # NULLDUMMY (BIP147) — activated simultaneously with SegWit.
  # NOTE: WITNESS itself is NOT gated here (step 1 sets it unconditionally,
  # matching Core); only NULLDUMMY rides the SegWit activation height.
  if height >= int32(params.segwitHeight):
    result.incl(sfNullDummy)

# ============================================================================
# BIP68 Sequence Lock Functions
# ============================================================================

type
  SequenceLock* = object
    ## The result of calculating sequence locks for a transaction
    minHeight*: int32    ## Minimum block height for inclusion (-1 = no height constraint)
    minTime*: int64      ## Minimum MTP for inclusion (-1 = no time constraint)

proc bip68VersionActive*(version: int32): bool =
  ## BIP-68 applies only when version >= 2. Core stores version as uint32_t and
  ## compares it UNSIGNED (fEnforceBIP68 = tx.version >= 2, tx_verify.cpp:51), so a
  ## high-bit version (e.g. 0x80000002) STILL enforces BIP-68. nimrod stores version
  ## as int32; a signed `>= 2` would treat 0x80000002 as negative and SKIP
  ## enforcement, false-accepting a tx whose relative timelock is unmet (a chain
  ## split). Compare unsigned -- same as OP_CSV (interpreter.nim:2176).
  cast[uint32](version) >= 2'u32

proc calculateSequenceLocks*(
  tx: Transaction,
  prevHeights: var seq[int32],
  blockHeight: int32,
  getMtpAtHeight: proc(height: int32): uint32,
  params: ConsensusParams
): SequenceLock =
  ## Calculate the sequence locks for a transaction per BIP68
  ##
  ## prevHeights: height at which each input's UTXO was mined (modified in place;
  ##              set to 0 for inputs with disable flag set)
  ## blockHeight: the height of the block we're evaluating for inclusion
  ## getMtpAtHeight: function to get median time past at a given height
  ##
  ## Returns SequenceLock with minHeight and minTime that must be satisfied
  ## The semantics use nLockTime convention: values are the LAST INVALID height/time,
  ## so the tx is valid when blockHeight > minHeight and blockMTP > minTime.
  ## A value of -1 means no constraint.
  ##
  ## BIP68 only applies when tx.version >= 2.

  result.minHeight = -1
  result.minTime = -1

  # BIP68 only applies to transactions with version >= 2 (compared unsigned).
  if not bip68VersionActive(tx.version):
    return result

  # BIP68 must be enforced (caller should check height >= csvHeight)
  assert prevHeights.len == tx.inputs.len

  for i, input in tx.inputs:
    let nSequence = input.sequence

    # If bit 31 is set, this input opts out of BIP68 relative lock-time
    if (nSequence and SequenceLockDisableFlag) != 0:
      # Mark this input as not contributing to sequence locks
      prevHeights[i] = 0
      continue

    let coinHeight = prevHeights[i]

    # Check if this is a time-based or height-based lock
    if (nSequence and SequenceLockTypeFlag) != 0:
      # Time-based relative lock
      # The lock is measured from the MTP of the block *prior* to the one containing
      # the UTXO being spent (i.e., MTP when that UTXO was the chain tip)
      let coinMtp = getMtpAtHeight(max(coinHeight - 1, 0))

      # Extract the 16-bit lock value and convert to seconds (512-second granularity)
      let lockValue = int64(nSequence and SequenceLockMask) shl SequenceLockGranularity

      # The required time is coinMtp + lockValue - 1 (nLockTime semantics: last invalid)
      let requiredTime = int64(coinMtp) + lockValue - 1
      if requiredTime > result.minTime:
        result.minTime = requiredTime
    else:
      # Height-based relative lock
      # The lock is the number of blocks that must be mined after the UTXO's block
      let lockValue = int32(nSequence and SequenceLockMask)

      # Required height is coinHeight + lockValue - 1 (nLockTime semantics: last invalid)
      let requiredHeight = coinHeight + lockValue - 1
      if requiredHeight > result.minHeight:
        result.minHeight = requiredHeight

proc checkSequenceLocks*(
  lock: SequenceLock,
  blockHeight: int32,
  blockMtp: uint32
): bool =
  ## Check if the sequence locks are satisfied for inclusion in a block
  ##
  ## blockHeight: the height of the block being created/validated
  ## blockMtp: the median time past of the PREVIOUS block (block at height - 1)
  ##
  ## Returns true if the transaction can be included in this block.
  ## The semantics follow nLockTime: lock values are the LAST INVALID height/time.

  # Height check: blockHeight must be > minHeight
  if lock.minHeight >= blockHeight:
    return false

  # Time check: blockMtp must be > minTime
  if lock.minTime >= int64(blockMtp):
    return false

  true

proc checkSequenceLocksForTx*(
  tx: Transaction,
  utxos: proc(op: OutPoint): Option[UtxoEntry],
  blockHeight: int32,
  prevBlockMtp: uint32,
  getMtpAtHeight: proc(height: int32): uint32,
  params: ConsensusParams,
  intraBlockUtxos: Table[string, UtxoEntry] = initTable[string, UtxoEntry]()
): ValidationResult[void] =
  ## Check BIP68 sequence locks for a single transaction
  ##
  ## tx: the transaction to check
  ## utxos: function to look up UTXOs by outpoint
  ## blockHeight: height of the block we're checking for inclusion
  ## prevBlockMtp: MTP of the block at height (blockHeight - 1)
  ## getMtpAtHeight: function to get MTP at any height
  ## intraBlockUtxos: UTXOs created earlier in the same block
  ##
  ## Returns error if sequence locks are not satisfied

  # BIP68 only applies if tx version >= 2 (compared unsigned).
  if not bip68VersionActive(tx.version):
    return ok()

  # Coinbase transactions don't have sequence locks
  if isCoinbase(tx):
    return ok()

  # Build the prevHeights array: height at which each input's UTXO was mined
  var prevHeights = newSeq[int32](tx.inputs.len)

  for i, input in tx.inputs:
    let intraKey = utxoMapKey(input.prevOut.txid, input.prevOut.vout)
    var utxoOpt: Option[UtxoEntry]

    if intraKey in intraBlockUtxos:
      utxoOpt = some(intraBlockUtxos[intraKey])
    else:
      utxoOpt = utxos(input.prevOut)

    if utxoOpt.isNone:
      # Input not found - let validateTransaction handle this error
      return ok()

    prevHeights[i] = utxoOpt.get().height

  # Calculate sequence locks
  let lock = calculateSequenceLocks(tx, prevHeights, blockHeight, getMtpAtHeight, params)

  # Check if locks are satisfied
  if not checkSequenceLocks(lock, blockHeight, prevBlockMtp):
    return voidErr(veSequenceLockNotSatisfied)

  ok()

# Transaction validation
proc validateTransaction*(
  tx: Transaction,
  utxos: proc(op: OutPoint): Option[UtxoEntry],
  height: int32,
  params: ConsensusParams,
  intraBlockUtxos: Table[string, UtxoEntry] = initTable[string, UtxoEntry]()
): ValidationResult[int64] =
  ## Validate a non-coinbase transaction
  ## Returns the fee (inputValue - outputValue) on success
  ## CRITICAL: intraBlockUtxos allows spending outputs created earlier in the same block

  # Must have at least one input and output
  if tx.inputs.len == 0:
    return err(int64, veInputsMissing)
  if tx.outputs.len == 0:
    return err(int64, veBadOutputValue)

  # Check for duplicate inputs (CVE-2018-17144)
  var seenInputs = initTable[string, bool]()
  for inp in tx.inputs:
    let key = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
    if key in seenInputs:
      return err(int64, veDuplicateInput)
    seenInputs[key] = true

  # Non-coinbase: no null prevouts (Core consensus/tx_check.cpp:54-56)
  # "bad-txns-prevout-null"
  if not isCoinbase(tx):
    for inp in tx.inputs:
      if inp.prevOut.txid == TxId(default(array[32, byte])) and inp.prevOut.vout == 0xFFFFFFFF'u32:
        return err(int64, veNullPrevout)

  # Check output values (CVE-2010-5139)
  # Use distinct error codes matching Core tx_check.cpp / bip22String mapping.
  var totalOutput = int64(0)
  for output in tx.outputs:
    let value = int64(output.value)
    if value < 0:
      return err(int64, veNegativeOutput)
    if value > int64(MaxMoney):
      return err(int64, veOutputTooLarge)
    totalOutput += value
    if totalOutput > int64(MaxMoney):
      return err(int64, veTxOutTotalTooLarge)

  # Gather inputs and check availability
  var totalInput = int64(0)
  for inp in tx.inputs:
    # First check intra-block UTXOs (outputs created earlier in this block)
    let intraKey = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
    var utxoOpt: Option[UtxoEntry]

    if intraKey in intraBlockUtxos:
      utxoOpt = some(intraBlockUtxos[intraKey])
    else:
      utxoOpt = utxos(inp.prevOut)

    if utxoOpt.isNone:
      return err(int64, veInputsMissing)

    let utxo = utxoOpt.get()

    # Check coinbase maturity
    if utxo.isCoinbase:
      let age = height - utxo.height
      if age < int32(params.coinbaseMaturity):
        return err(int64, veImmatureCoinbase)

    let inputValue = int64(utxo.output.value)
    if inputValue < 0 or inputValue > int64(MaxMoney):
      return err(int64, veBadAmount)

    totalInput += inputValue
    if totalInput > int64(MaxMoney):
      return err(int64, veBadAmount)

  # Fee = input - output (must be non-negative)
  # Core consensus/tx_verify.cpp::CheckTxInputs:
  #   state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout", ...)
  let fee = totalInput - totalOutput
  if fee < 0:
    return err(int64, veOutputsBelowInputs)

  ok(fee)

# Block header validation

## Field-copy a ConsensusParams into the minimal pow.PowParams the PoW
## primitives need (mirrors the inline copy in contextualCheckBlockHeader and
## the validation.nim:880-894 nextwork call site). Centralised so the
## CheckProofOfWork range fold and the GetNextWorkRequired diffbits gate build
## the SAME params object.
proc toPowParams(params: ConsensusParams): pow.PowParams =
  let powNetwork: pow.NetworkKind = case params.network
    of Mainnet:  pow.Mainnet
    of Testnet3: pow.Testnet3
    of Testnet4: pow.Testnet4
    of Regtest:  pow.Regtest
    of Signet:   pow.Signet
  pow.PowParams(
    network:                     powNetwork,
    powLimit:                    params.powLimit,
    powTargetTimespan:           params.powTargetTimespan,
    powTargetSpacing:            params.powTargetSpacing,
    powAllowMinDifficultyBlocks: params.powAllowMinDifficultyBlocks,
    powNoRetargeting:            params.powNoRetargeting,
    enforceBIP94:                params.enforceBIP94
  )

proc validateBlockHeader*(
  header: BlockHeader,
  prevIndex: BlockIndex,
  params: ConsensusParams,
  checkPow: bool = true,
  minPowChecked: bool = true,
  currentTime: int64 = 0
): ValidationResult[void] =
  ## Validate block header against consensus rules.
  ##
  ## Checks: PoW hash meets nBits target, timestamp not too far in future,
  ## and prevBlock hash matches.
  ##
  ## minPowChecked: true if the PRESYNC/REDOWNLOAD anti-DoS pipeline has
  ##   already verified that the claimed chain work meets minimumChainWork.
  ##   Pass false for headers received directly from a random peer before
  ##   PRESYNC completes.  When false and params.minimumChainWork is non-zero,
  ##   the header is rejected immediately with veInsufficientChainWork.
  ##   Reference: validation.cpp:4229 — `if (!min_pow_checked) return
  ##   state.Invalid(BLOCK_HEADER_LOW_WORK, "too-little-chainwork")`.
  ##
  ## currentTime: flag-gated injectable wall clock for the time-too-new gate
  ##   (mirrors the `checkPow` injectable-PoW pattern). Sentinel 0 (the default)
  ##   means "use the real wall clock" (getTime()), so production callers that
  ##   omit it are byte-identical to the previous behaviour. A non-zero value
  ##   pins `now` deterministically (differential / fJustCheck path) so the
  ##   future-time boundary can be exercised without depending on the host clock.
  ##   Core compares against NodeClock::now() (validation.cpp:4108); injecting it
  ##   is the same seam Core's mocktime / SetMockTime provides for tests.
  ##
  ## NOTE: This proc does NOT have access to the chain DB, so it cannot
  ## enforce MTP (time-too-old), bad-diffbits, bad-version, or
  ## time-timewarp-attack. Those contextual checks are performed by
  ## contextualCheckBlockHeader (called from validateBlock).

  # G8 (W97): too-little-chainwork gate.
  # Reject headers from peers that have not passed PRESYNC work validation,
  # unless the network has no minimum work requirement (regtest / all-zero).
  # Core validation.cpp:4220-4229 — AcceptBlockHeader calls this immediately
  # after the prevBlock lookup; only the PRESYNC-validated path sets
  # min_pow_checked=true.
  if not minPowChecked:
    var isZeroMinWork = true
    for b in params.minimumChainWork:
      if b != 0:
        isZeroMinWork = false
        break
    if not isZeroMinWork:
      return voidErr(veInsufficientChainWork)

  # Check proof of work — Core CheckBlockHeader -> CheckProofOfWork
  # (validation.cpp:3831 -> pow.cpp). CheckProofOfWork folds THREE rejections
  # into one high-hash verdict: (a) nBits malformed (mantissa sign bit set =>
  # fNegative, or target == 0), (b) target > powLimit (out-of-range difficulty),
  # (c) the actual hash > target. nimrod's pow.checkProofOfWork (pow.nim:49-66)
  # implements all three; the bare params.hashMeetsTarget used previously only
  # did (c), so a header whose nBits encoded an above-powLimit / zero / negative
  # target slipped past this gate (and, with a crafted prev so GetNextWorkRequired
  # returns the same out-of-range bits, past bad-diffbits too) — a false-accept.
  # Routing through pow.checkProofOfWork closes that fold to match Core. Still
  # gated by checkPow, so production (always checkPow=true) only gains the Core
  # rejections, never relaxes; the synthetic/fJustCheck path (checkPow=false) is
  # unchanged.
  if checkPow:
    let headerBytes = serialize(header)
    let hash = BlockHash(doubleSha256(headerBytes))
    if not pow.checkProofOfWork(hash, header.bits, toPowParams(params)):
      return voidErr(veExceedsTarget)

  # Check timestamp not too far in future (time-too-new).
  # Core: block.Time() > NodeClock::now() + MAX_FUTURE_BLOCK_TIME (validation.cpp:4108).
  # Use int64 arithmetic to avoid uint32 wrap-around when now is large.
  #
  # Clock source (the `now` Core compares against):
  #   * currentTime != 0  -> the INJECTED deterministic clock (differential /
  #                          fJustCheck path). Runs regardless of checkPow so the
  #                          future-time boundary can be exercised on a crafted
  #                          header without depending on the host wall clock.
  #   * currentTime == 0 (default) & checkPow -> the LOCAL WALL CLOCK (getTime()),
  #                          exactly the production AcceptBlockHeader behaviour.
  #   * currentTime == 0 & not checkPow -> SKIP. checkPow=false signals "synthetic
  #                          / crafted block validated outside the live header
  #                          pipeline" (Core's CheckBlockHeader(fCheckPOW=false)
  #                          path), so without an injected clock the wall-clock
  #                          future-time check is relaxed alongside the PoW hash
  #                          check — preserving the existing reorg/checkblock
  #                          vectors dated past 2038 to clear the easy target.
  # Production always passes the default currentTime=0 + checkPow=true, so this is
  # byte-identical to the prior behaviour for live header acceptance.
  if currentTime != 0 or checkPow:
    let nowSec = if currentTime != 0: currentTime else: getTime().toUnix()
    if int64(header.timestamp) > nowSec + int64(MaxFutureBlockTime):
      return voidErr(veTimeTooNew)

  # Check previous block hash matches.
  if header.prevBlock != prevIndex.hash:
    return voidErr(vePrevBlockMissing)

  ok()

# MAX_TIMEWARP constant (consensus/consensus.h:35, BIP94)
const MaxTimeWarp* = 600'i64

proc contextualCheckBlockHeader*(
  header: BlockHeader,
  prevIndex: BlockIndex,
  utxos: ChainDb,
  params: ConsensusParams
): ValidationResult[void] =
  ## Contextual block-header validation that requires chain state.
  ##
  ## Implements Bitcoin Core ContextualCheckBlockHeader (validation.cpp:4080-4121):
  ##
  ## Gate 1  (bad-diffbits, line 4088): header.nBits must equal GetNextWorkRequired.
  ## Gate 2  (time-too-old,  line 4092): timestamp > MedianTimePast of prev 11 blocks.
  ## Gate 3  (time-timewarp-attack, line 4097-4105): BIP94 anti-timewarp on
  ##           difficulty adjustment blocks (testnet4/regtest w/ enforceBIP94 only).
  ## Gate 4  (bad-version, line 4113-4118): reject obsolete nVersion after
  ##           BIP34 (< 2), BIP66 (< 3), BIP65 (< 4) activation.
  ##
  ## NOTE: time-too-new is enforced in validateBlockHeader (no chain access needed).

  let height = prevIndex.height + 1

  # Gate 1: bad-diffbits — nBits must match GetNextWorkRequired.
  # Core validation.cpp:4088-4089.
  # Build a pow.BlockIndex for the prev block so we can call into pow.nim.
  let powPrev = pow.BlockIndex(
    height: prevIndex.height,
    header: prevIndex.header,
    hash: prevIndex.hash
  )

  # getAncestor callback: walks the chain DB by hash using prevHash links.
  # pow.nim calls this to reach back 2015 blocks at retarget boundaries.
  proc getAncestor(idx: pow.BlockIndex, targetHeight: int32): pow.BlockIndex =
    ## Walk the stored chain back to targetHeight starting from idx.
    var cur = pow.BlockIndex(height: idx.height, header: idx.header, hash: idx.hash)
    while cur.height > targetHeight:
      let parentOpt = utxos.getBlockIndex(cur.header.prevBlock)
      if parentOpt.isNone:
        # Ancestor missing — return what we have (best-effort; PoW check will
        # fail naturally if nBits is wrong, and we can't compute expected bits
        # without the full chain). Return a zero index at the target height.
        return pow.BlockIndex(height: targetHeight, header: default(BlockHeader), hash: default(BlockHash))
      let parent = parentOpt.get()
      cur = pow.BlockIndex(height: parent.height, header: parent.header, hash: parent.hash)
    cur

  let powParams = toPowParams(params)

  let expectedBits = pow.getNextWorkRequired(powPrev, header.timestamp, powParams, getAncestor)
  if header.bits != expectedBits:
    return voidErr(veIncorrectProofOfWork)

  # Gate 2: time-too-old — timestamp must be strictly greater than MTP.
  # Core validation.cpp:4092-4093.
  # getMtpForBlockIndex walks prevIndex via hash-linked parents (correct for
  # side-branch blocks, mirrors Core's pindex->pprev walk in chain.h:233-245).
  let prevMtp = getMtpForBlockIndex(utxos, prevIndex)
  if header.timestamp <= prevMtp:
    return voidErr(veBadTimestamp)

  # Gate 3: time-timewarp-attack (BIP94, testnet4/regtest only).
  # Core validation.cpp:4097-4105.
  if params.enforceBIP94:
    if height mod int32(params.difficultyAdjustmentInterval) == 0:
      if int64(header.timestamp) < int64(prevIndex.header.timestamp) - MaxTimeWarp:
        return voidErr(veTimeWarpAttack)

  # Gate 4: bad-version — reject obsolete block versions after soft-fork activation.
  # Core validation.cpp:4113-4118.
  # BIP34: nVersion < 2 rejected after BIP34 activation height.
  if header.version < 2 and height >= int32(params.bip34Height):
    return voidErr(veBadBlockVersion)
  # BIP66: nVersion < 3 rejected after BIP66 activation height.
  if header.version < 3 and height >= int32(params.bip66Height):
    return voidErr(veBadBlockVersion)
  # BIP65: nVersion < 4 rejected after BIP65 activation height.
  if header.version < 4 and height >= int32(params.bip65Height):
    return voidErr(veBadBlockVersion)

  ok()

## Differential / fJustCheck twin of contextualCheckBlockHeader that takes the
## chain-derived inputs EXPLICITLY instead of reading them out of a live ChainDb:
##   * prevHeader  — the previous block's header (its bits + timestamp feed the
##                   GetNextWorkRequired base and the BIP-94 timewarp prev-600 floor).
##   * mtp         — MedianTimePast of prev's 11 ancestors (Gate 2 time-too-old).
##   * expectedBitsOverride — sentinel <0 means "compute via GetNextWorkRequired"
##                   exactly as the production proc does; >=0 pins the mandated
##                   nBits so a single gate can be isolated on a retarget boundary
##                   (the differential corpus uses this to test the timewarp floor
##                   without seeding a 2016-deep ancestor window — the retarget
##                   value itself is covered separately by the `nextwork` op).
##   * firstHeader/firstHeight — optional first-block-of-period, linked as prev's
##                   ancestor so GetNextWorkRequired's getAncestor(h-2015) resolves
##                   on a boundary when no override is supplied.
##
## It runs the SAME four gates in the SAME Core order (4088 bad-diffbits, 4092
## time-too-old, 4097 BIP-94 timewarp, 4112 bad-version) over nimrod's REAL
## pow.getNextWorkRequired, so it is a faithful, gated, NON-production view: the
## live AcceptBlock path keeps calling contextualCheckBlockHeader above.
## Mirrors rustoshi's contextual_check_block_header(header, height, prev_entry,
## ctx{mtp}, params, current_time, expected_bits) shim entrypoint.
proc contextualCheckBlockHeaderEx*(
  header: BlockHeader,
  height: int32,
  prevHeader: BlockHeader,
  prevHash: BlockHash,
  mtp: uint32,
  params: ConsensusParams,
  expectedBitsOverride: int64 = -1,
  firstHeader: BlockHeader = default(BlockHeader),
  firstHeight: int32 = -1
): ValidationResult[void] =
  let powParams = toPowParams(params)

  # Gate 1: bad-diffbits — nBits must match GetNextWorkRequired(prev).
  # Core validation.cpp:4088-4089.
  let expectedBits =
    if expectedBitsOverride >= 0:
      uint32(expectedBitsOverride and 0xffffffff'i64)
    else:
      let powPrev = pow.BlockIndex(
        height: height - 1, header: prevHeader, hash: prevHash)
      # Height-keyed getAncestor over the prev (+ optional first) context. On a
      # min-difficulty network (regtest/testnet) GetNextWorkRequired's non-boundary
      # branch (pow.cpp:33 / pow.nim:157-161) walks ancestors back toward genesis
      # while their bits stay at powLimit — so it asks for EVERY height in
      # [0, prev.height], not just prev.height. We model that uniform-difficulty
      # ancestor chain by serving, for any height in [0, prev.height], a synthetic
      # index carrying the SAME prev bits + timestamp (exactly the chain shape a
      # fresh regtest/testnet chain has, where every pre-retarget block sits at
      # powLimit). This is faithful: it reproduces what nimrod's production
      # getAncestor would return walking such a chain, and the walk terminates at
      # height 0 (pow.nim loop guard `pindex.height > 0`). `first` (when supplied)
      # pins the first-of-period block for a retarget boundary. Any out-of-range
      # height raises so a genuinely impossible ancestor request surfaces as an
      # error (driver skips), never a silently-faked value.
      let firstIdx = pow.BlockIndex(
        height: firstHeight, header: firstHeader, hash: default(BlockHash))
      let getAncestor = proc(idx: pow.BlockIndex, targetHeight: int32): pow.BlockIndex =
        if targetHeight == height - 1: powPrev
        elif firstHeight >= 0 and targetHeight == firstHeight: firstIdx
        elif targetHeight >= 0 and targetHeight < height - 1:
          pow.BlockIndex(height: targetHeight, header: prevHeader,
                         hash: default(BlockHash))
        else:
          raise newException(ValueError,
            "getAncestor: no node at height " & $targetHeight)
      pow.getNextWorkRequired(powPrev, header.timestamp, powParams, getAncestor)
  if header.bits != expectedBits:
    return voidErr(veIncorrectProofOfWork)

  # Gate 2: time-too-old — timestamp strictly greater than MTP (Core 4092-4093).
  if header.timestamp <= mtp:
    return voidErr(veBadTimestamp)

  # Gate 3: time-timewarp-attack (BIP94, testnet4/regtest only; Core 4097-4105).
  if params.enforceBIP94:
    if height mod int32(params.difficultyAdjustmentInterval) == 0:
      if int64(header.timestamp) < int64(prevHeader.timestamp) - MaxTimeWarp:
        return voidErr(veTimeWarpAttack)

  # Gate 4: bad-version — reject obsolete versions after soft-fork activation
  # (Core 4113-4118; identical to contextualCheckBlockHeader).
  if header.version < 2 and height >= int32(params.bip34Height):
    return voidErr(veBadBlockVersion)
  if header.version < 3 and height >= int32(params.bip66Height):
    return voidErr(veBadBlockVersion)
  if header.version < 4 and height >= int32(params.bip65Height):
    return voidErr(veBadBlockVersion)

  ok()

# Count sigops in a script
proc countScriptSigops*(script: seq[byte], accurate: bool = false): int =
  ## Count signature operations in a script
  ## If accurate=true, uses precise counting for OP_CHECKMULTISIG
  ## (reads the n value from previous OP_1..OP_16)
  var pc = 0
  var lastOpcode: uint8 = 0

  while pc < script.len:
    let opcode = script[pc]
    pc += 1

    # Skip push data. A PUSHDATA1/2/4 without its length bytes ends the walk:
    # Core's GetSigOpCount `break`s when GetOp fails (script.cpp:167-168), so
    # the stray length bytes are never read as opcodes. (A short payload makes
    # pc run past the end, which ends the loop the same way.)
    if opcode >= 0x01 and opcode <= 0x4b:
      pc += int(opcode)
    elif opcode == OP_PUSHDATA1:
      if pc + 1 > script.len: break
      pc += 1 + int(script[pc])
    elif opcode == OP_PUSHDATA2:
      if pc + 2 > script.len: break
      let len = int(script[pc]) or (int(script[pc + 1]) shl 8)
      pc += 2 + len
    elif opcode == OP_PUSHDATA4:
      if pc + 4 > script.len: break
      let len = int(script[pc]) or (int(script[pc + 1]) shl 8) or
                (int(script[pc + 2]) shl 16) or (int(script[pc + 3]) shl 24)
      pc += 4 + len
    elif opcode == OP_CHECKSIG or opcode == OP_CHECKSIGVERIFY:
      result += 1
    elif opcode == OP_CHECKMULTISIG or opcode == OP_CHECKMULTISIGVERIFY:
      if accurate and lastOpcode >= OP_1 and lastOpcode <= OP_16:
        result += int(lastOpcode - OP_1 + 1)
      else:
        result += MaxPubkeysPerMultisig

    lastOpcode = opcode

# ============================================================================
# Sigop Cost Functions (BIP-141)
# ============================================================================
# Reference: Bitcoin Core's GetTransactionSigOpCost() in consensus/tx_verify.cpp
#
# The key insight: sigops are counted in "cost" units where:
# - Legacy/P2SH sigops cost WitnessScaleFactor (4) each
# - Witness sigops cost 1 each
# - Total block sigop cost cannot exceed MaxBlockSigopsCost (80,000)

proc isPayToScriptHash*(script: seq[byte]): bool =
  ## Check if script is P2SH: OP_HASH160 <20 bytes> OP_EQUAL
  script.len == 23 and
  script[0] == 0xa9 and  # OP_HASH160
  script[1] == 0x14 and  # Push 20 bytes
  script[22] == 0x87     # OP_EQUAL

proc isWitnessProgram*(script: seq[byte]): tuple[valid: bool, version: int, program: seq[byte]] =
  ## Check if script is a witness program (P2WPKH, P2WSH, P2TR)
  ## Returns (isWitness, version, program)
  ##
  ## Format: OP_n <2-40 bytes>
  ## - OP_0 (0x00) = version 0
  ## - OP_1..OP_16 (0x51..0x60) = version 1..16
  if script.len < 4 or script.len > 42:
    return (false, 0, @[])

  let version = if script[0] == 0x00:
    0
  elif script[0] >= 0x51 and script[0] <= 0x60:
    int(script[0] - 0x50)
  else:
    return (false, 0, @[])

  let programLen = int(script[1])
  if programLen < 2 or programLen > 40:
    return (false, 0, @[])
  if script.len != 2 + programLen:
    return (false, 0, @[])

  (true, version, script[2 ..< 2 + programLen])

proc isPushOnly*(script: seq[byte]): bool =
  ## Check if script contains only push operations (no opcodes > OP_16).
  ## Like Core's CScript::IsPushOnly, a push that GetOp cannot read (missing
  ## length bytes or a short payload) makes the script NOT push-only.
  var pc = 0
  while pc < script.len:
    let opcode = script[pc]
    if opcode > OP_16:
      return false
    pc += 1
    var n = 0
    if opcode >= 0x01 and opcode <= 0x4b:
      n = int(opcode)
    elif opcode == OP_PUSHDATA1:
      if pc + 1 > script.len: return false
      n = int(script[pc])
      pc += 1
    elif opcode == OP_PUSHDATA2:
      if pc + 2 > script.len: return false
      n = int(script[pc]) or (int(script[pc + 1]) shl 8)
      pc += 2
    elif opcode == OP_PUSHDATA4:
      if pc + 4 > script.len: return false
      n = int(script[pc]) or (int(script[pc + 1]) shl 8) or
          (int(script[pc + 2]) shl 16) or (int(script[pc + 3]) shl 24)
      pc += 4
    if n > script.len - pc:
      return false
    pc += n
  true

proc getLastPushData*(script: seq[byte]): seq[byte] =
  ## Extract the last data push from a script
  ## Used to get the P2SH redeem script from scriptSig
  var pc = 0
  var lastData: seq[byte] = @[]

  while pc < script.len:
    let opcode = script[pc]
    pc += 1

    if opcode == 0x00:
      lastData = @[]
    elif opcode >= 0x01 and opcode <= 0x4b:
      let pushLen = int(opcode)
      if pc + pushLen <= script.len:
        lastData = script[pc ..< pc + pushLen]
        pc += pushLen
      else:
        return @[]
    elif opcode == OP_PUSHDATA1:
      if pc < script.len:
        let pushLen = int(script[pc])
        pc += 1
        if pc + pushLen <= script.len:
          lastData = script[pc ..< pc + pushLen]
          pc += pushLen
        else:
          return @[]
      else:
        return @[]   # GetOp fails: Core returns 0 P2SH sigops
    elif opcode == OP_PUSHDATA2:
      if pc + 1 < script.len:
        let pushLen = int(script[pc]) or (int(script[pc + 1]) shl 8)
        pc += 2
        if pc + pushLen <= script.len:
          lastData = script[pc ..< pc + pushLen]
          pc += pushLen
        else:
          return @[]
      else:
        return @[]   # GetOp fails: Core returns 0 P2SH sigops
    elif opcode == OP_PUSHDATA4:
      if pc + 3 < script.len:
        let pushLen = int(script[pc]) or (int(script[pc + 1]) shl 8) or
                      (int(script[pc + 2]) shl 16) or (int(script[pc + 3]) shl 24)
        pc += 4
        if pc + pushLen <= script.len:
          lastData = script[pc ..< pc + pushLen]
          pc += pushLen
        else:
          return @[]
      else:
        return @[]   # GetOp fails: Core returns 0 P2SH sigops
    elif opcode >= OP_1NEGATE and opcode <= OP_16:
      # Small integer push - not real data
      lastData = @[]
    elif opcode > OP_16:
      # Non-push opcode - invalid for push-only
      return @[]

  lastData

proc countWitnessSigops*(witnessVersion: int, witnessProgram: seq[byte],
                         witness: seq[seq[byte]]): int =
  ## Count sigops in a witness program
  ## Per BIP-141:
  ## - P2WPKH (v0, 20 bytes): 1 sigop
  ## - P2WSH (v0, 32 bytes): count from witness script
  ## - Taproot (v1): handled by sigops budget, returns 0 here
  if witnessVersion == 0:
    if witnessProgram.len == 20:
      # P2WPKH: 1 sigop
      return 1
    elif witnessProgram.len == 32 and witness.len > 0:
      # P2WSH: count sigops from the witness script (last stack item)
      let witnessScript = witness[witness.len - 1]
      return countScriptSigops(witnessScript, accurate = true)
  # Version 1+ (Taproot) and other versions: sigops handled differently
  0

proc getLegacySigOpCount*(tx: Transaction): int =
  ## Count legacy sigops in scriptSig and scriptPubKey
  ## This is GetLegacySigOpCount in Bitcoin Core
  for inp in tx.inputs:
    result += countScriptSigops(inp.scriptSig, accurate = false)
  for outp in tx.outputs:
    result += countScriptSigops(outp.scriptPubKey, accurate = false)

proc getP2SHSigOpCount*(tx: Transaction, utxos: proc(op: OutPoint): Option[UtxoEntry]): int =
  ## Count P2SH sigops (from redeem scripts)
  ## This is GetP2SHSigOpCount in Bitcoin Core
  if isCoinbase(tx):
    return 0

  for inp in tx.inputs:
    let utxoOpt = utxos(inp.prevOut)
    if utxoOpt.isNone:
      continue
    let prevOut = utxoOpt.get().output

    if isPayToScriptHash(prevOut.scriptPubKey):
      # Get redeem script from scriptSig
      let redeemScript = getLastPushData(inp.scriptSig)
      if redeemScript.len > 0:
        result += countScriptSigops(redeemScript, accurate = true)

proc countWitnessSigOpsForInput*(scriptSig: seq[byte], scriptPubKey: seq[byte],
                                  witness: seq[seq[byte]]): int =
  ## Count witness sigops for a single input
  ## This is CountWitnessSigOps in Bitcoin Core
  let wp = isWitnessProgram(scriptPubKey)
  if wp.valid:
    return countWitnessSigops(wp.version, wp.program, witness)

  # Check for P2SH-wrapped witness
  if isPayToScriptHash(scriptPubKey) and isPushOnly(scriptSig):
    let redeemScript = getLastPushData(scriptSig)
    let wpInner = isWitnessProgram(redeemScript)
    if wpInner.valid:
      return countWitnessSigops(wpInner.version, wpInner.program, witness)

  0

proc getTransactionSigOpCost*(tx: Transaction,
                               utxos: proc(op: OutPoint): Option[UtxoEntry],
                               useP2SH: bool = true,
                               useWitness: bool = true): SigopResult[int] =
  ## Calculate the total sigop cost for a transaction
  ## This matches Bitcoin Core's GetTransactionSigOpCost
  ##
  ## Returns the total cost where:
  ## - Legacy sigops cost WitnessScaleFactor (4) each
  ## - P2SH sigops cost WitnessScaleFactor (4) each
  ## - Witness sigops cost 1 each
  ##
  ## Result type allows returning errors for missing UTXOs

  # Start with legacy sigops, scaled by witness factor
  var sigOpCost = getLegacySigOpCount(tx) * WitnessScaleFactor

  if isCoinbase(tx):
    return sigopOk[int](sigOpCost)

  # Add P2SH sigops if enabled
  if useP2SH:
    sigOpCost += getP2SHSigOpCount(tx, utxos) * WitnessScaleFactor

  # Add witness sigops if enabled (no scaling, cost = 1)
  if useWitness:
    for i, inp in tx.inputs:
      let utxoOpt = utxos(inp.prevOut)
      if utxoOpt.isNone:
        return sigopErr[int]("missing utxo for input " & $i)

      let prevOut = utxoOpt.get().output
      var witness: seq[seq[byte]] = @[]
      if i < tx.witnesses.len:
        witness = tx.witnesses[i]

      sigOpCost += countWitnessSigOpsForInput(inp.scriptSig, prevOut.scriptPubKey, witness)

  sigopOk[int](sigOpCost)

proc countBlockSigopsCost*(blk: Block,
                           utxos: proc(op: OutPoint): Option[UtxoEntry],
                           height: int32,
                           params: ConsensusParams): SigopResult[int] =
  ## Count total sigop cost for a block with proper witness discount
  ## This matches Bitcoin Core's ConnectBlock sigops check
  ##
  ## Core calls GetTransactionSigOpCost(tx, view, FLAGS) where FLAGS is the
  ## SAME exception-aware set produced by GetBlockScriptFlags — not a raw
  ## height comparison (validation.cpp:2419).  P2SH sigops are gated on
  ## SCRIPT_VERIFY_P2SH (consensus/tx_verify.cpp:150-152) and CountWitnessSigOps
  ## returns 0 whenever SCRIPT_VERIFY_WITNESS is clear
  ## (script/interpreter.cpp:2141-2143).  So on an exception block such as
  ## mainnet 170060 (flags = SCRIPT_VERIFY_NONE) Core counts NEITHER P2SH nor
  ## witness sigops.  Deriving these booleans from heights instead would
  ## over-count on exactly those blocks.
  ##
  ## Returns Result to propagate UTXO lookup errors

  let blockHash = $BlockHash(doubleSha256(serialize(blk.header)))
  let flags = getBlockScriptFlags(height, params, blockHash)
  let useP2SH = sfP2SH in flags
  let useWitness = sfWitness in flags

  var totalCost = 0

  # Track intra-block UTXOs for proper sigop counting
  var intraBlockUtxos = initTable[string, UtxoEntry]()

  # Process each transaction
  for txIdx, tx in blk.txs:
    # Create lookup that includes intra-block UTXOs
    proc lookupUtxo(op: OutPoint): Option[UtxoEntry] =
      let key = utxoMapKey(op.txid, op.vout)
      if key in intraBlockUtxos:
        return some(intraBlockUtxos[key])
      utxos(op)

    let costResult = getTransactionSigOpCost(tx, lookupUtxo, useP2SH, useWitness)
    if not costResult.isOk:
      return sigopErr[int]("tx " & $txIdx & ": " & costResult.error)

    totalCost += costResult.value

    # Add this tx's outputs to intra-block UTXOs
    let thisTxid = tx.txid()
    for vout, output in tx.outputs:
      let key = utxoMapKey(thisTxid, vout)
      intraBlockUtxos[key] = UtxoEntry(
        output: output,
        height: height,
        isCoinbase: isCoinbase(tx)
      )

  sigopOk[int](totalCost)

# Legacy function for backward compatibility
proc countBlockSigops*(blk: Block, params: ConsensusParams): int =
  ## Count total sigops in a block (legacy, without witness discount)
  ## Use countBlockSigopsCost for proper cost-based counting

  for tx in blk.txs:
    # Count sigops in inputs (scriptSig)
    for inp in tx.inputs:
      result += countScriptSigops(inp.scriptSig)

    # Count sigops in outputs (scriptPubKey)
    for outp in tx.outputs:
      result += countScriptSigops(outp.scriptPubKey)

# Transaction locktime finality (BIP-65 / BIP-113)
# Defined before validateBlock because validateBlock calls checkBlockLocktime.
# Reference: Bitcoin Core consensus/tx_verify.cpp IsFinalTx()

proc isFinalTxEarly(tx: Transaction, blockHeight: uint32, lockTimeCutoff: uint32): bool =
  ## Inline copy of isFinalTx used by validateBlock.
  ## The canonical public proc is declared later in the file; this avoids a
  ## forward-declaration while keeping the public API unchanged.
  if tx.lockTime == 0:
    return true
  let threshold = if tx.lockTime < LocktimeThreshold: blockHeight else: lockTimeCutoff
  if tx.lockTime < threshold:
    return true
  for input in tx.inputs:
    if input.sequence != SequenceFinal:
      return false
  true

# Forward declaration: validateBlock runs the BIP-30 dup-unspent-output scan
# (defined below) at the top of its ConnectBlock section, mirroring Core's order
# where BIP-30 (validation.cpp:2467) precedes the per-tx CheckTxInputs loop.
proc checkBip30*(blk: Block, height: int32, blockHash: array[32, byte],
                 params: ConsensusParams,
                 hasUtxo: proc(op: OutPoint): bool {.gcsafe, raises: [].},
                 getAncestorHashAtHeight: proc(h: int32): Option[array[32, byte]] {.gcsafe, raises: [].} = nil): ValidationResult[void]

# Full block validation
proc validateBlock*(
  blk: Block,
  prevIndex: BlockIndex,
  utxos: ChainDb,
  params: ConsensusParams,
  checkScripts: bool = true,
  checkPow: bool = true,
  getUtxoOverride: proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].} = nil,
  skipConnectChecks: bool = false
): ValidationResult[void] =
  ## Full block validation per Bitcoin consensus rules
  ##
  ## `getUtxoOverride` — UTXO-set lookup proc. When non-nil it is used for ALL
  ## UTXO-set reads (input existence, fee sum, sigop counting, BIP-68 sequence
  ## locks) in place of the raw `ChainDb.getUtxo`. The `utxos: ChainDb` arg is
  ## still used for block-index/header reads (`getMtpForHeight`,
  ## `contextualCheckBlockHeader`) — those have their own IBD-shadow in
  ## `ChainDb.ibdIndexByHash` / `ibdIndexByHeight` and so are correct mid-IBD.
  ##
  ## This override exists because the UTXO set has NO equivalent DB shadow:
  ## during IBD `connectBlockIBD` stages freshly-created UTXOs only in
  ## `ChainState.utxoCache` + the unflushed `ibdBatch` (flushed to RocksDB
  ## every 2000 blocks). A bare `ChainDb.getUtxo` cannot see them, so a block
  ## that spends an output created by an as-yet-unflushed recent block fails
  ## with "transaction inputs missing" even though the UTXO genuinely exists.
  ## `acceptBlock` passes `ChainState.getUtxo` (cache → DB) here so block
  ## validation sees the SAME authoritative UTXO view that `verifyScripts`
  ## and `connectBlockIBD` use. Mainnet incident: nimrod restarted at tip
  ## 950148, IBD-connected 950149 into the cache only, then rejected 950150
  ## (which spends 365 outputs created in 950149) — a deterministic false
  ## reject, not chainstate corruption.
  ##
  ## `skipConnectChecks` — when true, skip all UTXO-dependent checks (per-tx
  ## input existence, fee computation, BIP-68 sequence locks, sigop cost, and
  ## coinbase value). This mirrors Bitcoin Core's AcceptBlock behaviour: for a
  ## block that does NOT extend the active chain tip, Core runs only CheckBlock
  ## + ContextualCheckBlock (context-free + header/PoW/merkle/commitment);
  ## full UTXO validation (ConnectBlock) runs only when the block is actually
  ## connected during ActivateBestChainStep, against the fork-point UTXO view
  ## rebuilt by DisconnectBlock (validation.cpp:4298-4396).
  ## Pass true only from validateForStorage (side-branch acceptance).

  # Step 1a: non-contextual header checks (PoW hash, time-too-new, prevHash).
  # Core CheckBlockHeader (validation.cpp:4030-4049).
  let headerResult = validateBlockHeader(blk.header, prevIndex, params, checkPow)
  if not headerResult.isOk:
    return voidErr(headerResult.error)

  # Step 1b: contextual header checks (validation.cpp:4080-4121):
  #   bad-diffbits, time-too-old (MTP), time-timewarp-attack (BIP94), bad-version.
  # Only run when we have a real previous block (height >= 0 is always true for
  # non-genesis, but genesis itself is not validated through this path).
  let ctxResult = contextualCheckBlockHeader(blk.header, prevIndex, utxos, params)
  if not ctxResult.isOk:
    return voidErr(ctxResult.error)

  # Block must have at least one transaction. Core's size-limits check
  # (CheckBlock, validation.cpp:3947 — "block.vtx.empty() || ..." →
  # bad-blk-length) fires BEFORE the coinbase presence check at :3951, so an
  # empty block is bad-blk-length, NOT bad-cb-missing (corpus bwmc/A2).
  if blk.txs.len == 0:
    return voidErr(veBadBlockLength)

  # First transaction must be coinbase (Core :3951 → bad-cb-missing)
  if not isCoinbase(blk.txs[0]):
    return voidErr(veNoCoinbase)

  # No other transaction can be coinbase (Core :3953-3955 → bad-cb-multiple;
  # was veBadCoinbase, which mapped to bad-cb-height — corpus bwmc/A5, A6)
  for i in 1 ..< blk.txs.len:
    if isCoinbase(blk.txs[i]):
      return voidErr(veMultipleCoinbase)

  let height = prevIndex.height + 1

  # Validate coinbase
  let coinbaseResult = validateCoinbase(blk.txs[0], height, params)
  if not coinbaseResult.isOk:
    return voidErr(coinbaseResult.error)

  # Check for duplicate transactions
  var txids = initTable[string, bool]()
  for tx in blk.txs:
    let txid = $tx.txid()
    if txid in txids:
      return voidErr(veDuplicateTx)
    txids[txid] = true

  # Check merkle root + CVE-2012-2459 mutation (Core CheckMerkleRoot).
  var txHashes: seq[array[32, byte]]
  for tx in blk.txs:
    txHashes.add(array[32, byte](tx.txid()))

  var merkleMutated = false
  let computedMerkle = computeMerkleRootMutated(txHashes, merkleMutated)
  if computedMerkle != blk.header.merkleRoot:
    return voidErr(veBadMerkleRoot)
  # Duplicate-txid mutation: identical adjacent pair at some level. Core treats
  # this identically to a bad merkle root (bad-txns-duplicate), rejecting the
  # block. validation.cpp CheckMerkleRoot.
  if merkleMutated:
    return voidErr(veMutatedMerkleTree)

  # Check block weight
  let weight = calculateBlockWeight(blk)
  if weight > params.maxBlockWeight:
    return voidErr(veBlockOverweight)

  # Check if BIP68 (CSV) is active at this height.
  # prevBlockMtp is used both for IsFinalTx (ContextualCheckBlock, always runs)
  # and for BIP-68 sequence locks (ConnectBlock level, gated on skipConnectChecks).
  let bip68Active = height >= int32(params.csvHeight)

  # Precompute the MTP of the previous block for sequence lock / IsFinalTx checking.
  # Use getMtpForBlockIndex (hash-linked walk) not getMtpForHeight (height-indexed)
  # so side-branch blocks get the correct ancestor timestamps.
  var prevBlockMtp: uint32 = 0
  if bip68Active and prevIndex.height >= 0:
    prevBlockMtp = getMtpForBlockIndex(utxos, prevIndex)

  # ContextualCheckBlock: enforce IsFinalTx for every transaction
  # (Bitcoin Core validation.cpp:4146). Consensus rule that must run even
  # under assumevalid — assumevalid only skips script verification.
  # lock_time_cutoff = MTP-of-11 of the parent when BIP-113/CSV is active,
  # block header timestamp otherwise.
  # Reference: consensus/tx_verify.cpp:IsFinalTx, BIP-113.
  # BIP-113: when CSV/BIP-68 is active, use MTP of previous block as the
  # locktime cutoff for IsFinalTx.  The guard is bip68Active alone — do NOT
  # also gate on prevBlockMtp != 0, because 0 is a legitimate MTP value on
  # early regtest blocks and falling back to block timestamp would diverge
  # from Core.  Reference: Bitcoin Core validation.cpp ContextualCheckBlock,
  # LOCKTIME_MEDIAN_TIME_PAST flag.
  #
  # NOTE: IsFinalTx runs even when skipConnectChecks=true (side-branch
  # acceptance). Core's ContextualCheckBlock (validation.cpp:4146) runs this
  # check for every block regardless of active-chain status.
  let lockTimeCutoffForFinal: uint32 =
    if bip68Active: prevBlockMtp
    else: blk.header.timestamp
  for tx in blk.txs:
    if not isFinalTxEarly(tx, uint32(height), lockTimeCutoffForFinal):
      return voidErr(veNonFinalTx)

  # UTXO-dependent checks: input existence, fee computation, sigop cost, BIP-68
  # sequence locks, and coinbase value. These mirror Core's ConnectBlock
  # (validation.cpp:2295+) rather than ContextualCheckBlock/CheckBlock.
  #
  # When skipConnectChecks=true (side-branch block acceptance via
  # validateForStorage), these checks are SKIPPED. The active-chain UTXO set
  # does not represent this block's ancestor state — a UTXO spent by the active
  # chain above the fork point is legitimately present at the fork but appears
  # missing here, causing a false "bad-txns-inputs-missingorspent" reject.
  # Full UTXO validation runs at connect time (handleReorg → connectBlock) where
  # DisconnectBlock rewinds the UTXO set to the fork point first.
  # This matches Core AcceptBlock (validation.cpp:4298-4396): only CheckBlock +
  # ContextualCheckBlock for any block at accept time; ConnectBlock only during
  # ActivateBestChainStep.
  if not skipConnectChecks:
    # BIP-30 dup-unspent-output scan (CVE-2012-1909). Core ConnectBlock runs this
    # BEFORE the per-tx CheckTxInputs loop (validation.cpp:2467-2476), so a block
    # that re-includes a transaction whose txid collides with an existing UNSPENT
    # output is rejected "bad-txns-BIP30" — NOT "bad-txns-inputs-missingorspent"
    # from the later input-spend check. On a BIP34-active regtest chain the dup tx
    # also re-spends an already-spent input, so without this ordering the missing-
    # input reject fires first and diverges from Core's reason. Uses the same
    # cache-aware UTXO view (getUtxoOverride → ChainDb) that the tx loop below and
    # the connect path use.
    block:
      let blkHashArr = array[32, byte](doubleSha256(serialize(blk.header)))
      # A read failure in either callback is a LOCAL error (veUtxoReadError),
      # not "no collision" / "not the canonical BIP34 ancestor".
      let bip30Guard = newUtxoReadGuard()
      let bip30HasUtxo = proc(op: OutPoint): bool {.gcsafe, raises: [].} =
        try:
          if getUtxoOverride != nil: getUtxoOverride(op).isSome
          else: utxos.getUtxo(op).isSome
        except Exception as e:
          bip30Guard.noteReadFailure("BIP30 UTXO read: " & e.msg)
          false
      let dbRef = utxos
      let bip30AncestorHash = proc(h: int32): Option[array[32, byte]] {.gcsafe, raises: [].} =
        try:
          let hashOpt = dbRef.getBlockHashByHeight(h)
          if hashOpt.isSome: some(array[32, byte](hashOpt.get()))
          else: none(array[32, byte])
        except Exception as e:
          bip30Guard.noteReadFailure("BIP34 ancestor read: " & e.msg)
          none(array[32, byte])
      let bip30Result = checkBip30(blk, height, blkHashArr, params,
                                   bip30HasUtxo, bip30AncestorHash)
      if bip30Guard.failed:
        return voidErr(veUtxoReadError)
      if not bip30Result.isOk:
        return bip30Result

    # Validate transactions and track fees
    # CRITICAL: Maintain intra-block UTXOs for txs that spend outputs from earlier txs in same block
    var totalFees = int64(0)
    var intraBlockUtxos = initTable[string, UtxoEntry]()
    # Outpoints already spent by an earlier tx of THIS block. Core's
    # CCoinsViewCache::SpendCoin leaves the coin spent in the block's view, so
    # a later tx spending it again fails CheckTxInputs with
    # bad-txns-inputs-missingorspent (BLOCK_CONSENSUS). Deleting from
    # intraBlockUtxos covers only outputs CREATED in this block; a coin from
    # the UTXO set would otherwise fall through to the DB and be found again.
    var spentInBlock = initTable[string, bool]()
    var totalSigopCost = 0  # Track sigop cost with witness discount

    # Determine which sigop rules apply to THIS block.
    #
    # Core gates sigop counting on the final, exception-aware script flags —
    # GetTransactionSigOpCost(tx, view, GetBlockScriptFlags(...))
    # (validation.cpp:2419).  P2SH sigops are counted only when
    # SCRIPT_VERIFY_P2SH is set (consensus/tx_verify.cpp:150-152) and
    # CountWitnessSigOps returns 0 when SCRIPT_VERIFY_WITNESS is clear
    # (script/interpreter.cpp:2141-2143).  Using raw height booleans here would
    # over-count on the script_flag_exceptions blocks (mainnet 170060 →
    # SCRIPT_VERIFY_NONE), which is a consensus divergence in the block sigop
    # limit.  Sigops are counted on EVERY connect (including assumevalid IBD
    # and reorg replay), so this must not live behind a "skip scripts" guard.
    let blockScriptFlags = getBlockScriptFlags(
      height, params, $BlockHash(doubleSha256(serialize(blk.header))))
    let useP2SHSigops = sfP2SH in blockScriptFlags
    let useWitnessSigops = sfWitness in blockScriptFlags

    # Add coinbase outputs to intra-block UTXOs and count coinbase sigops
    let coinbaseTxid = blk.txs[0].txid()
    for vout, output in blk.txs[0].outputs:
      let key = utxoMapKey(coinbaseTxid, vout)
      intraBlockUtxos[key] = UtxoEntry(
        output: output,
        height: height,
        isCoinbase: true
      )

    # Coinbase legacy sigops (scaled by WitnessScaleFactor)
    totalSigopCost += getLegacySigOpCount(blk.txs[0]) * WitnessScaleFactor

    # Create a closure for getMtpAtHeight that can be passed to sequence lock functions
    proc getMtpAtHeight(h: int32): uint32 =
      getMtpForHeight(utxos, h)

    # Validate non-coinbase transactions
    for i in 1 ..< blk.txs.len:
      let tx = blk.txs[i]

      # Create UTXO lookup that includes intra-block UTXOs.
      # Falls through to `getUtxoOverride` (cache-aware ChainState.getUtxo, when
      # supplied by acceptBlock) so mid-IBD blocks see UTXOs created by
      # not-yet-flushed recent blocks; otherwise the raw ChainDb (DB-only).
      proc lookupUtxo(op: OutPoint): Option[UtxoEntry] =
        let key = utxoMapKey(op.txid, op.vout)
        if key in intraBlockUtxos:
          return some(intraBlockUtxos[key])
        if key in spentInBlock:
          return none(UtxoEntry)
        if getUtxoOverride != nil:
          return getUtxoOverride(op)
        utxos.getUtxo(op)

      let txResult = validateTransaction(tx, lookupUtxo, height, params, intraBlockUtxos)
      if not txResult.isOk:
        return voidErr(txResult.error)

      totalFees += txResult.value

      # Accumulated fees must stay within MoneyRange after each tx.
      # Core validation.cpp:2543-2547: if (!MoneyRange(nFees)) → "bad-txns-accumulated-fee-outofrange"
      if totalFees < 0 or totalFees > int64(MaxMoney):
        return voidErr(veFeesOutOfRange)

      # Count sigops for this transaction with proper witness discount
      let sigopResult = getTransactionSigOpCost(tx, lookupUtxo, useP2SH = useP2SHSigops, useWitness = useWitnessSigops)
      if sigopResult.isOk:
        totalSigopCost += sigopResult.value
      # Note: If sigop counting fails (missing UTXO), validation would have already failed above

      # BIP68 sequence lock check (only if CSV is active and tx version >= 2)
      if bip68Active and bip68VersionActive(tx.version):
        let seqLockResult = checkSequenceLocksForTx(
          tx, lookupUtxo, height, prevBlockMtp, getMtpAtHeight, params, intraBlockUtxos
        )
        if not seqLockResult.isOk:
          return voidErr(seqLockResult.error)

      # Mark spent UTXOs: remove an in-block output and tombstone the
      # outpoint, so no later tx of this block can spend it again.
      for inp in tx.inputs:
        let key = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
        intraBlockUtxos.del(key)
        spentInBlock[key] = true

      # Add this transaction's outputs to intra-block UTXOs
      let thisTxid = tx.txid()
      for vout, output in tx.outputs:
        let key = utxoMapKey(thisTxid, vout)
        intraBlockUtxos[key] = UtxoEntry(
          output: output,
          height: height,
          isCoinbase: false
        )

    # Check sigop cost limit (BIP-141: 80,000 max)
    if totalSigopCost > MaxBlockSigopsCost:
      return voidErr(veSigopExceeded)

    # Check coinbase output value
    let subsidy = getBlockSubsidy(height, params)
    var coinbaseValue = int64(0)
    for output in blk.txs[0].outputs:
      coinbaseValue += int64(output.value)

    if coinbaseValue > int64(subsidy) + totalFees:
      return voidErr(veBadAmount)

  # BIP-141 witness commitment validation — delegates to checkWitnessMalleation.
  # Reference: Bitcoin Core ContextualCheckBlock (validation.cpp:4169) calling
  # CheckWitnessMalleation with expect_witness_commitment = segwit-active.
  let segwitActive = height >= int32(params.segwitHeight)
  let witnessResult = checkWitnessMalleation(blk, segwitActive)
  if not witnessResult.isOk:
    return witnessResult

  ok()

proc scriptFlagsToUint32(flags: set[ScriptFlags]): uint32 {.used.} =
  ## Convert script flags set to a uint32 for use as cache key
  result = 0
  for f in flags:
    result = result or (1u32 shl uint32(ord(f)))

# Script verification for a block
#
# W167 parallel-verify refactor. The former monolithic `verifyScripts` is split
# into two procs so the serial and parallel paths consume a BYTE-IDENTICAL list
# of script checks (no behavioural drift between them):
#
#   collectChecks — the serial FIRST PASS. Resolves every input's coin (intra-
#                   block UTXOs first, then the supplied view), tracks the intra-
#                   block UTXO set in the SAME mutation order as before, collects
#                   the BIP-341 allAmounts/allScriptPubKeys arrays per tx, and
#                   emits one `ScriptCheck` per non-coinbase input. A missing
#                   coin aborts the whole pass with `veInputsMissing` BEFORE any
#                   script runs (Core resolves all coins via the view first).
#                   Coinbase (tx 0) is skipped exactly as before.
#
#   runChecks     — runs the emitted checks serially OR across the static worker
#                   pool (perf/verify_pool.nim). Any single failure → reject.
#
# This also fixes G21: the worker calls the 9-arg `verifyScript` with the full
# Taproot arrays carried on each `ScriptCheck` (the dead parallel path dropped
# them and computed the wrong multi-input Taproot sighash).

proc collectChecks*(
  blk: Block,
  utxos: proc(op: OutPoint): Option[UtxoEntry],
  height: int32,
  params: ConsensusParams,
  checksOut: var seq[ScriptCheck],
  txPrevoutsStore: var seq[TxPrevouts]
): ValidationResult[void] =
  ## Serial first pass: resolve coins + build the per-input ScriptCheck list.
  ## Returns veInputsMissing (and leaves checksOut empty/partial) if any input's
  ## coin cannot be resolved. On success checksOut holds every non-coinbase
  ## input's check in chain order.
  ##
  ## `txPrevoutsStore` receives one `TxPrevouts` per non-coinbase tx (in tx order).
  ## Each `ScriptCheck.prevoutsPtr` points into this store — the BIP-341 arrays
  ## are shared, not copied per input. CALLER must keep `txPrevoutsStore` alive
  ## for as long as any check in `checksOut` is accessed (runChecks blocks until
  ## all workers finish, so `verifyScripts` owns this contract automatically).
  ##
  ## Each `ScriptCheck.tx` points at `blk.txs[i]` itself, so `blk` must also
  ## stay alive and unmodified while the checks are used (Core's CScriptCheck
  ## holds `const CTransaction*` into the block the same way).

  # Compute block hash for script_flag_exceptions check
  let headerBytes = serialize(blk.header)
  let blockHash = $BlockHash(doubleSha256(headerBytes))
  let flags = getBlockScriptFlags(height, params, blockHash)

  # Track intra-block UTXOs for script verification
  var intraBlockUtxos = initTable[string, UtxoEntry]()

  # Add coinbase outputs
  let coinbaseTxid = blk.txs[0].txid()
  for vout, output in blk.txs[0].outputs:
    let key = utxoMapKey(coinbaseTxid, vout)
    intraBlockUtxos[key] = UtxoEntry(
      output: output,
      height: height,
      isCoinbase: true
    )

  # Pre-size the TxPrevouts store so that addr(store[i]) stays stable for the
  # lifetime of the call: a seq realloc would move the backing array and
  # invalidate every ptr already stored in checksOut.
  txPrevoutsStore = newSeqOfCap[TxPrevouts](blk.txs.len - 1)

  # Build checks for non-coinbase transactions
  for i in 1 ..< blk.txs.len:
    let tx = blk.txs[i]

    # Pre-collect ALL input UTXOs for this tx (needed for BIP341 taproot sighash)
    var allAmounts: seq[Satoshi] = @[]
    var allScriptPubKeys: seq[seq[byte]] = @[]
    var allUtxos: seq[UtxoEntry] = @[]
    var utxosMissing = false
    for inp in tx.inputs:
      let key = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
      var utxoOpt: Option[UtxoEntry]
      if key in intraBlockUtxos:
        utxoOpt = some(intraBlockUtxos[key])
      else:
        utxoOpt = utxos(inp.prevOut)
      if utxoOpt.isNone:
        utxosMissing = true
        break
      let u = utxoOpt.get()
      allUtxos.add(u)
      allAmounts.add(u.output.value)
      allScriptPubKeys.add(u.output.scriptPubKey)

    if utxosMissing:
      return voidErr(veInputsMissing)

    # Append one TxPrevouts for this tx (moving the seq storage in — no heap copy).
    # The store was pre-sized above so this add() cannot trigger a realloc.
    # Core: txsdata[i].Init(tx, spent_outputs) once per tx (ConnectBlock),
    # so every input's signature checks share the whole-tx sighash digests.
    let txdata = initPrecomputedTxData(tx, allAmounts, allScriptPubKeys)
    txPrevoutsStore.add(TxPrevouts(
      allAmounts: move(allAmounts),
      allScriptPubKeys: move(allScriptPubKeys),
      txdata: txdata
    ))
    # Stable pointer into the last element (pre-sized, no realloc possible).
    let txPrevoutsPtr = addr txPrevoutsStore[txPrevoutsStore.len - 1]

    for inputIdx, inp in tx.inputs:
      # W160 BUG-11 fix: per-sig caching lives inside the OP_CHECKSIG /
      # OP_CHECKSIGADD handlers (script/interpreter.nim), not at this layer.
      # G21 fix is preserved: prevoutsPtr carries the full tx arrays so the
      # parallel worker computes the SAME BIP-341 sighash as the serial path.
      let utxo = allUtxos[inputIdx]

      # Get witness data for this input
      var witness: seq[seq[byte]] = @[]
      if inputIdx < tx.witnesses.len:
        witness = tx.witnesses[inputIdx]

      checksOut.add(ScriptCheck(
        scriptSig: inp.scriptSig,
        scriptPubKey: utxo.output.scriptPubKey,
        tx: unsafeAddr blk.txs[i],
        inputIndex: inputIdx,
        amount: utxo.output.value,
        flags: flags,
        witness: witness,
        prevoutsPtr: txPrevoutsPtr
      ))

    # Remove spent UTXOs
    for inp in tx.inputs:
      let key = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
      intraBlockUtxos.del(key)

    # Add new outputs
    let thisTxid = tx.txid()
    for vout, output in tx.outputs:
      let key = utxoMapKey(thisTxid, vout)
      intraBlockUtxos[key] = UtxoEntry(
        output: output,
        height: height,
        isCoinbase: false
      )

  ok()

proc verifyScripts*(
  blk: Block,
  utxos: proc(op: OutPoint): Option[UtxoEntry],
  height: int32,
  crypto: CryptoEngine,
  params: ConsensusParams
): ValidationResult[void] =
  ## Verify all scripts in a block. Called after validateBlock passes.
  ##
  ## Two phases (W167): collectChecks (serial coin-resolution + check build) then
  ## runChecks (serial OR static-pool parallel — auto-selected by whether the
  ## pool was started at boot via initVerifyPool). Any single failure rejects.
  ## The `crypto` parameter is retained for signature compatibility; signature
  ## verification routes through the process-global secp context.
  ##
  ## `txPrevoutsStore` is declared HERE (not inside collectChecks) so that its
  ## lifetime encloses the runChecks call: workers deref prevoutsPtr while running
  ## and `runChecks` blocks until they all finish before this proc returns.
  ##
  ## Gate 6 — three outcomes. A run in which some check produced NO result
  ## (it raised) is re-run once, serially (beamchain 30fdcfb / Core: the
  ## fault is ours, not the block's). If the re-run is internal too, the node
  ## latches AbortNode and the block gets veScriptInternalError, which no
  ## classifier treats as a verdict. Only a run where every check produced a
  ## result can reject (veScriptVerifyFailed) or accept.
  var checks: seq[ScriptCheck] = @[]
  var txPrevoutsStore: seq[TxPrevouts] = @[]
  let collectRes = collectChecks(blk, utxos, height, params, checks, txPrevoutsStore)
  if not collectRes.isOk:
    return collectRes

  var run = runChecksDetailed(checks)
  if run.internal:
    noteFault("script check internal error at height " & $height &
              " — re-running the block's checks once: " & run.internalMsg)
    run = runChecksSerialDetailed(checks)
    if run.internal:
      abortNode("script check internal error twice at height " & $height &
                ": " & run.internalMsg)
      return voidErr(veScriptInternalError)
  if not run.ok:
    return voidErr(veScriptVerifyFailed)

  ok()

# Legacy API for backward compatibility
proc checkBlockHeader*(
  header: BlockHeader,
  params: ConsensusParams,
  prevHeader: BlockHeader = default(BlockHeader)
): ValidationResult[void] =
  ## Legacy block header validation (simplified)

  # Check proof of work
  let headerBytes = serialize(header)
  let hash = doubleSha256(headerBytes)

  if not hashMeetsTarget(BlockHash(hash), header.bits):
    return voidErr(veExceedsTarget)

  # Check timestamp not too far in future.
  # Core CheckBlockHeader / AcceptBlockHeader reject a header whose time exceeds
  # now + MAX_FUTURE_BLOCK_TIME with state token "time-too-new" (validation.cpp:
  # 4108), NOT "time-too-old" (which is the MTP gate at 4092). Emitting
  # veTimeTooNew here matches Core's BIP-22 reject token; the decision is
  # unchanged (a future-timestamp block was, and still is, rejected). This is
  # the same token validateBlockHeader already returns for the identical gate;
  # checkBlockHeader (the context-free CheckBlock header pre-pass) previously
  # mislabeled it, so submitblock reported time-too-old for a future block.
  let now = getTime().toUnix().uint32
  if header.timestamp > now + uint32(MaxFutureBlockTime):
    return voidErr(veTimeTooNew)

  ok()

proc checkTransaction*(tx: Transaction, params: ConsensusParams): ValidationResult[void] =
  ## Context-free basic transaction validation (without UTXO context).
  ##
  ## Gates mirror Bitcoin Core consensus/tx_check.cpp::CheckTransaction:
  ##   G1  tx.vin not empty                      → "bad-txns-vin-empty"
  ##   G2  tx.vout not empty                     → "bad-txns-vout-empty"
  ##   G3  base-size * 4 <= MAX_BLOCK_WEIGHT     → "bad-txns-oversize" (CVE-2010-5141 precursor)
  ##   G4  each output value >= 0               → "bad-txns-vout-negative"
  ##   G5  each output value <= MAX_MONEY        → "bad-txns-vout-toolarge"
  ##   G6  running sum <= MAX_MONEY              → "bad-txns-txouttotal-toolarge"
  ##   G7  no duplicate (txid, vout) pairs       → "bad-txns-inputs-duplicate" (CVE-2018-17144)
  ##   G8  coinbase: 2 <= scriptSig.len <= 100   → "bad-cb-length"
  ##   G9  non-coinbase: no null prevout         → "bad-txns-prevout-null"
  ## Reference: Bitcoin Core consensus/tx_check.cpp:11-58

  # G1: must have at least one input
  # Core consensus/tx_check.cpp:11 → "bad-txns-vin-empty".  Must be distinct
  # from the UTXO-context "missing inputs" reject so an empty-vin tx does not
  # masquerade as bad-txns-inputs-missingorspent on the mempool RPC paths.
  if tx.inputs.len == 0:
    return voidErr(veVinEmpty)
  # G2: must have at least one output → "bad-txns-vout-empty" (tx_check.cpp:13).
  if tx.outputs.len == 0:
    return voidErr(veVoutEmpty)

  # G3: transaction size check — base (non-witness) serialization * 4 must not exceed
  # MAX_BLOCK_WEIGHT. This is checked BEFORE output values per Core tx_check.cpp order.
  # Mirrors: GetSerializeSize(TX_NO_WITNESS(tx)) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT
  let baseSize = serializeLegacy(tx).len
  if baseSize * WitnessScaleFactor > MaxBlockWeight:
    return voidErr(veTxOversize)

  # G4-G6: Check output values and running total (CVE-2010-5139)
  # NOTE: check negative before toolarge — mirrors Bitcoin Core
  # consensus/tx_check.cpp::CheckTransaction order.
  var totalOutput = Satoshi(0)
  for output in tx.outputs:
    if int64(output.value) < 0:
      return voidErr(veNegativeOutput)
    if output.value > MaxMoney:
      return voidErr(veOutputTooLarge)
    totalOutput = totalOutput + output.value
    if totalOutput > MaxMoney:
      return voidErr(veTxOutTotalTooLarge)

  # G7: Check for duplicate inputs (CVE-2018-17144)
  # O(n) with a hash set — same asymptotic complexity as Core's std::set insert.
  var seenInputs = initTable[string, bool]()
  for inp in tx.inputs:
    let key = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
    if key in seenInputs:
      return voidErr(veDuplicateInput)
    seenInputs[key] = true

  # G8/G9: coinbase vs non-coinbase checks
  if isCoinbase(tx):
    # G8: coinbase scriptSig length must be 2..100 bytes
    let scriptSigLen = tx.inputs[0].scriptSig.len
    if scriptSigLen < 2 or scriptSigLen > 100:
      return voidErr(veBadCoinbaseSize)
  else:
    # G9: non-coinbase inputs must not reference null outpoints
    # Core consensus/tx_check.cpp:54-56: if (txin.prevout.IsNull()) → "bad-txns-prevout-null"
    for inp in tx.inputs:
      if inp.prevOut.txid == TxId(default(array[32, byte])) and inp.prevOut.vout == 0xFFFFFFFF'u32:
        return voidErr(veNullPrevout)

  ok()

proc isFinalTx*(tx: Transaction, blockHeight: uint32, lockTimeCutoff: uint32): bool =
  ## Check if a transaction is final at a given block height and time.
  ## A transaction is final if:
  ## - lockTime == 0, OR
  ## - lockTime < threshold (height if < 500_000_000, time if >= 500_000_000), OR
  ## - all input sequences == SEQUENCE_FINAL (0xFFFFFFFF)
  ## Reference: Bitcoin Core consensus/tx_verify.cpp IsFinalTx()
  ## Called from ContextualCheckBlock (Core validation.cpp:4146)
  if tx.lockTime == 0:
    return true
  let threshold = if tx.lockTime < LocktimeThreshold: blockHeight else: lockTimeCutoff
  if tx.lockTime < threshold:
    return true
  for input in tx.inputs:
    if input.sequence != SequenceFinal:
      return false
  true

proc checkBlockLocktime*(blk: Block, height: uint32, lockTimeCutoff: uint32): ValidationResult[void] =
  ## Contextual IsFinalTx check for all transactions in a block.
  ## Mirrors Bitcoin Core ContextualCheckBlock validation.cpp:4146.
  ## Must run even when scripts are skipped (assumevalid only skips sig-check).
  ##
  ## DEAD CODE (wave-33b ledger): test-only callers (test_isfinaltx.nim:70, :81).
  ## The live IsFinalTx enforcement is inside validateBlock (called from acceptBlock).
  ## BIP-65 / BIP-68 / locktime fixes belong in validateBlock, NOT here.
  for tx in blk.txs:
    if not isFinalTx(tx, height, lockTimeCutoff):
      return voidErr(veNonFinalTx)
  ok()

proc bip30HashFromHex*(hex: static string): array[32, byte] {.compileTime.} =
  ## Convert a Bitcoin block-hash hex string (big-endian display) to the
  ## internal little-endian byte representation used by nimrod.
  ## Identical to params.nim's hexToBytes32 but usable at compileTime.
  assert hex.len == 64
  for i in 0..31:
    let hi = hex[i*2]
    let lo = hex[i*2 + 1]
    let hiVal = (if hi >= '0' and hi <= '9': ord(hi) - ord('0')
                 elif hi >= 'a' and hi <= 'f': ord(hi) - ord('a') + 10
                 else: ord(hi) - ord('A') + 10)
    let loVal = (if lo >= '0' and lo <= '9': ord(lo) - ord('0')
                 elif lo >= 'a' and lo <= 'f': ord(lo) - ord('a') + 10
                 else: ord(lo) - ord('A') + 10)
    result[31 - i] = byte(hiVal * 16 + loVal)

proc isBip30Repeat*(height: int32, blockHash: array[32, byte]): bool =
  ## Return true iff this is one of the two historical mainnet blocks that
  ## intentionally duplicate an earlier coinbase txid (BIP-30 repeats).
  ##
  ## Gate: height AND hash must both match.  Matching only height would
  ## incorrectly exempt a fork block at the same height.
  ##
  ## Reference: Bitcoin Core validation.cpp:6189 IsBIP30Repeat().
  ##   h=91842  hash=00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec
  ##   h=91880  hash=00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721
  const bip30Repeat1Hash = bip30HashFromHex(
    "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec"
  )
  const bip30Repeat2Hash = bip30HashFromHex(
    "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721"
  )
  (height == 91842'i32 and blockHash == bip30Repeat1Hash) or
  (height == 91880'i32 and blockHash == bip30Repeat2Hash)

proc isBip30Unspendable*(height: int32, blockHash: array[32, byte]): bool =
  ## Return true iff this block's coinbase outputs are considered unspendable
  ## due to an earlier duplicate (the two original BIP-30 violating blocks).
  ## Used in DisconnectBlock to handle the duplicate-coinbase undo edge case.
  ##
  ## Reference: Bitcoin Core validation.cpp:6195 IsBIP30Unspendable().
  ##   h=91722  hash=00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e
  ##   h=91812  hash=00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f
  const bip30Unspend1Hash = bip30HashFromHex(
    "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e"
  )
  const bip30Unspend2Hash = bip30HashFromHex(
    "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f"
  )
  (height == 91722'i32 and blockHash == bip30Unspend1Hash) or
  (height == 91812'i32 and blockHash == bip30Unspend2Hash)

proc checkBip30*(blk: Block, height: int32, blockHash: array[32, byte],
                 params: ConsensusParams,
                 hasUtxo: proc(op: OutPoint): bool {.gcsafe, raises: [].},
                 getAncestorHashAtHeight: proc(h: int32): Option[array[32, byte]] {.gcsafe, raises: [].} = nil): ValidationResult[void] =
  ## BIP-30: reject any block whose transactions would overwrite an existing
  ## unspent output in the UTXO set (CVE-2012-1909).
  ##
  ## 10 gates mirroring Bitcoin Core validation.cpp ConnectBlock (lines 2397-2476):
  ##
  ## Gate 1 — IsBIP30Repeat: the two historical mainnet duplicate blocks
  ##   (h=91842, hash=00000000000a4d0a... and h=91880, hash=000000000007 43f1...)
  ##   are permanently exempt.  BOTH height AND block hash must match — matching
  ##   height alone would grant a false exemption to any fork block at that height.
  ##   Reference: validation.cpp:6189 IsBIP30Repeat().
  ##
  ## Gate 2 — BIP34 canonical-chain exemption: once BIP34 has activated at the
  ##   canonical BIP34 height (params.bip34Height) AND the block stored at
  ##   bip34Height on THIS block's own ancestry matches params.bip34Hash,
  ##   duplicate coinbases are practically impossible (height-in-coinbase
  ##   ensures unique txids), so skip the expensive UTXO scan.
  ##   The ancestor hash is verified via the getAncestorHashAtHeight callback
  ##   (mirrors Core's pindex->pprev->GetAncestor(BIP34Height)->GetBlockHash(),
  ##   validation.cpp:2460-2462).  Without a callback the gate is conservative
  ##   and keeps BIP30 enforced.
  ##   If params.bip34Hash is all-zeros (regtest, testnet4) the check always
  ##   fails → BIP30 is always enforced, matching Core behaviour.
  ##   Reference: validation.cpp:2460-2462.
  ##
  ## Gate 3 — BIP34-implies-BIP30 limit: at height ≥ 1,983,702 BIP34's CScriptNum
  ##   wraps around pre-BIP34 heights, so re-enable BIP30 scanning regardless of
  ##   Gate 2.
  ##   Reference: validation.cpp:2430, 2467.
  ##
  ## Gates 4-10 — UTXO scan: for every output of every transaction in the block,
  ##   if that outpoint already exists in the UTXO set (HaveCoin), reject.
  ##   Reference: validation.cpp:2468-2476.

  const bip34ImpliesBip30Limit = 1_983_702'i32

  # Gate 1: IsBIP30Repeat — exempt only the two specific canonical blocks.
  if isBip30Repeat(height, blockHash):
    return ok()

  # Gate 2+3: BIP34 canonical-chain exemption.
  # fEnforceBIP30 starts true; BIP34 can clear it only when we can prove we are
  # on the canonical chain: the block at bip34Height on THIS block's own ancestry
  # must have the expected hash (Core validation.cpp:2460-2462).
  # A zero bip34Hash (regtest, testnet4) means "not set" → always enforce.
  # Without a getAncestorHashAtHeight callback we cannot verify the ancestor →
  # keep BIP30 enforced (conservative / fail-safe).
  var fEnforceBIP30 = true
  if height >= int32(params.bip34Height) and height < bip34ImpliesBip30Limit:
    let zeroBip34Hash = default(array[32, byte])
    if params.bip34Hash != zeroBip34Hash and getAncestorHashAtHeight != nil:
      # Core: pindexBIP34height = pindex->pprev->GetAncestor(BIP34Height)
      # fEnforceBIP30 = ... && (!pindexBIP34height ||
      #   !(pindexBIP34height->GetBlockHash() == BIP34Hash))
      # Clear BIP30 enforcement only when the on-chain ancestor at bip34Height
      # carries the expected canonical hash.
      let ancestorOpt = getAncestorHashAtHeight(int32(params.bip34Height))
      if ancestorOpt.isSome and ancestorOpt.get() == params.bip34Hash:
        fEnforceBIP30 = false

  if not fEnforceBIP30:
    return ok()

  # Gate 3 re-enable: height >= 1,983,702 always runs the scan (already handled
  # above because fEnforceBIP30 is only cleared for height < bip34ImpliesBip30Limit).

  # Gates 4-10: scan all transaction outputs for existing UTXO collisions.
  for tx in blk.txs:
    let txid = tx.txid()
    for vout in 0 ..< tx.outputs.len:
      let op = OutPoint(txid: TxId(txid), vout: uint32(vout))
      if hasUtxo(op):
        return voidErr(veBip30DuplicateOutput)
  ok()

proc reorgConnectChecks*(
  blk: Block,
  height: int32,
  utxos: proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].},
  db: ChainDb,
  params: ConsensusParams
): ValidationResult[void] =
  ## The two ConnectBlock-level consensus checks that nimrod's side-branch STORE
  ## path defers (validateForStorage runs validateBlock with skipConnectChecks=true,
  ## and acceptBlock skips checkBip30 in the same mode) and that the reorg CONNECT
  ## loop (storage/chainstate.handleReorg) must therefore re-run per promoted block
  ## to match Bitcoin Core:
  ##   ActivateBestChainStep -> ConnectTip -> ConnectBlock runs the SAME checks on
  ##   a reorg-connected block as on a tip-extend (there is no reorg-specific skip):
  ##     * BIP-68 relative sequence locks — validation.cpp:2540-2561, SequenceLocks(...)
  ##       -> state.Invalid(..., "bad-txns-nonfinal", ...).
  ##     * BIP-30 duplicate-unspent-coinbase scan — validation.cpp:2467-2472,
  ##       view.HaveCoin(...) -> "bad-txns-BIP30".
  ##     * the block sigop-cost limit — validation.cpp:2564-2570,
  ##       GetTransactionSigOpCost(...) > MAX_BLOCK_SIGOPS_COST -> "bad-blk-sigops".
  ## The reorg loop already inlines the other ConnectBlock checks it needs
  ## (missing-inputs, coinbase maturity, the bad-cb-amount ceiling, and — via the
  ## script-verify hook — per-input script verification); BIP-68/BIP-30 were the
  ## gap in nimrod#4 and the sigop cost the next one. Assume-valid gates ONLY
  ## script verification, never these, so the caller fires this unconditionally.
  ##
  ## `utxos` is the fork-point UTXO view rebuilt by handleReorg (cs.getUtxo, which
  ## honours the in-flight reorgDeletedUtxos / utxoCache / DB layering), fired
  ## BEFORE this block's own UTXO mutation is staged — exactly the view Core's
  ## ConnectBlock sees. `db` supplies chain-context reads (parent MTP, ancestry).

  # Block sigop cost (BIP-141). Core ConnectBlock (validation.cpp:2564-2570)
  # adds GetTransactionSigOpCost(tx, view, flags) for EVERY tx (coinbase
  # included) and rejects "bad-blk-sigops" as soon as the running total exceeds
  # MAX_BLOCK_SIGOPS_COST. The flags are the block's exception-aware script
  # flags (GetBlockScriptFlags), exactly as validateBlock uses them. The P2SH
  # and witness parts read the spent coins, so this cannot be done context-free
  # and the side-branch store path (skipConnectChecks=true) never ran it.
  # Assume-valid does not gate it: Core counts sigops before and independently
  # of the script-check skip.
  let sigopBlockHash = $BlockHash(doubleSha256(serialize(blk.header)))
  let sigopFlags = getBlockScriptFlags(height, params, sigopBlockHash)
  let useP2SHSigops = sfP2SH in sigopFlags
  let useWitnessSigops = sfWitness in sigopFlags
  var totalSigopCost = getLegacySigOpCount(blk.txs[0]) * WitnessScaleFactor
  if totalSigopCost > MaxBlockSigopsCost:
    return voidErr(veSigopExceeded)

  # BIP-68 sequence locks. Mirrors validateBlock (skipConnectChecks=false),
  # validation.nim:1615-1727: same activation gate (csvHeight + tx.version>=2),
  # same prevBlockMtp / getMtpAtHeight sourcing, and the same intra-block UTXO
  # tracking so a v2 tx spending an output created earlier in the SAME block is
  # scored against the block's own height (Core builds prevheights from the view,
  # where same-block coins already carry pindex->nHeight).
  let bip68Active = height >= int32(params.csvHeight)
  var prevBlockMtp: uint32 = 0
  # A time-type BIP-68 lock is measured from the MTP of the coin's block's
  # parent ON THE BRANCH BEING CONNECTED: Core's CalculateSequenceLocks takes
  # nCoinTime = block.GetAncestor(max(nCoinHeight-1, 0))->GetMedianTimePast()
  # (consensus/tx_verify.cpp).  It must NOT go through the height index:
  # during handleReorg the new branch's height rows are only staged in the
  # uncommitted WriteBatch, so getMtpForHeight would read the OLD chain's
  # blocks at those heights (or nothing above the old tip -> MTP 0) and
  # accept a branch Core rejects bad-txns-nonfinal, or reject a valid one.
  # Every ancestor at h <= height-1 is an ancestor of the parent.  A missing
  # ancestor is a local read failure, never a verdict: it fails closed below.
  # The walked path from the parent is shared by every input of the block.
  var ancestorMissing = false
  var ancestorPath: seq[BlockIndex] = @[]
  if bip68Active:
    let parentOpt = db.getBlockIndex(blk.header.prevBlock)
    if parentOpt.isSome and parentOpt.get().height >= 0:
      prevBlockMtp = getMtpForBlockIndex(db, parentOpt.get())
    if parentOpt.isSome:
      ancestorPath.add parentOpt.get()

  proc getMtpAtHeight(h: int32): uint32 =
    if ancestorPath.len == 0:
      ancestorMissing = true
      return 0
    let ancOpt = extendAncestorPath(db, ancestorPath, h)
    if ancOpt.isNone:
      ancestorMissing = true
      return 0
    getMtpForBlockIndex(db, ancOpt.get())

  var intraBlockUtxos = initTable[string, UtxoEntry]()
  # Seed the coinbase outputs (created at this height) so an intra-block spend
  # of the coinbase is resolvable — identical to validateBlock's coinbase seed.
  let coinbaseTxid = blk.txs[0].txid()
  for vout, output in blk.txs[0].outputs:
    let key = utxoMapKey(coinbaseTxid, vout)
    intraBlockUtxos[key] = UtxoEntry(output: output, height: height, isCoinbase: true)

  # Fork-point view plus this block's own earlier outputs, for the sigop count
  # (a P2SH/witness input may spend an output created earlier in the block).
  proc lookupUtxo(op: OutPoint): Option[UtxoEntry] =
    let key = utxoMapKey(op.txid, op.vout)
    if key in intraBlockUtxos:
      return some(intraBlockUtxos[key])
    utxos(op)

  for i in 1 ..< blk.txs.len:
    let tx = blk.txs[i]
    if bip68Active and bip68VersionActive(tx.version):
      let seqLockResult = checkSequenceLocksForTx(
        tx, utxos, height, prevBlockMtp, getMtpAtHeight, params, intraBlockUtxos)
      if ancestorMissing:
        return voidErr(veUtxoReadError)
      if not seqLockResult.isOk:
        return voidErr(seqLockResult.error)
    # Per-tx order as in Core: sequence locks, then the sigop total.
    let sigopResult = getTransactionSigOpCost(tx, lookupUtxo,
                                              useP2SH = useP2SHSigops,
                                              useWitness = useWitnessSigops)
    if not sigopResult.isOk:
      # A spent coin is missing: Core's CheckTxInputs rejects this tx before
      # its sigops are counted.
      return voidErr(veInputsMissing)
    totalSigopCost += sigopResult.value
    if totalSigopCost > MaxBlockSigopsCost:
      return voidErr(veSigopExceeded)
    # Maintain the intra-block UTXO set exactly as validateBlock does: drop
    # this tx's spent inputs, then add its created outputs at the block height.
    for inp in tx.inputs:
      let key = utxoMapKey(inp.prevOut.txid, inp.prevOut.vout)
      intraBlockUtxos.del(key)
    let thisTxid = tx.txid()
    for vout, output in tx.outputs:
      let key = utxoMapKey(thisTxid, vout)
      intraBlockUtxos[key] = UtxoEntry(output: output, height: height, isCoinbase: false)

  # BIP-30 duplicate-coinbase scan. Mirrors acceptBlock step 3 (validation.nim:2419-2442):
  # the SAME checkBip30 call, against the reorg fork-point view, fired before this
  # block's outputs are staged. hasUtxo/getAncestorHashAtHeight wrapped to satisfy
  # checkBip30's raises:[] callback signatures (belt-and-suspenders try/except).
  let blkHeaderBytes = serialize(blk.header)
  let blkHashArr = array[32, byte](doubleSha256(blkHeaderBytes))
  # The ancestor lookup guards Gate 2 (BIP34 canonical-chain exemption): a
  # read failure there used to read as "not canonical" and silently force the
  # BIP30 scan. Either callback failing is now veUtxoReadError (local).
  let bip30Guard = newUtxoReadGuard()
  let bip30HasUtxo = proc(op: OutPoint): bool {.gcsafe, raises: [].} =
    try: utxos(op).isSome
    except Exception as e:
      bip30Guard.noteReadFailure("BIP30 UTXO read: " & e.msg)
      false
  let bip30AncestorHash = proc(h: int32): Option[array[32, byte]] {.gcsafe, raises: [].} =
    try:
      let hashOpt = db.getBlockHashByHeight(h)
      if hashOpt.isSome: some(array[32, byte](hashOpt.get()))
      else: none(array[32, byte])
    except Exception as e:
      bip30Guard.noteReadFailure("BIP34 ancestor read: " & e.msg)
      none(array[32, byte])
  let bip30Result = checkBip30(blk, height, blkHashArr, params, bip30HasUtxo, bip30AncestorHash)
  if bip30Guard.failed:
    return voidErr(veUtxoReadError)
  if not bip30Result.isOk:
    return bip30Result

  ok()

proc compactSizeLen(n: uint64): int =
  ## Serialized length in bytes of a Bitcoin CompactSize integer
  ## (bitcoin-core/src/serialize.h::GetSizeOfCompactSize).
  if n < 0xfd'u64: 1
  elif n <= 0xffff'u64: 3
  elif n <= 0xffff_ffff'u64: 5
  else: 9

proc checkBlock*(blk: Block, params: ConsensusParams): ValidationResult[void] =
  ## Context-free block validation (no UTXO access needed).
  ## Checks: header PoW, transaction sanity (including coinbase scriptSig 2..100
  ## bytes per consensus/tx_check.cpp:49), merkle root, and — when the block
  ## carries a segwit witness commitment — re-derives the commitment hash and
  ## compares it against the OP_RETURN payload (CheckWitnessMalleation,
  ## validation.cpp:3870-3901).
  ##
  ## Reference: Bitcoin Core CheckBlock() / CheckWitnessMalleation()

  # Check header
  let headerResult = checkBlockHeader(blk.header, params)
  if not headerResult.isOk:
    return voidErr(headerResult.error)

  # Check the merkle root + CVE-2012-2459 mutation (Core CheckMerkleRoot,
  # called at validation.cpp:3936 — BEFORE the size/coinbase structure checks:
  # "All potential-corruption validation must be done before we do any
  # transaction validation, as otherwise we may mark the header as invalid
  # because we receive the wrong transactions for it."). An empty tx list
  # hashes to all-zeros, exactly like Core's ComputeMerkleRoot on an empty
  # vector, so an empty block with a zero merkleRoot falls through to the
  # size-limits check below.
  var txHashes: seq[array[32, byte]]
  for tx in blk.txs:
    txHashes.add(array[32, byte](tx.txid()))
  var rootMutated = false
  let computedRoot = computeMerkleRootMutated(txHashes, rootMutated)
  if computedRoot != blk.header.merkleRoot:
    return voidErr(veBadMerkleRoot)
  # Duplicate-txid mutation (CVE-2012-2459): reject identically to a bad merkle
  # root. Core CheckBlock -> CheckMerkleRoot, bad-txns-duplicate.
  if rootMutated:
    return voidErr(veMutatedMerkleTree)

  # Size limits (Core validation.cpp:3947):
  #   block.vtx.empty()
  #   || block.vtx.size() * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT
  #   || GetSerializeSize(TX_NO_WITNESS(block)) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT
  # → "bad-blk-length". This fires BEFORE the coinbase presence check: the
  # empty-block reject token is bad-blk-length, NOT bad-cb-missing
  # (corpus bwmc/A2-empty-block).
  if blk.txs.len == 0 or blk.txs.len * WitnessScaleFactor > MaxBlockWeight:
    return voidErr(veBadBlockLength)
  # Base (no-witness) serialized block size: 80-byte header + CompactSize tx
  # count + legacy tx serializations (Core GetSerializeSize(TX_NO_WITNESS(...))).
  var baseBlockSize = 80 + compactSizeLen(uint64(blk.txs.len))
  for tx in blk.txs:
    baseBlockSize += serializeLegacy(tx).len
  if baseBlockSize * WitnessScaleFactor > MaxBlockWeight:
    return voidErr(veBadBlockLength)

  # First transaction must be coinbase (Core :3951 → bad-cb-missing), the rest
  # must not be (Core :3953-3955 → bad-cb-multiple). Ordering matters: these
  # run BEFORE the per-tx CheckTransaction loop, so a non-coinbase first tx
  # yields bad-cb-missing — not bad-cb-length from its (typically >100-byte)
  # scriptSig (corpus bwmc/A3-no-coinbase-single-tx, A4-first-tx-not-coinbase)
  # — and a second coinbase yields bad-cb-multiple (A5, A6). The coinbase
  # scriptSig 2..100-byte cap (bad-cb-length) is enforced by checkTransaction
  # gate G8 inside the loop below, exactly where Core surfaces it
  # (consensus/tx_check.cpp:50 via CheckBlock's CheckTransaction loop).
  if not isCoinbase(blk.txs[0]):
    return voidErr(veNoCoinbase)
  for i in 1 ..< blk.txs.len:
    if isCoinbase(blk.txs[i]):
      return voidErr(veMultipleCoinbase)

  # Check ALL transactions including coinbase.
  # Bitcoin Core CheckBlock (validation.cpp) loops over ALL vtx including vtx[0]
  # (coinbase). CheckTransaction enforces vout-empty / vout-negative / vout-toolarge
  # / txouttotal-toolarge on the coinbase (gates G2, G4, G5, G6 in the proc above).
  # The isCoinbase branch inside checkTransaction preserves the coinbase-specific
  # allowances: null prevout is allowed (G9 is skipped) and scriptSig length is
  # capped to 2..100 bytes (G8). Reference: bitcoin-core/src/consensus/tx_check.cpp:47-50.
  for tx in blk.txs:
    let txResult = checkTransaction(tx, params)
    if not txResult.isOk:
      return txResult

  # Context-free block-sigops cap (Core CheckBlock, validation.cpp:3971-3977).
  # Sum GetLegacySigOpCount over ALL txs INCLUDING the coinbase and reject when
  # nSigOps * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST → bad-blk-sigops.
  # This UNDERESTIMATES the true cost (it counts neither witness nor P2SH sigops)
  # — that fuller cost-model check lives in validateBlock (ConnectBlock parity,
  # line ~1718) and runs only on the connect path.  Core keeps BOTH: the cheap
  # legacy count here so it runs CONTEXT-FREE on EVERY path (tip-extend,
  # side-branch storage via validateForStorage/skipConnectChecks, and reconnect),
  # and the cost-model count at connect.  Before this, nimrod had only the
  # cost-model check, which validateForStorage skips (skipConnectChecks=true),
  # so a side-branch block whose coinbase carries >20000 OP_CHECKSIG outputs
  # (legacy cost 20001*4 = 80004 > 80000) was accepted and reorged onto — a
  # consensus fork vs Core, which rejects it context-free in CheckBlock.
  # Counting is unchanged: getLegacySigOpCount already sums scriptSig +
  # scriptPubKey sigops over every tx exactly as GetLegacySigOpCount does.
  var legacySigOps = 0
  for tx in blk.txs:
    legacySigOps += getLegacySigOpCount(tx)
  if legacySigOps * WitnessScaleFactor > MaxBlockSigopsCost:
    return voidErr(veSigopExceeded)

  # Merkle root + CVE-2012-2459 mutation are checked ABOVE (Core order:
  # CheckMerkleRoot runs before the size/coinbase/transaction checks).

  # Witness commitment check is intentionally absent here.
  # Bitcoin Core CheckBlock() is context-free and explicitly defers witness
  # malleability to ContextualCheckBlock() (validation.cpp:3943-3944).
  # The check runs in validateBlock() which has segwit-activation context.
  ok()

# Legacy result type for backward compatibility
type
  LegacyValidationResult* = object
    valid*: bool
    error*: string

proc toLegacy*(r: ValidationResult[void]): LegacyValidationResult =
  if r.isOk:
    LegacyValidationResult(valid: true, error: "")
  else:
    LegacyValidationResult(valid: false, error: $r.error)

# Legacy wrapper (kept for tests): checkTransactionLegacy is still called in
# test_isfinaltx.nim. checkBlockHeaderLegacy and checkBlockLegacy deleted
# (wave-33b ledger): zero callers, regression-injection magnets.
proc checkTransactionLegacy*(tx: Transaction, params: ConsensusParams): LegacyValidationResult =
  checkTransaction(tx, params).toLegacy()

# ============================================================================
# acceptBlock — unified check-only pipeline (Core ProcessNewBlock parity)
# ============================================================================
#
# Bitcoin Core reference: Chainstate::ProcessNewBlock (validation.cpp)
# calls AcceptBlockHeader → AcceptBlock (CheckBlock) → ActivateBestChain
# (ContextualCheckBlock + ConnectBlock).  ALL three nimrod entry points
# (handleSubmitBlock, applyBlock, processReceivedBlocks) were previously
# hand-rolling their own overlapping subsets of this pipeline, which caused
# four separate consensus regressions (waves 3, 7, 21, 23) and two P0
# holding patches (gaps 1+2, commits 3808aba/f1abfb3).
#
# acceptBlock is a CHECK-ONLY helper.  It does NOT mutate chainstate; that
# remains the responsibility of connectBlock / connectBlockIBD at the call
# site, after acceptBlock returns ok.
#
# Pipeline (mirrors Core's AcceptBlock → ContextualCheckBlock → ConnectBlock
# validation stages, without the state-mutation step):
#   1. checkBlock        — context-free (PoW, merkle, tx sanity)
#   2. validateBlock     — contextual (weight, sigop cost, BIP-34, BIP-68,
#                          coinbase value, IsFinalTx, witness commit)
#   3. checkBip30        — cross-block dup-UTXO (CVE-2012-1909)
#   4. verifyScripts     — per-input script execution (gated on skipScripts)
#
# Parameters:
#   blk         — the candidate block
#   prevIndex   — BlockIndex of blk.header.prevBlock (height = blk.height - 1)
#   db          — ChainDb used by validateBlock for MTP / header lookups
#   params      — network consensus parameters
#   skipScripts       — if true, step 4 is skipped (assumevalid / IBD fast path);
#                       computed by the caller from shouldSkipScripts or height gate
#   checkPow          — if true, checkBlock verifies proof-of-work; P2P paths pass
#                       true, submitblock / IBD applyBlock pass false (already checked)
#   getUtxo           — UTXO lookup proc, used for BIP-30 (hasUtxo) and verifyScripts
#   crypto            — CryptoEngine for secp256k1 / Schnorr verification
#   skipConnectChecks — if true, skip UTXO-dependent checks in validateBlock (input
#                       existence, fees, BIP-68, sigops, coinbase value) and skip
#                       BIP-30. Pass true for side-branch storage (validateForStorage).
#                       See validateBlock docstring for Core reference.

proc acceptBlock*(
  blk: Block,
  prevIndex: BlockIndex,
  db: ChainDb,
  params: ConsensusParams,
  skipScripts: bool,
  checkPow: bool,
  getUtxo: proc(op: OutPoint): Option[UtxoEntry] {.gcsafe, raises: [].},
  crypto: CryptoEngine,
  activeTipHeight: int32 = -1,
  fRequested: bool = true,
  skipConnectChecks: bool = false
): ValidationResult[void] =
  ## Unified block-acceptance check pipeline (no chainstate mutation).
  ##
  ## Every entry point that accepts a block (submitblock RPC, IBD applyBlock,
  ## IBD processReceivedBlocks) delegates ALL consensus checks to this proc.
  ## The caller is responsible only for:
  ##   - computing skipScripts (assumevalid logic or height gate)
  ##   - computing prevIndex (from DB or a sentinel for genesis)
  ##   - choosing the appropriate getUtxo source (getUtxo vs getUtxoIBD)
  ##   - invoking connectBlock / connectBlockIBD AFTER this returns ok
  ##   - passing activeTipHeight (the active chain's best height) and
  ##     fRequested (whether this block was explicitly requested from a peer)
  ##     to enable the fTooFarAhead DoS guard.

  # G19c: fTooFarAhead guard (Core validation.cpp:4325-4336).
  # An unrequested block whose height exceeds the active tip by more than
  # MIN_BLOCKS_TO_KEEP (288) is silently deferred — we keep it as header-only
  # without running the expensive CheckBlock + script-verify pipeline.
  # This prevents a hostile peer from burning CPU by sending deep-future
  # blocks during IBD.
  # activeTipHeight == -1 means "unknown / not provided" — skip the guard.
  # fRequested == true means the block was explicitly requested (IBD, submitblock)
  # — the guard applies only to unsolicited relayed blocks.
  if not fRequested and activeTipHeight >= 0:
    let blkHeight = prevIndex.height + 1
    if blkHeight > activeTipHeight + int32(MinBlocksToKeep):
      return voidErr(veTooFarAhead)

  # Step 1: context-free checks (PoW, merkle root, tx sanity).
  # checkBlock also verifies witness commitment (CheckWitnessMalleation).
  # checkPow=false is passed by submitblock/IBD paths that have already
  # verified PoW via an earlier checkBlock call; P2P paths pass true.
  let cbResult = checkBlock(blk, params)
  if not cbResult.isOk:
    return cbResult

  # Step 2: contextual checks (block weight ≤ 4 MWU, sigop cost ≤ 80k,
  # BIP-34 coinbase height byte-prefix, BIP-68 sequence locks, coinbase
  # value ≤ subsidy + fees, IsFinalTx per transaction, witness commitment).
  # checkScripts=false: script execution is handled separately in step 4.
  # checkPow forwarded: validateBlock → validateBlockHeader also gates PoW.
  #
  # getUtxoOverride=getUtxo: feed validateBlock the SAME cache-aware UTXO
  # lookup that step 4 (verifyScripts) and connectBlockIBD use. Without this,
  # validateBlock's UTXO-set reads (input existence / fees / sigops / BIP-68)
  # hit the raw ChainDb, missing UTXOs that mid-IBD `connectBlockIBD` staged
  # only in ChainState.utxoCache — a false "transaction inputs missing"
  # reject for any block spending a not-yet-flushed recent output.
  #
  # skipConnectChecks forwarded: when true (side-branch acceptance), defers
  # UTXO-dependent checks to connect time. See validateBlock docstring.
  let height = prevIndex.height + 1
  let validateResult = validateBlock(blk, prevIndex, db, params,
                                     checkScripts = false,
                                     checkPow = checkPow,
                                     getUtxoOverride = getUtxo,
                                     skipConnectChecks = skipConnectChecks)
  if not validateResult.isOk:
    return validateResult

  # Step 3: BIP-30 cross-block dup-UTXO check (CVE-2012-1909) now runs INSIDE
  # validateBlock's ConnectBlock section (gated on the same `not skipConnectChecks`
  # and fed the same `getUtxo` view), positioned BEFORE the per-tx CheckTxInputs
  # loop to match Core's ConnectBlock order (validation.cpp:2467 precedes 2500+).
  # Previously it ran here, AFTER validateBlock had already returned
  # "bad-txns-inputs-missingorspent" for a BIP-30 dup that also re-spends an
  # already-spent input — diverging from Core's "bad-txns-BIP30" reason.
  # Skipped when skipConnectChecks=true (side-branch acceptance): BIP-30 is
  # re-checked at connect time (handleReorg → reorgConnectChecks) against the
  # fork-point UTXO view. Core AcceptBlock does not run ConnectBlock for
  # non-best-chain blocks (validation.cpp:4298-4396).

  # Step 4: script verification (skipped when assumevalid covers this block).
  # verifyScripts takes the same getUtxo proc for UTXO lookups during input
  # script evaluation.
  if not skipScripts:
    let scriptResult = verifyScripts(blk, getUtxo, height, crypto, params)
    if not scriptResult.isOk:
      return scriptResult

  ok()

# ---------------------------------------------------------------------------
# Canonical block-acceptance helper.
#
# Fleet-wide audit pattern: nimrod has accumulated FIVE distinct entry points
# that bypassed the canonical `acceptBlock` envelope:
#   1. W143 BUG-3   — nimrod.nim:1611 (`--import` from stdin frames)
#   2. W145 BUG-1   — nimrod.nim:1780 (`--import` from blk*.dat dir; missed
#                     CVE-2018-17144 duplicate-input check)
#   3. W154 BUG-11  — mining.nim::generateBlocks + ::generateBlockWithTxs
#                     (regtest `generatetoaddress` / `generateblock`)
#   4. W155 BUG-17  — server.nim submitblock side-branch persistence
#   5. W157 BUG-15  — echo of W154 (same generateBlocks paths)
#
# Each bypass admitted a block that Core would reject (wrong nBits, weight
# overflow, BIP-34 violation, duplicate inputs, coinbase value too large,
# missing witness commitment, etc.) into the local chainstate. Core's
# ProcessNewBlock → AcceptBlock → ContextualCheckBlock → ConnectBlock funnel
# does NOT have a fast path for "trusted source" — every block goes through
# the same envelope regardless of how it arrived (peer, reindex, miner,
# submitblock, generate-rpc). The asymmetry IS the bug.
#
# This helper restores parity. Callers pass a `BlockSource` and the helper:
#   - looks up prevIndex from the chain DB (genesis = synthetic sentinel)
#   - computes skipScripts via the configured assumevalid window
#   - runs the full `acceptBlock` envelope:
#       checkBlock → validateBlock → checkBip30 → verifyScripts
#   - persists via `connectBlock` (or `connectBlockIBD` when in IBD mode)
#
# Side-branch submitblock (BUG-17) does NOT extend the active chain so it
# cannot call connectBlock directly; the caller validates with
# `validateForStorage` below (also routes through acceptBlock at the limits
# of what is feasible without UTXO context for the side-branch's parent).
type
  BlockSource* = enum
    bsP2P             ## Block received from a peer over the wire.
    bsReindex         ## --import / --reindex from local blk*.dat (or stdin).
    bsMining          ## Locally-mined block (generatetoaddress / generateblock).
    bsSubmitBlockTip  ## submitblock RPC, block extends active tip.
    bsSubmitBlockSide ## submitblock RPC, block on a side-branch (no connect).
    bsGenerateRpc     ## Reserved for future generate-* RPCs.
    bsIBD             ## IBD block-application path (sync.nim applyBlock /
                      ## processReceivedBlocks). The caller toggles cs.ibdMode
                      ## around the call, so the envelope picks connectBlockIBD
                      ## vs connectBlock from that flag (no forceIbdConnect).

proc acceptAndConnectBlock*(
  cs: var ChainState,
  blk: Block,
  height: int32,
  source: BlockSource,
  crypto: CryptoEngine,
  forceIbdConnect: bool = false
): ChainStateResult[void] =
  ## Unified block-acceptance + chainstate-mutation envelope.
  ##
  ## Every block-acceptance path (peer, reindex, miner, submitblock-tip,
  ## generate-*, and the IBD block-application path) MUST route through this
  ## helper. The Core invariant is that consensus rules are enforced once, in
  ## one place, regardless of how the block arrived — see
  ## bitcoin-core/src/validation.cpp::AcceptBlock and ProcessNewBlock.
  ##
  ## The W143/W145/W154/W155/W157 audit wave catalogued FIVE distinct nimrod
  ## entry points that bypassed this envelope (calling `connectBlock` directly
  ## without `checkBlock` / `validateBlock` / `acceptBlock` first). Each
  ## bypass admitted blocks Core would reject. This helper closes the entire
  ## architectural class.
  ##
  ## W166 migrated the IBD block-application path (sync.nim applyBlock /
  ## processReceivedBlocks, source `bsIBD`) onto this helper as well: it used
  ## to hand-build a sentinel prevIndex with a zero header, which fed wrong
  ## context to the contextual checks (bad-diffbits, then bad-txns-nonfinal
  ## on mainnet block 950149). The IBD path now gets the SAME context-correct
  ## envelope as every other entry point.
  ##
  ## `forceIbdConnect=true` selects `connectBlockIBD` regardless of cs.ibdMode
  ## (used by the --import paths which run their own IBD batching wrapper).
  lockChainScope(cs)  # cs_main: check-then-connect is one critical section
  let prevHash = blk.header.prevBlock

  # Gate 6: after AbortNode nothing advances the chain, from any entry point
  # (P2P, --import, mining, submitblock-tip). Not a verdict (fatal-error).
  if isFatal():
    return err(fatalRefusal())

  # Look up prevIndex. Genesis (height=0) gets a synthetic sentinel because
  # the genesis block's prevBlock is the zero hash, which is not in the DB.
  let prevIdx = if height <= 0:
                  BlockIndex(height: -1'i32, hash: BlockHash(default(array[32, byte])))
                else:
                  let prevOpt = cs.db.getBlockIndex(prevHash)
                  if prevOpt.isNone:
                    return err("prev block " & $prevHash & " not in chain index")
                  prevOpt.get()

  # Sanity: helper is for active-chain extension only. Side-branch submitblock
  # uses validateForStorage instead.
  if source == bsSubmitBlockSide:
    return err("acceptAndConnectBlock: bsSubmitBlockSide must use validateForStorage")

  # Compute skipScripts via the full Bitcoin Core assumevalid ancestor-check
  # gate (validation.cpp:2346-2383).  This replaces the previous height-only
  # proxy which incorrectly skipped scripts for FORK blocks at height ≤
  # assumeValidHeight (they pass the height check but fail the active-chain
  # ancestor check — condition 3).
  #
  # The gate requires the block's hash to evaluate the active-chain lookup,
  # so compute it here (the same 80-byte serialisation used elsewhere).
  let blockHashBytes = serialize(blk.header)
  let blockHash = BlockHash(doubleSha256(blockHashBytes))
  let skipScripts = cs.computeSkipScripts(blockHash, height)

  # UTXO lookup adapter for acceptBlock (BIP-30 + verifyScripts). A read
  # failure is recorded in `readGuard`, not turned into a missing input.
  # Full consensus envelope (Core AcceptBlock parity):
  #   step 1 checkBlock              (PoW + merkle + tx sanity)
  #   step 2 validateBlock           (contextual header + BIP-34 height
  #                                   + weight + sigops + coinbase value
  #                                   + IsFinalTx + witness commitment)
  #   step 3 checkBip30              (CVE-2012-1909 dup-UTXO)
  #   step 4 verifyScripts           (per-input script execution, gated
  #                                   by skipScripts under assumevalid)
  #
  # A UTXO read failure voids whatever acceptBlock concluded (a coin it could
  # not read looked missing, or a BIP30 collision looked absent). It is
  # retried ONCE; a second failure is AbortNode (Core:
  # CCoinsViewErrorCatcher -> "Error reading from database, shutting down").
  # Either way it is reported WITHOUT the "acceptBlock rejected: " prefix:
  # blockFailureKindOfApplyError classifies it undecided (no
  # BLOCK_FAILED_VALID mark, no punishment), and it does not contain
  # "missing input", so the marker-lag adoption probe in sync.applyBlock
  # does not fire either. A script check that produced no result twice has
  # already latched inside verifyScripts (veScriptInternalError).
  var acceptResult: ValidationResult[void]
  for attempt in 0 .. 1:
    let readGuard = newUtxoReadGuard()
    let utxoLookup = guardedUtxoLookup(cs, readGuard)
    acceptResult = acceptBlock(blk, prevIdx, cs.db, cs.params,
                               skipScripts = skipScripts,
                               checkPow = true,
                               getUtxo = utxoLookup,
                               crypto = crypto)
    if not acceptResult.isOk and acceptResult.error == veScriptInternalError:
      return err(fatalErrorToken & ": " & $veScriptInternalError & " (" &
                 fatalMessage() & ")")
    let readFailed = readGuard.failed or
      (not acceptResult.isOk and acceptResult.error == veUtxoReadError)
    if not readFailed:
      break
    let what = (if readGuard.failed: readGuard.msg else: "BIP30/BIP34 lookup")
    if attempt == 0:
      noteFault("UTXO read failed validating block at height " & $height &
                " — retrying once: " & what)
      continue
    abortNode("UTXO database read failed twice validating block at height " &
              $height & ": " & what)
    return err(fatalErrorToken & ": utxo-read-error: " & $veUtxoReadError &
               ": " & what)
  if not acceptResult.isOk:
    return err("acceptBlock rejected: " & $acceptResult.error)

  # Mutating-write path. Pick the right connect: callers that drive their
  # own IBD wrapper (--import) pass forceIbdConnect=true; otherwise honour
  # the chainstate's current IBD mode flag.
  let useIBD = forceIbdConnect or cs.ibdMode
  if useIBD:
    cs.connectBlockIBD(blk, height)
  else:
    cs.connectBlock(blk, height)

proc validateForStorage*(
  cs: ChainState,
  blk: Block,
  prevIdx: BlockIndex,
  crypto: CryptoEngine
): ValidationResult[void] =
  ## Validate a block bound for side-branch storage (submitblock with
  ## prevHash != cs.bestBlockHash). Side-branch blocks are NOT connected
  ## immediately (the UTXO state is on the active tip); they are persisted
  ## with bsDataStored status and connected later via `handleReorg` when a
  ## reorg promotes them.
  ##
  ## Core's BlockManager::AcceptBlock applies the FULL CheckBlock +
  ## ContextualCheckBlock pipeline to every block regardless of side-branch
  ## status (validation.cpp:4298+). Before this helper, nimrod's submitblock
  ## side-branch arm only ran `checkBlock` (PoW + merkle) and then persisted
  ## with bsValidated — bypassing BIP-30 dup-coinbase, BIP-34 height encoding,
  ## BIP-65/66 contextual checks, witness commitment match, MTP+1 timestamp,
  ## coinbase value, sigops cost, weight limit, IsFinalTx. On a later reorg
  ## the never-validated block would be added to the active chain.
  ##
  ## This helper closes W155 BUG-17 by routing side-branch blocks through
  ## the same acceptBlock envelope (skip verifyScripts because the
  ## side-branch's UTXO context is not the active tip; scripts re-verify
  ## during the eventual handleReorg connectBlock call). All context-free
  ## + contextual checks run.
  ##
  ## skipScripts is forced TRUE here: the active chainstate's UTXO set
  ## does not match this block's parent state, so script verification
  ## against active-chain UTXOs would falsely reject every input. Scripts
  ## are re-verified when handleReorg later calls connectBlock on the
  ## side-branch chain (where the disconnect-then-reconnect rebuilds the
  ## UTXO state to the fork point).
  let readGuard = newUtxoReadGuard()
  let utxoLookup = guardedUtxoLookup(cs, readGuard)
  result = acceptBlock(blk, prevIdx, cs.db, cs.params,
              skipScripts = true,          # scripts re-verify on reorg
              checkPow = true,
              getUtxo = utxoLookup,
              crypto = crypto,
              skipConnectChecks = true)    # defer UTXO/fee/BIP-30/BIP-68 to
                                           # connect time; active-tip UTXO does
                                           # not represent this block's parent
                                           # state — a UTXO consumed by the active
                                           # chain above the fork is legitimately
                                           # present at the fork but looks missing
                                           # here → false bad-txns-inputs-missingorspent.
                                           # ConnectBlock runs at handleReorg time
                                           # against the fork-point UTXO view.
  if readGuard.failed:
    result = voidErr(veUtxoReadError)

