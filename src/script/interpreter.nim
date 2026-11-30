## Bitcoin Script interpreter
## Stack-based virtual machine for transaction validation
## Supports P2PKH, P2SH, P2WPKH, P2WSH, and P2TR

import std/[sequtils, algorithm, atomics]
import nimcrypto/sha
import ../primitives/types
import ../primitives/serialize
import ../crypto/hashing
import ../crypto/secp256k1
import ../perf/sig_cache

type
  ScriptError* = enum
    seOk = "ok"
    seUnknownOpcode = "unknown opcode"
    seInvalidStack = "invalid stack operation"
    seEqualVerify = "OP_EQUALVERIFY failed"
    seCheckSigVerify = "OP_CHECKSIGVERIFY failed"
    seOpReturn = "OP_RETURN encountered"
    seDisabledOpcode = "disabled opcode"
    seCleanStack = "non-clean stack after evaluation"
    seMinimalData = "non-minimal data push"
    seWitnessProgramMismatch = "witness program mismatch"
    seScriptSize = "script too large"
    seOpCount = "opcode limit exceeded"
    sePushSize = "push size limit exceeded"
    seStackSize = "stack size limit exceeded"
    seInvalidOpcode = "invalid opcode in this context"
    seUnbalancedConditional = "unbalanced conditional"
    seNegativeLocktime = "negative locktime"
    seUnsatisfiedLocktime = "unsatisfied locktime"
    seNullDummy = "CHECKMULTISIG dummy must be empty"
    seNullFail = "signature must be empty on failed check"
    seWitnessMalleated = "witness malleated"
    seSigHashType = "invalid sighash type"
    seInvalidPubkey = "invalid public key"
    seInvalidSig = "invalid signature"
    seSigDer = "non-DER signature (BIP66)"
    seSigHighS = "high-S signature (LOW_S policy)"
    seSigCount = "signature count mismatch"
    sePubkeyCount = "pubkey count mismatch"
    seVerify = "OP_VERIFY failed"
    seNumEqualVerify = "OP_NUMEQUALVERIFY failed"
    seCheckMultisigVerify = "OP_CHECKMULTISIGVERIFY failed"
    seWitnessPubkeyType = "witness pubkey type mismatch"
    seTaprootError = "taproot validation error"
    seSigPushOnly = "scriptSig must be push-only"
    seMinimalIf = "OP_IF/NOTIF argument must be minimal"
    seTapscriptMinimalIf = "tapscript OP_IF/NOTIF argument must be exactly 0 or 1"
    seDiscourageUpgradableNops = "discourage upgradable NOPs"
    seWitnessUnexpected = "unexpected witness data"
    seWitnessProgramWrongLength = "witness program wrong length"
    seDiscourageUpgradableWitnessProgram = "discourage upgradable witness program"
    seTapscriptEmptyPubkey = "tapscript empty pubkey"
    seTapscriptCheckmultisig = "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
    seTapscriptValidationWeight = "tapscript validation weight exceeded"
    seDiscourageOpSuccess = "OP_SUCCESSx discouraged by policy"
    seDiscourageUpgradableTaprootVersion = "discourage upgradable taproot leaf version"
    seDiscourageUpgradablePubkeyType = "discourage upgradable tapscript pubkey type"
    seBadOpcode = "malformed opcode or push (BAD_OPCODE)"
    seTaprootWrongControlSize = "taproot control block has wrong size"
    # BIP-340 / BIP-342 hard Schnorr errors in tapscript. Mirror Core's
    # SCRIPT_ERR_SCHNORR_SIG_SIZE / _HASHTYPE / _SIG (interpreter.cpp:1726,
    # :1733, :1737-1740). In tapscript, any non-empty signature on a
    # 32-byte (defined) pubkey that fails verification MUST hard-error;
    # there is no NULLFAIL fall-through.
    seSchnorrSigSize = "schnorr signature length must be 64 or 65 (BIP-340)"
    seSchnorrSigHashtype = "invalid schnorr sighash byte (BIP-341)"
    seSchnorrSig = "schnorr signature verification failed (BIP-340)"
    # SCRIPT_VERIFY_CONST_SCRIPTCODE (interpreter.cpp:330-332, 1146-1148):
    # with this flag set, FindAndDelete actually removing a push from the
    # scriptCode (found > 0) is a hard error in pre-segwit (BASE) execution.
    seSigFindAndDelete = "found pushed signature in scriptCode (CONST_SCRIPTCODE)"
    # SCRIPT_VERIFY_CONST_SCRIPTCODE (interpreter.cpp:474-476): with this flag
    # set, OP_CODESEPARATOR in pre-segwit (BASE) script is rejected even in an
    # unexecuted branch (it would make the scriptCode non-constant).
    seOpCodeSeparator = "using OP_CODESEPARATOR in non-witness script (CONST_SCRIPTCODE)"
    # BIP141 / Core interpreter.cpp:2082-2086: for a P2SH-wrapped witness
    # program, scriptSig MUST be byte-for-byte equal to the minimal canonical
    # single push of the redeemScript.  A non-minimal push (e.g. OP_PUSHDATA1
    # for a ≤75-byte redeemScript) is push-only and evaluates identically on
    # the stack, but differs as bytes — Core hard-rejects it to prevent
    # scriptSig malleability re-introduction under witness.
    seWitnessMalleatedP2SH = "witness malleated P2SH: scriptSig is not an exact single push of the redeemScript"

  ScriptFlags* = enum
    sfNone             # No special rules
    sfP2SH             # BIP16: evaluate P2SH scripts
    sfDERSig           # BIP66: require strict DER signatures
    sfStrictEnc        # Require strict pubkey encoding
    sfMinimalData      # Require minimal data pushes
    sfCleanStack       # Require exactly one element on stack
    sfWitness          # BIP141: verify witness programs
    sfTaproot          # BIP341/342: taproot rules
    sfNullDummy        # BIP147: CHECKMULTISIG dummy must be empty
    sfNullFail         # BIP146: signature must be empty on failed check
    sfCheckLockTimeVerify  # BIP65: OP_CHECKLOCKTIMEVERIFY
    sfCheckSequenceVerify  # BIP112: OP_CHECKSEQUENCEVERIFY
    sfLowS             # Require low S signatures (policy only)
    sfSigPushOnly      # scriptSig must be push-only (policy only)
    sfWitnessPubkeyType  # BIP141: witness pubkeys must be compressed
    sfMinimalIf        # Require minimal encoding for OP_IF/NOTIF (policy for witness v0)
    sfDiscourageUpgradableNops  # Discourage use of unused NOPs
    sfDiscourageUpgradableWitnessProgram  # Discourage unknown witness versions
    sfDiscourageOpSuccess  # BIP-342: discourage OP_SUCCESSx in tapscript
                            # (Core SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)
    sfDiscourageUpgradableTaprootVersion  # BIP-341: discourage unknown leaf versions
                                           # (Core SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION)
    sfDiscourageUpgradablePubkeyType  # BIP-342: discourage unknown pubkey lengths
                                       # in tapscript CHECKSIG/CHECKSIGADD
                                       # (Core SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE)
    sfConstScriptCode  # SCRIPT_VERIFY_CONST_SCRIPTCODE: FindAndDelete removing a
                       # push from the scriptCode (or OP_CODESEPARATOR in a
                       # pre-segwit script) is a hard error
                       # (Core SCRIPT_VERIFY_CONST_SCRIPTCODE)

  SigVersion* = enum
    sigBase = 0        # Legacy scripts
    sigWitnessV0 = 1   # SegWit v0
    sigTaproot = 2     # Taproot (SegWit v1)
    sigTapscript = 3   # Tapscript

  ConditionStack* = object
    ## IF/NOTIF/ELSE/ENDIF execution state, kept the way Core's
    ## ConditionStack does it (script/interpreter.cpp:273-320). It stands for
    ## a stack of booleans but stores only its size and the position of the
    ## lowest false entry, because every entry above a false one is irrelevant
    ## to whether we execute. Each operation is O(1). A seq[bool] that had to
    ## be scanned before every opcode made nested OP_IF quadratic in
    ## tapscript, where neither the 10,000-byte script limit nor the 201-op
    ## limit applies.
    size*: int            ## number of open IF/NOTIF blocks
    firstFalsePos*: int   ## index of the lowest false entry, or NoFalse
    checks*: int          ## allTrue calls (one per opcode); a cost counter for tests

  ScriptInterpreter* = object
    stack*: seq[seq[byte]]
    altStack*: seq[seq[byte]]
    flags*: set[ScriptFlags]
    opCount*: int
    crypto*: CryptoEngine
    condStack*: ConditionStack  # Track IF/ELSE execution state
    codesepPos*: uint32    # OPCODE INDEX of last OP_CODESEPARATOR (BIP-341 tapscript sigmsg)
    # BYTE OFFSET just after the last executed OP_CODESEPARATOR, used for the
    # legacy / SegWit-v0 sighash scriptCode = CScript(pbegincodehash, pend).
    # Mirrors Core's `pbegincodehash = pc` (interpreter.cpp:1054) which is a
    # BYTE iterator, distinct from `execdata.m_codeseparator_pos = opcode_pos`
    # (the opcode index, kept above for tapscript). 0xFFFFFFFF => start of script.
    codesepByteOffset*: uint32
    # BIP-342 tapscript validation-weight budget. Mirrors Core's
    # ScriptExecutionData::m_validation_weight_left (interpreter.cpp:362).
    # Initialized at the tapscript leaf entry to
    #   GetSerializeSize(witness.stack) + VALIDATION_WEIGHT_OFFSET (50)
    # then decremented by VALIDATION_WEIGHT_PER_SIGOP_PASSED (50) for
    # every non-empty CHECKSIG / CHECKSIGVERIFY / CHECKSIGADD. Negative
    # residue aborts with seTapscriptValidationWeight. The init flag
    # mirrors Core's m_validation_weight_left_init: false on legacy /
    # SegWit-v0 paths where the budget is not consulted.
    validationWeightLeft*: int64
    validationWeightInit*: bool

# Bitcoin Script opcodes
const
  MaxScriptSize* = 10_000
  MaxStackSize* = 1000
  MaxScriptElementSize* = 520
  MaxOpsPerScript* = 201
  MaxPubkeysPerMultisig* = 20
  MaxStackElements* = 1000

  # Push value opcodes
  OP_0* = 0x00'u8
  OP_FALSE* = 0x00'u8
  OP_PUSHDATA1* = 0x4c'u8
  OP_PUSHDATA2* = 0x4d'u8
  OP_PUSHDATA4* = 0x4e'u8
  OP_1NEGATE* = 0x4f'u8
  OP_RESERVED* = 0x50'u8
  OP_1* = 0x51'u8
  OP_TRUE* = 0x51'u8
  OP_2* = 0x52'u8
  OP_3* = 0x53'u8
  OP_4* = 0x54'u8
  OP_5* = 0x55'u8
  OP_6* = 0x56'u8
  OP_7* = 0x57'u8
  OP_8* = 0x58'u8
  OP_9* = 0x59'u8
  OP_10* = 0x5a'u8
  OP_11* = 0x5b'u8
  OP_12* = 0x5c'u8
  OP_13* = 0x5d'u8
  OP_14* = 0x5e'u8
  OP_15* = 0x5f'u8
  OP_16* = 0x60'u8

  # Control flow
  OP_NOP* = 0x61'u8
  OP_VER* = 0x62'u8
  OP_IF* = 0x63'u8
  OP_NOTIF* = 0x64'u8
  OP_VERIF* = 0x65'u8
  OP_VERNOTIF* = 0x66'u8
  OP_ELSE* = 0x67'u8
  OP_ENDIF* = 0x68'u8
  OP_VERIFY* = 0x69'u8
  OP_RETURN* = 0x6a'u8

  # Stack operations
  OP_TOALTSTACK* = 0x6b'u8
  OP_FROMALTSTACK* = 0x6c'u8
  OP_2DROP* = 0x6d'u8
  OP_2DUP* = 0x6e'u8
  OP_3DUP* = 0x6f'u8
  OP_2OVER* = 0x70'u8
  OP_2ROT* = 0x71'u8
  OP_2SWAP* = 0x72'u8
  OP_IFDUP* = 0x73'u8
  OP_DEPTH* = 0x74'u8
  OP_DROP* = 0x75'u8
  OP_DUP* = 0x76'u8
  OP_NIP* = 0x77'u8
  OP_OVER* = 0x78'u8
  OP_PICK* = 0x79'u8
  OP_ROLL* = 0x7a'u8
  OP_ROT* = 0x7b'u8
  OP_SWAP* = 0x7c'u8
  OP_TUCK* = 0x7d'u8

  # Splice operations (most disabled)
  OP_CAT* = 0x7e'u8      # Disabled
  OP_SUBSTR* = 0x7f'u8   # Disabled
  OP_LEFT* = 0x80'u8     # Disabled
  OP_RIGHT* = 0x81'u8    # Disabled
  OP_SIZE* = 0x82'u8

  # Bitwise logic (most disabled)
  OP_INVERT* = 0x83'u8   # Disabled
  OP_AND* = 0x84'u8      # Disabled
  OP_OR* = 0x85'u8       # Disabled
  OP_XOR* = 0x86'u8      # Disabled
  OP_EQUAL* = 0x87'u8
  OP_EQUALVERIFY* = 0x88'u8
  OP_RESERVED1* = 0x89'u8
  OP_RESERVED2* = 0x8a'u8

  # Arithmetic
  OP_1ADD* = 0x8b'u8
  OP_1SUB* = 0x8c'u8
  OP_2MUL* = 0x8d'u8     # Disabled
  OP_2DIV* = 0x8e'u8     # Disabled
  OP_NEGATE* = 0x8f'u8
  OP_ABS* = 0x90'u8
  OP_NOT* = 0x91'u8
  OP_0NOTEQUAL* = 0x92'u8
  OP_ADD* = 0x93'u8
  OP_SUB* = 0x94'u8
  OP_MUL* = 0x95'u8      # Disabled
  OP_DIV* = 0x96'u8      # Disabled
  OP_MOD* = 0x97'u8      # Disabled
  OP_LSHIFT* = 0x98'u8   # Disabled
  OP_RSHIFT* = 0x99'u8   # Disabled
  OP_BOOLAND* = 0x9a'u8
  OP_BOOLOR* = 0x9b'u8
  OP_NUMEQUAL* = 0x9c'u8
  OP_NUMEQUALVERIFY* = 0x9d'u8
  OP_NUMNOTEQUAL* = 0x9e'u8
  OP_LESSTHAN* = 0x9f'u8
  OP_GREATERTHAN* = 0xa0'u8
  OP_LESSTHANOREQUAL* = 0xa1'u8
  OP_GREATERTHANOREQUAL* = 0xa2'u8
  OP_MIN* = 0xa3'u8
  OP_MAX* = 0xa4'u8
  OP_WITHIN* = 0xa5'u8

  # Crypto
  OP_RIPEMD160* = 0xa6'u8
  OP_SHA1* = 0xa7'u8
  OP_SHA256* = 0xa8'u8
  OP_HASH160* = 0xa9'u8
  OP_HASH256* = 0xaa'u8
  OP_CODESEPARATOR* = 0xab'u8
  OP_CHECKSIG* = 0xac'u8
  OP_CHECKSIGVERIFY* = 0xad'u8
  OP_CHECKMULTISIG* = 0xae'u8
  OP_CHECKMULTISIGVERIFY* = 0xaf'u8

  # Locktime
  OP_NOP1* = 0xb0'u8
  OP_CHECKLOCKTIMEVERIFY* = 0xb1'u8
  OP_NOP2* = 0xb1'u8  # Alias
  OP_CHECKSEQUENCEVERIFY* = 0xb2'u8
  OP_NOP3* = 0xb2'u8  # Alias
  OP_NOP4* = 0xb3'u8
  OP_NOP5* = 0xb4'u8
  OP_NOP6* = 0xb5'u8
  OP_NOP7* = 0xb6'u8
  OP_NOP8* = 0xb7'u8
  OP_NOP9* = 0xb8'u8
  OP_NOP10* = 0xb9'u8

  # Taproot (BIP342)
  OP_CHECKSIGADD* = 0xba'u8

  # Reserved words
  OP_INVALIDOPCODE* = 0xff'u8

  # Sighash types
  SIGHASH_ALL* = 0x01'u8
  SIGHASH_NONE* = 0x02'u8
  SIGHASH_SINGLE* = 0x03'u8
  SIGHASH_ANYONECANPAY* = 0x80'u8

  # Taproot sighash
  SIGHASH_DEFAULT* = 0x00'u8

  # Sequence flags (BIP68)
  SEQUENCE_LOCKTIME_DISABLE_FLAG* = 1'u32 shl 31
  SEQUENCE_LOCKTIME_TYPE_FLAG* = 1'u32 shl 22
  SEQUENCE_LOCKTIME_MASK* = 0x0000ffff'u32

proc coreScriptErrorString*(e: ScriptError): string =
  ## Bitcoin Core's ScriptErrorString (script/script_error.cpp:11-127) for a
  ## nimrod ScriptError.  Used only for reject TEXT (mempool
  ## "mempool-script-verify-flag-failed (<this>)"); it never feeds a verdict.
  ## nimrod's enum is coarser than Core's in a few places; each such value maps
  ## to the Core error its sites most often stand for:
  ##   seVerify      also covers false/empty final stack -> SCRIPT_ERR_EVAL_FALSE
  ##                 (the common case: a failed CHECKSIG leaves false); a failed
  ##                 OP_VERIFY reads as EVAL_FALSE too.
  ##   seInvalidStack also covers a truncated push (Core BAD_OPCODE).
  ##   seWitnessProgramMismatch also covers empty witness / wrong item count.
  ##   seTaprootError is a failed key-path spend -> SCHNORR_SIG.
  case e
  of seOk: "No error"
  of seVerify:
    "Script evaluated without error but finished with a false/empty top stack element"
  of seEqualVerify: "Script failed an OP_EQUALVERIFY operation"
  of seCheckMultisigVerify: "Script failed an OP_CHECKMULTISIGVERIFY operation"
  of seCheckSigVerify: "Script failed an OP_CHECKSIGVERIFY operation"
  of seNumEqualVerify: "Script failed an OP_NUMEQUALVERIFY operation"
  of seScriptSize: "Script is too big"
  of sePushSize: "Push value size limit exceeded"
  of seOpCount: "Operation limit exceeded"
  of seStackSize: "Stack size limit exceeded"
  of seSigCount: "Signature count negative or greater than pubkey count"
  of sePubkeyCount: "Pubkey count negative or limit exceeded"
  of seUnknownOpcode, seInvalidOpcode, seBadOpcode:
    "Opcode missing or not understood"
  of seDisabledOpcode: "Attempted to use a disabled opcode"
  of seInvalidStack: "Operation not valid with the current stack size"
  of seOpReturn: "OP_RETURN was encountered"
  of seUnbalancedConditional: "Invalid OP_IF construction"
  of seNegativeLocktime: "Negative locktime"
  of seUnsatisfiedLocktime: "Locktime requirement not satisfied"
  of seSigHashType: "Signature hash type missing or not understood"
  of seSigDer, seInvalidSig: "Non-canonical DER signature"
  of seMinimalData: "Data push larger than necessary"
  of seSigPushOnly: "Only push operators allowed in signatures"
  of seSigHighS: "Non-canonical signature: S value is unnecessarily high"
  of seNullDummy: "Dummy CHECKMULTISIG argument must be zero"
  of seMinimalIf: "OP_IF/NOTIF argument must be minimal"
  of seNullFail: "Signature must be zero for failed CHECK(MULTI)SIG operation"
  of seDiscourageUpgradableNops: "NOPx reserved for soft-fork upgrades"
  of seDiscourageUpgradableWitnessProgram:
    "Witness version reserved for soft-fork upgrades"
  of seDiscourageUpgradableTaprootVersion:
    "Taproot version reserved for soft-fork upgrades"
  of seDiscourageOpSuccess: "OP_SUCCESSx reserved for soft-fork upgrades"
  of seDiscourageUpgradablePubkeyType:
    "Public key version reserved for soft-fork upgrades"
  of seInvalidPubkey: "Public key is neither compressed or uncompressed"
  of seCleanStack: "Stack size must be exactly one after execution"
  of seWitnessProgramWrongLength: "Witness program has incorrect length"
  of seWitnessProgramMismatch: "Witness program hash mismatch"
  of seWitnessMalleated: "Witness requires empty scriptSig"
  of seWitnessMalleatedP2SH: "Witness requires only-redeemscript scriptSig"
  of seWitnessUnexpected: "Witness provided for non-witness script"
  of seWitnessPubkeyType: "Using non-compressed keys in segwit"
  of seSchnorrSigSize: "Invalid Schnorr signature size"
  of seSchnorrSigHashtype: "Invalid Schnorr signature hash type"
  of seSchnorrSig, seTaprootError: "Invalid Schnorr signature"
  of seTaprootWrongControlSize: "Invalid Taproot control block size"
  of seTapscriptValidationWeight:
    "Too much signature validation relative to witness weight"
  of seTapscriptCheckmultisig:
    "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
  of seTapscriptMinimalIf: "OP_IF/NOTIF argument must be minimal in tapscript"
  of seTapscriptEmptyPubkey: "Empty public key in tapscript"
  of seOpCodeSeparator: "Using OP_CODESEPARATOR in non-witness script"
  of seSigFindAndDelete: "Signature is found in scriptCode"

const NoFalse* = -1  ## ConditionStack.firstFalsePos when every entry is true

proc initConditionStack*(): ConditionStack =
  ConditionStack(size: 0, firstFalsePos: NoFalse, checks: 0)

proc empty*(cs: ConditionStack): bool {.inline.} =
  cs.size == 0

proc allTrue*(cs: var ConditionStack): bool {.inline.} =
  ## True when no entry is false, i.e. the current branch executes.
  inc cs.checks
  cs.firstFalsePos == NoFalse

proc pushBack*(cs: var ConditionStack, f: bool) {.inline.} =
  if cs.firstFalsePos == NoFalse and not f:
    # The stack consists of all-true values, and a false is added.
    # The first false value will appear at the current size.
    cs.firstFalsePos = cs.size
  inc cs.size

proc popBack*(cs: var ConditionStack) {.inline.} =
  ## Caller must check `empty` first, as Core asserts it.
  dec cs.size
  if cs.firstFalsePos == cs.size:
    # When popping off the first false value, everything becomes true.
    cs.firstFalsePos = NoFalse

proc toggleTop*(cs: var ConditionStack) {.inline.} =
  ## Caller must check `empty` first, as Core asserts it.
  if cs.firstFalsePos == NoFalse:
    # The current stack is all true values; the first false will be the top.
    cs.firstFalsePos = cs.size - 1
  elif cs.firstFalsePos == cs.size - 1:
    # The top is the first false value; toggling it will make everything true.
    cs.firstFalsePos = NoFalse
  else:
    # There is a false value, but not on top. No action is needed as
    # toggling anything but the first false value is unobservable.
    discard

proc isExecuting(interp: var ScriptInterpreter): bool =
  interp.condStack.allTrue()

# Stack operations
proc newInterpreter*(): ScriptInterpreter =
  result.stack = @[]
  result.altStack = @[]
  result.flags = {}
  result.opCount = 0
  result.condStack = initConditionStack()
  result.codesepPos = 0xFFFFFFFF'u32  # BIP341: initialize to max
  result.codesepByteOffset = 0xFFFFFFFF'u32  # legacy/segwit-v0: start-of-script sentinel

proc newInterpreter*(flags: set[ScriptFlags]): ScriptInterpreter =
  result = newInterpreter()
  result.flags = flags

proc push*(interp: var ScriptInterpreter, data: seq[byte]) =
  interp.stack.add(data)

proc pop*(interp: var ScriptInterpreter): seq[byte] =
  if interp.stack.len == 0:
    return @[]
  result = interp.stack.pop()

proc peek*(interp: ScriptInterpreter): seq[byte] =
  if interp.stack.len == 0:
    return @[]
  interp.stack[interp.stack.len - 1]

proc peekAt*(interp: ScriptInterpreter, idx: int): seq[byte] =
  ## Peek at element idx positions from top (0 = top)
  let pos = interp.stack.len - 1 - idx
  if pos < 0 or pos >= interp.stack.len:
    return @[]
  interp.stack[pos]

proc stackSize*(interp: ScriptInterpreter): int =
  interp.stack.len

proc combinedStackSize*(interp: ScriptInterpreter): int =
  interp.stack.len + interp.altStack.len

# Script number encoding/decoding (little-endian with sign bit in MSB)
proc toBool*(data: seq[byte]): bool =
  ## Convert stack element to boolean
  ## Empty or all zeros = false, 0x80 alone (negative zero) = false
  for i, b in data:
    if b != 0:
      # Check for negative zero (0x80 as last byte with all zeros before)
      if i == data.len - 1 and b == 0x80:
        return false
      return true
  false

# Alias matching Bitcoin Core naming
proc castToBool*(data: seq[byte]): bool =
  ## Alias for toBool, matching Bitcoin Core's CastToBool naming
  toBool(data)

proc toScriptNum*(data: seq[byte], requireMinimal: bool = false, maxLen: int = 4): (int64, bool) =
  ## Convert stack element to script number
  ## Returns (value, success)
  if data.len == 0:
    return (0'i64, true)

  if data.len > maxLen:
    return (0'i64, false)

  # Check minimal encoding
  if requireMinimal:
    # Check that the number is encoded with the minimum possible number of bytes
    if (data[data.len - 1] and 0x7f) == 0:
      # Extra byte not needed unless previous byte has high bit set
      if data.len <= 1 or (data[data.len - 2] and 0x80) == 0:
        return (0'i64, false)

  var negative = (data[data.len - 1] and 0x80) != 0
  var value: int64 = 0

  for i in countdown(data.len - 1, 0):
    var b = data[i]
    if i == data.len - 1:
      b = b and 0x7f
    value = (value shl 8) or int64(b)

  if negative:
    value = -value

  return (value, true)

proc fromScriptNum*(n: int64): seq[byte] =
  ## Convert int64 to minimal script number encoding
  if n == 0:
    return @[]

  var absN = if n < 0: -n else: n
  result = @[]

  while absN > 0:
    result.add(byte(absN and 0xff))
    absN = absN shr 8

  # If the high bit is set, add extra byte for sign
  if (result[result.len - 1] and 0x80) != 0:
    if n < 0:
      result.add(0x80)
    else:
      result.add(0x00)
  elif n < 0:
    result[result.len - 1] = result[result.len - 1] or 0x80

# Check for disabled opcodes
proc isDisabled(opcode: uint8): bool =
  opcode in [OP_CAT, OP_SUBSTR, OP_LEFT, OP_RIGHT, OP_INVERT, OP_AND, OP_OR,
             OP_XOR, OP_2MUL, OP_2DIV, OP_MUL, OP_DIV, OP_MOD, OP_LSHIFT,
             OP_RSHIFT, OP_VERIF, OP_VERNOTIF]

# Check if pubkey is compressed (33 bytes, starting with 0x02 or 0x03)
proc isCompressedPubkey*(pubkey: seq[byte]): bool =
  ## BIP141 WITNESS_PUBKEYTYPE check: pubkeys in witness v0 must be compressed
  ## Compressed pubkey: 33 bytes, first byte is 0x02 or 0x03
  if pubkey.len != 33:
    return false
  case pubkey[0]
  of 0x02, 0x03:
    return true
  else:
    return false

# Check if pubkey is compressed or uncompressed (valid standard encoding)
proc isCompressedOrUncompressedPubkey*(pubkey: seq[byte]): bool =
  ## STRICTENC check: pubkeys must be either compressed (33 bytes, 02/03 prefix)
  ## or uncompressed (65 bytes, 04 prefix). Hybrid keys (06/07) are rejected.
  if pubkey.len < 33:
    return false
  if pubkey[0] == 0x04:
    return pubkey.len == 65
  elif pubkey[0] == 0x02 or pubkey[0] == 0x03:
    return pubkey.len == 33
  else:
    return false

# BIP66 strict DER signature encoding check (consensus-critical)
proc isValidSignatureEncoding*(sig: seq[byte]): bool =
  ## Check if signature (including hashtype byte) is valid strict DER.
  ## This is the consensus-critical check from BIP66.
  ## Format: 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S] [sighash]
  if sig.len < 9: return false
  if sig.len > 73: return false
  if sig[0] != 0x30: return false
  if int(sig[1]) != sig.len - 3: return false

  let lenR = int(sig[3])
  if 5 + lenR >= sig.len: return false

  let lenS = int(sig[5 + lenR])
  if lenR + lenS + 7 != sig.len: return false

  # R must be an integer
  if sig[2] != 0x02: return false
  if lenR == 0: return false
  # R must not be negative
  if (sig[4] and 0x80) != 0: return false
  # R must not be excessively padded
  if lenR > 1 and sig[4] == 0x00 and (sig[5] and 0x80) == 0: return false

  # S must be an integer
  if sig[lenR + 4] != 0x02: return false
  if lenS == 0: return false
  # S must not be negative
  if (sig[lenR + 6] and 0x80) != 0: return false
  # S must not be excessively padded
  if lenS > 1 and sig[lenR + 6] == 0x00 and (sig[lenR + 7] and 0x80) == 0: return false

  true

# Check if signature has a defined hashtype
proc isDefinedHashtypeSignature*(sig: seq[byte]): bool =
  ## STRICTENC check: the hashtype byte must be a recognized value.
  if sig.len == 0:
    return false
  let nHashType = sig[sig.len - 1] and (not 0x80'u8)  # strip ANYONECANPAY
  if nHashType < 1 or nHashType > 3:  # SIGHASH_ALL=1, SIGHASH_NONE=2, SIGHASH_SINGLE=3
    return false
  true

# Combined signature encoding check matching Bitcoin Core's CheckSignatureEncoding
proc checkSignatureEncoding*(sig: seq[byte], flags: set[ScriptFlags]): ScriptError =
  ## Validate signature encoding based on active flags.
  ## Empty signatures always pass (they provide a compact invalid sig for CHECK(MULTI)SIG).
  if sig.len == 0:
    return seOk

  if (sfDERSig in flags or sfLowS in flags or sfStrictEnc in flags) and
     not isValidSignatureEncoding(sig):
    return seSigDer  # SCRIPT_ERR_SIG_DER (Core interpreter.cpp:207-208)

  if sfLowS in flags:
    # isValidSignatureEncoding already passed above, so sig is valid DER.
    # Strip the sighash byte before calling secp256k1 low-S check.
    # Mirrors Core's IsLowDERSignature (interpreter.cpp:173-188).
    let sigWithoutHashType = sig[0 ..< sig.len - 1]
    if not isLowS(sigWithoutHashType):
      return seSigHighS  # SCRIPT_ERR_SIG_HIGH_S (Core interpreter.cpp:185)

  if sfStrictEnc in flags and not isDefinedHashtypeSignature(sig):
    return seSigHashType

  seOk

# Combined pubkey encoding check matching Bitcoin Core's CheckPubKeyEncoding
proc checkPubKeyEncoding*(pubkey: seq[byte], flags: set[ScriptFlags],
                          sigVersion: SigVersion): ScriptError =
  ## Validate pubkey encoding based on active flags.
  if sfStrictEnc in flags and not isCompressedOrUncompressedPubkey(pubkey):
    return seInvalidPubkey  # PUBKEYTYPE

  if sfWitnessPubkeyType in flags and sigVersion == sigWitnessV0 and
     not isCompressedPubkey(pubkey):
    return seWitnessPubkeyType

  seOk

# BIP-342 helper: byte length of a Bitcoin compact-size encoding for n.
# Mirrors Core's GetSizeOfCompactSize (serialize.h):
#   <  0xfd            -> 1 byte
#   <= 0xffff          -> 3 bytes
#   <= 0xffffffff      -> 5 bytes
#   else               -> 9 bytes
proc compactSizeLen*(n: uint64): uint64 =
  if n < 0xfd'u64: return 1
  if n <= 0xffff'u64: return 3
  if n <= 0xffffffff'u64: return 5
  return 9

# Compute the on-the-wire serialized size of a witness stack the way
# Core's `::GetSerializeSize(witness.stack)` does it: a compact-size
# item count followed by, for each item, its compact-size length
# prefix and the item bytes themselves. Used to seed the BIP-342
# tapscript validation-weight budget at the leaf entry point.
proc serializedWitnessStackSize*(items: seq[seq[byte]]): uint64 =
  var total = compactSizeLen(uint64(items.len))
  for it in items:
    total += compactSizeLen(uint64(it.len)) + uint64(it.len)
  return total

# Decrement the BIP-342 validation-weight counter by 50 (one
# VALIDATION_WEIGHT_PER_SIGOP_PASSED). Returns seTapscriptValidationWeight
# if the residue would go negative, matching Core's
# `m_validation_weight_left -= 50; if (... < 0) ...` (interpreter.cpp:362-365).
# Caller must only invoke this on the tapscript path with a non-empty
# signature; the assert mirrors Core's m_validation_weight_left_init.
proc consumeValidationWeight*(interp: var ScriptInterpreter): ScriptError =
  if not interp.validationWeightInit:
    return seTapscriptValidationWeight
  interp.validationWeightLeft -= 50'i64
  if interp.validationWeightLeft < 0'i64:
    return seTapscriptValidationWeight
  return seOk

# Check if opcode counts toward op limit
proc countsTowardOpLimit(opcode: uint8): bool =
  opcode > OP_16

# Tagged hash for taproot (BIP340/341)
proc taggedHash*(tag: string, data: openArray[byte]): array[32, byte] =
  ## SHA256(SHA256(tag) || SHA256(tag) || data)
  let tagHash = sha256(cast[seq[byte]](tag))
  var preimage: seq[byte]
  preimage.add(tagHash)
  preimage.add(tagHash)
  preimage.add(data)
  sha256(preimage)

# Encode `data` as the minimal push CScript() would emit (script.h
# AppendDataSize, lines 405-425). Used to build the exact byte pattern that
# Core's FindAndDelete(scriptCode, CScript() << vchSig) removes.
proc encodePush(data: seq[byte]): seq[byte] =
  let size = data.len
  result = @[]
  if size < int(OP_PUSHDATA1):           # < 0x4c -> single length byte
    result.add(byte(size))
  elif size <= 0xff:
    result.add(OP_PUSHDATA1)
    result.add(byte(size))
  elif size <= 0xffff:
    result.add(OP_PUSHDATA2)
    result.add(byte(size and 0xff))
    result.add(byte((size shr 8) and 0xff))
  else:
    result.add(OP_PUSHDATA4)
    result.add(byte(size and 0xff))
    result.add(byte((size shr 8) and 0xff))
    result.add(byte((size shr 16) and 0xff))
    result.add(byte((size shr 24) and 0xff))
  result.add(data)

# Advance `pc` past one opcode (mirrors CScript::GetOp). Returns the position
# just after the opcode + its immediate push payload, or script.len if the
# script is truncated/malformed (Core's GetOp also stops at end). Never reads
# OOB.
proc nextOpEnd(script: seq[byte], pc: int): int =
  if pc >= script.len:
    return script.len
  let opcode = script[pc]
  var p = pc + 1
  if opcode <= 0x4b'u8:
    p += int(opcode)
  elif opcode == OP_PUSHDATA1:
    if p >= script.len: return script.len
    p += 1 + int(script[p])
  elif opcode == OP_PUSHDATA2:
    if p + 1 >= script.len: return script.len
    p += 2 + (int(script[p]) or (int(script[p + 1]) shl 8))
  elif opcode == OP_PUSHDATA4:
    if p + 3 >= script.len: return script.len
    p += 4 + (int(script[p]) or (int(script[p + 1]) shl 8) or
              (int(script[p + 2]) shl 16) or (int(script[p + 3]) shl 24))
  if p > script.len:
    return script.len
  result = p

# FindAndDelete - byte-exact removal of the push-encoded signature from script,
# matching Core FindAndDelete(script, CScript() << vchSig) (interpreter.cpp:229).
# Core builds the EXACT push encoding of `sig` (CScript() << vchSig) and removes
# every byte-identical occurrence found at an opcode boundary — it is NOT
# push-prefix-agnostic. A sig pushed via a different (e.g. non-minimal
# OP_PUSHDATA1) encoding does NOT match. Only used for sig_version BASE.
proc findAndDelete*(script: seq[byte], sig: seq[byte]): seq[byte] =
  # No early return for an empty sig: Core deletes `CScript() << vchSig`
  # (interpreter.cpp:330, :1146), and for an empty vchSig that is OP_0 (0x00),
  # a non-empty pattern. Every opcode-aligned OP_0 leaves the scriptCode, which
  # changes the legacy sighash of the other CHECKMULTISIG signatures.
  let pushB = encodePush(sig)
  let bn = pushB.len

  result = @[]
  var pc = 0
  var pc2 = 0
  # Mirror Core's do/while: copy [pc2,pc); strip consecutive matches at pc;
  # set pc2 = pc; then advance pc by one opcode. Stop when GetOp can't advance.
  while true:
    # Emit the gap between the previous match-end and the current opcode start.
    for k in pc2 ..< pc:
      result.add(script[k])
    # Remove all consecutive byte-exact matches of pushB starting at pc.
    while script.len - pc >= bn and (block:
        var eq = true
        for j in 0 ..< bn:
          if script[pc + j] != pushB[j]:
            eq = false
            break
        eq):
      pc += bn
    pc2 = pc
    # GetOp: advance one opcode. Core's loop condition `while (GetOp(pc,...))`
    # is false once pc reaches end, after which the trailing [pc2,end) tail is
    # appended only if something was removed; here we always emit the tail.
    if pc >= script.len:
      break
    pc = nextOpEnd(script, pc)
  # Append any trailing bytes (the [pc2,end) tail).
  for k in pc2 ..< script.len:
    result.add(script[k])

# Strip all OP_CODESEPARATOR opcodes from scriptCode before hashing.
# Mirrors Core's CTransactionSignatureSerializer::SerializeScriptCode
# (interpreter.cpp:1271-1291): it walks the scriptCode opcode-by-opcode with
# GetOp and omits every OP_CODESEPARATOR opcode (the byte 0xab only when it is
# an actual opcode, NOT when it appears inside a push payload). Used ONLY by
# the legacy (BASE) sighash path: Core's WITNESS_V0 branch serializes the
# (already codesep-sliced) scriptCode verbatim via `ss << scriptCode`
# (interpreter.cpp:1654) and does NOT strip codeseps.
proc stripCodeSeparators(scriptCode: openArray[byte]): seq[byte] =
  result = newSeqOfCap[byte](scriptCode.len)
  var pc = 0
  let n = scriptCode.len
  while pc < n:
    let opcode = scriptCode[pc]
    # Determine the full byte span of this opcode (opcode + any push payload),
    # mirroring CScript::GetOp. A truncated push is copied verbatim to the end.
    var opEnd = pc + 1
    if opcode <= 0x4b'u8:
      opEnd += int(opcode)
    elif opcode == OP_PUSHDATA1:
      if opEnd < n: opEnd += 1 + int(scriptCode[opEnd])
      else: opEnd = n
    elif opcode == OP_PUSHDATA2:
      if opEnd + 1 < n: opEnd += 2 + (int(scriptCode[opEnd]) or (int(scriptCode[opEnd+1]) shl 8))
      else: opEnd = n
    elif opcode == OP_PUSHDATA4:
      if opEnd + 3 < n:
        opEnd += 4 + (int(scriptCode[opEnd]) or (int(scriptCode[opEnd+1]) shl 8) or
                      (int(scriptCode[opEnd+2]) shl 16) or (int(scriptCode[opEnd+3]) shl 24))
      else: opEnd = n
    if opEnd > n: opEnd = n
    # Skip OP_CODESEPARATOR opcodes (it's a 1-byte opcode, no payload); copy all
    # other opcodes (with their payloads) verbatim.
    if not (opcode == OP_CODESEPARATOR and opEnd == pc + 1):
      for k in pc ..< opEnd:
        result.add(scriptCode[k])
    pc = opEnd

# Sighash computation
type
  SigHashType* = uint32

proc computeSighashLegacy*(tx: Transaction, inputIndex: int,
                           scriptCode: openArray[byte],
                           hashType: uint32): array[32, byte] =
  ## BIP-62/143 legacy sighash
  ## Returns double-SHA256 of serialized tx with modified scriptSigs

  var modifiedTx = tx

  # Clear all scriptSigs
  for i in 0 ..< modifiedTx.inputs.len:
    modifiedTx.inputs[i].scriptSig = @[]

  # Set scriptCode for the input being signed, with all OP_CODESEPARATOR
  # opcodes stripped (Core SerializeScriptCode, interpreter.cpp:1271-1291).
  if inputIndex < modifiedTx.inputs.len:
    modifiedTx.inputs[inputIndex].scriptSig = stripCodeSeparators(scriptCode)

  let baseType = hashType and 0x1f

  # SIGHASH_NONE: clear all outputs
  if baseType == uint32(SIGHASH_NONE):
    modifiedTx.outputs = @[]
    # Set sequence to 0 for all other inputs
    for i in 0 ..< modifiedTx.inputs.len:
      if i != inputIndex:
        modifiedTx.inputs[i].sequence = 0

  # SIGHASH_SINGLE: keep only output at inputIndex
  elif baseType == uint32(SIGHASH_SINGLE):
    if inputIndex >= modifiedTx.outputs.len:
      # Return hash of 1 followed by 0s (special case)
      var specialHash: array[32, byte]
      specialHash[0] = 1
      return specialHash

    # Resize outputs and set all before inputIndex to empty
    let output = modifiedTx.outputs[inputIndex]
    modifiedTx.outputs.setLen(inputIndex + 1)
    for i in 0 ..< inputIndex:
      modifiedTx.outputs[i] = TxOut(value: Satoshi(-1), scriptPubKey: @[])
    modifiedTx.outputs[inputIndex] = output

    # Set sequence to 0 for all other inputs
    for i in 0 ..< modifiedTx.inputs.len:
      if i != inputIndex:
        modifiedTx.inputs[i].sequence = 0

  # SIGHASH_ANYONECANPAY: only include the input being signed
  if (hashType and uint32(SIGHASH_ANYONECANPAY)) != 0:
    modifiedTx.inputs = @[modifiedTx.inputs[inputIndex]]

  # Clear witness for legacy sighash
  modifiedTx.witnesses = @[]

  # Serialize without witness
  var w = BinaryWriter()
  w.writeTransaction(modifiedTx, includeWitness = false)
  w.writeUint32LE(hashType)

  doubleSha256(w.data)

# Test hook: bytes fed to SHA-256 while building BIP-143 / BIP-341 sighashes.
# Off unless a test sets `sighashByteCounting = true`, so the hot path pays one
# bool load. Atomic because the script-check pool hashes on worker threads.
var sighashByteCounting*: bool = false
var gSighashHashedBytes: Atomic[int]

proc resetSighashHashedBytes*() =
  {.cast(gcsafe).}:
    gSighashHashedBytes.store(0, moRelaxed)

proc sighashHashedBytes*(): int =
  {.cast(gcsafe).}:
    result = gSighashHashedBytes.load(moRelaxed)

template countSighashBytes(n: int) =
  {.cast(gcsafe).}:
    if sighashByteCounting:
      discard gSighashHashedBytes.fetchAdd(n, moRelaxed)

type
  PrecomputedTxData* = object
    ## Core's PrecomputedTransactionData (script/interpreter.h:163): the
    ## whole-transaction parts of the BIP-143 and BIP-341 signature messages,
    ## hashed ONCE per transaction and shared by every input's signature
    ## checks. Without it each CHECKSIG / CHECKSIGADD / key-path verify
    ## re-hashed every prevout, sequence, spent output and output: O(sigs x
    ## inputs) bytes of SHA-256 per tx.
    ##
    ## Plain data, built before any script runs and read-only afterwards, so
    ## script-check worker threads may share one by pointer.
    ##
    ## A half that is not ready is never read: the sighash procs then build
    ## the digest from the transaction, exactly as before. `nIn` / `nOut`
    ## record the shape it was built for; a tx of another shape never uses it.
    bip143Ready*: bool
    bip341Ready*: bool
    nIn*, nOut*: int
    # BIP-143: SHA256d of the serialized prevouts / sequences / outputs.
    hashPrevouts*, hashSequence*, hashOutputs*: array[32, byte]
    # BIP-341: single SHA256 of the same, plus the spent amounts and scripts.
    shaPrevouts*, shaSequences*, shaOutputs*: array[32, byte]
    shaAmounts*, shaScriptPubKeys*: array[32, byte]

proc initPrecomputedTxData*(tx: Transaction, amounts: openArray[Satoshi],
                            scriptPubKeys: openArray[seq[byte]],
                            force = false): PrecomputedTxData =
  ## Core PrecomputedTransactionData::Init (interpreter.cpp:1404). The spent
  ## outputs count as known only when there is one amount and one script per
  ## input. Unless `force`, a half is built only when some input needs it: an
  ## input with a witness spending a P2TR output (known spent outputs) needs
  ## the BIP-341 half, any other input with a witness the BIP-143 half.
  ##
  ## The caller must pass the same `amounts` / `scriptPubKeys` it later hands
  ## to the verifier: the BIP-341 half commits to them.
  result.nIn = tx.inputs.len
  result.nOut = tx.outputs.len
  let spentKnown = amounts.len == tx.inputs.len and
                   scriptPubKeys.len == tx.inputs.len
  var uses143 = force
  var uses341 = force
  if not force:
    for i in 0 ..< tx.inputs.len:
      if i < tx.witnesses.len and tx.witnesses[i].len > 0:
        # Core: scriptPubKey.size() == 2 + WITNESS_V1_TAPROOT_SIZE && [0] == OP_1
        if spentKnown and scriptPubKeys[i].len == 34 and
           scriptPubKeys[i][0] == 0x51'u8:
          uses341 = true
        else:
          uses143 = true
      if uses143 and uses341: break
  if not (uses143 or uses341):
    return

  var w = BinaryWriter()
  for input in tx.inputs:
    w.writeOutPoint(input.prevOut)
  countSighashBytes(w.data.len)
  result.shaPrevouts = sha256(w.data)

  w = BinaryWriter()
  for input in tx.inputs:
    w.writeUint32LE(input.sequence)
  countSighashBytes(w.data.len)
  result.shaSequences = sha256(w.data)

  w = BinaryWriter()
  for output in tx.outputs:
    w.writeTxOut(output)
  countSighashBytes(w.data.len)
  result.shaOutputs = sha256(w.data)

  if uses143:
    # Core: hashPrevouts = SHA256(m_prevouts_single_hash), i.e. SHA256d.
    countSighashBytes(3 * 32)
    result.hashPrevouts = sha256(result.shaPrevouts)
    result.hashSequence = sha256(result.shaSequences)
    result.hashOutputs = sha256(result.shaOutputs)
    result.bip143Ready = true

  if uses341 and spentKnown:
    w = BinaryWriter()
    for amt in amounts:
      w.writeInt64LE(int64(amt))
    countSighashBytes(w.data.len)
    result.shaAmounts = sha256(w.data)

    w = BinaryWriter()
    for spk in scriptPubKeys:
      w.writeVarBytes(spk)
    countSighashBytes(w.data.len)
    result.shaScriptPubKeys = sha256(w.data)
    result.bip341Ready = true

proc computeSighashSegwitV0*(tx: Transaction, inputIndex: int,
                              scriptCode: openArray[byte],
                              amount: Satoshi,
                              hashType: uint32,
                              txdata: ptr PrecomputedTxData = nil): array[32, byte] =
  ## BIP-143 sighash for SegWit v0
  ## Commits to: version | hashPrevouts | hashSequence | outpoint |
  ##             scriptCode | amount | sequence | hashOutputs | locktime | hashType

  let baseType = hashType and 0x1f
  let anyoneCanPay = (hashType and uint32(SIGHASH_ANYONECANPAY)) != 0
  # Per-tx digests built once per transaction (Core: cacheready =
  # cache && cache->m_bip143_segwit_ready); else hash them here.
  let cached = txdata != nil and txdata.bip143Ready and
               txdata.nIn == tx.inputs.len and txdata.nOut == tx.outputs.len

  # hashPrevouts
  var hashPrevouts: array[32, byte]
  if not anyoneCanPay:
    if cached:
      hashPrevouts = txdata.hashPrevouts
    else:
      var w = BinaryWriter()
      for input in tx.inputs:
        w.writeOutPoint(input.prevOut)
      countSighashBytes(w.data.len + 32)
      hashPrevouts = doubleSha256(w.data)

  # hashSequence
  var hashSequence: array[32, byte]
  if not anyoneCanPay and baseType != uint32(SIGHASH_SINGLE) and baseType != uint32(SIGHASH_NONE):
    if cached:
      hashSequence = txdata.hashSequence
    else:
      var w = BinaryWriter()
      for input in tx.inputs:
        w.writeUint32LE(input.sequence)
      countSighashBytes(w.data.len + 32)
      hashSequence = doubleSha256(w.data)

  # hashOutputs
  var hashOutputs: array[32, byte]
  if baseType != uint32(SIGHASH_SINGLE) and baseType != uint32(SIGHASH_NONE):
    if cached:
      hashOutputs = txdata.hashOutputs
    else:
      var w = BinaryWriter()
      for output in tx.outputs:
        w.writeTxOut(output)
      countSighashBytes(w.data.len + 32)
      hashOutputs = doubleSha256(w.data)
  elif baseType == uint32(SIGHASH_SINGLE) and inputIndex < tx.outputs.len:
    var w = BinaryWriter()
    w.writeTxOut(tx.outputs[inputIndex])
    countSighashBytes(w.data.len + 32)
    hashOutputs = doubleSha256(w.data)

  # Build preimage
  var preimage = BinaryWriter()
  preimage.writeInt32LE(tx.version)
  preimage.writeHash(hashPrevouts)
  preimage.writeHash(hashSequence)
  preimage.writeOutPoint(tx.inputs[inputIndex].prevOut)
  preimage.writeVarBytes(@scriptCode)
  preimage.writeInt64LE(int64(amount))
  preimage.writeUint32LE(tx.inputs[inputIndex].sequence)
  preimage.writeHash(hashOutputs)
  preimage.writeUint32LE(tx.lockTime)
  preimage.writeUint32LE(hashType)

  countSighashBytes(preimage.data.len + 32)
  doubleSha256(preimage.data)

proc computeSighashTaproot*(tx: Transaction, inputIndex: int,
                            amounts: seq[Satoshi],
                            scriptPubKeys: seq[seq[byte]],
                            hashType: uint8,
                            extFlag: uint8 = 0,
                            annex: seq[byte] = @[],
                            tapleafHash: array[32, byte] = default(array[32, byte]),
                            codesepPos: uint32 = 0xFFFFFFFF'u32,
                            txdata: ptr PrecomputedTxData = nil): array[32, byte] =
  ## BIP-341 taproot sighash
  ## Uses tagged hashes: SHA256(SHA256("TapSighash") || SHA256("TapSighash") || epoch || ...)
  ##
  ## `txdata`, when given, must have been built from this tx and from these
  ## same `amounts` / `scriptPubKeys` (initPrecomputedTxData).

  let effectiveHashType = if hashType == 0x00: SIGHASH_ALL else: hashType
  let baseType = effectiveHashType and 0x1f
  let anyoneCanPay = (effectiveHashType and SIGHASH_ANYONECANPAY) != 0
  # Per-tx digests built once per transaction (Core SignatureHashSchnorr
  # reads cache.m_*_single_hash); else hash them here.
  let cached = txdata != nil and txdata.bip341Ready and
               txdata.nIn == tx.inputs.len and txdata.nOut == tx.outputs.len and
               amounts.len == tx.inputs.len and scriptPubKeys.len == tx.inputs.len

  var preimage: seq[byte]

  # Epoch (0x00 for current version)
  preimage.add(0x00)

  # hash_type - write original byte (0x00 for SIGHASH_DEFAULT)
  preimage.add(hashType)

  # nVersion
  var w = BinaryWriter()
  w.writeInt32LE(tx.version)
  preimage.add(w.data)

  # nLockTime
  w = BinaryWriter()
  w.writeUint32LE(tx.lockTime)
  preimage.add(w.data)

  # sha_prevouts, sha_amounts, sha_scriptpubkeys, sha_sequences
  if not anyoneCanPay:
    if cached:
      preimage.add(txdata.shaPrevouts)
      preimage.add(txdata.shaAmounts)
      preimage.add(txdata.shaScriptPubKeys)
      preimage.add(txdata.shaSequences)
    else:
      # sha_prevouts
      w = BinaryWriter()
      for input in tx.inputs:
        w.writeOutPoint(input.prevOut)
      countSighashBytes(w.data.len)
      preimage.add(sha256(w.data))

      # sha_amounts
      w = BinaryWriter()
      for amt in amounts:
        w.writeInt64LE(int64(amt))
      countSighashBytes(w.data.len)
      preimage.add(sha256(w.data))

      # sha_scriptpubkeys
      w = BinaryWriter()
      for spk in scriptPubKeys:
        w.writeVarBytes(spk)
      countSighashBytes(w.data.len)
      preimage.add(sha256(w.data))

      # sha_sequences
      w = BinaryWriter()
      for input in tx.inputs:
        w.writeUint32LE(input.sequence)
      countSighashBytes(w.data.len)
      preimage.add(sha256(w.data))

  # sha_outputs
  if baseType != uint32(SIGHASH_NONE) and baseType != uint32(SIGHASH_SINGLE):
    if cached:
      preimage.add(txdata.shaOutputs)
    else:
      w = BinaryWriter()
      for output in tx.outputs:
        w.writeTxOut(output)
      countSighashBytes(w.data.len)
      preimage.add(sha256(w.data))

  # spend_type
  var spendType: uint8 = extFlag * 2
  if annex.len > 0:
    spendType = spendType or 1
  preimage.add(spendType)

  # Input-specific data
  if anyoneCanPay:
    w = BinaryWriter()
    w.writeOutPoint(tx.inputs[inputIndex].prevOut)
    preimage.add(w.data)

    w = BinaryWriter()
    w.writeInt64LE(int64(amounts[inputIndex]))
    preimage.add(w.data)

    w = BinaryWriter()
    w.writeVarBytes(scriptPubKeys[inputIndex])
    preimage.add(w.data)

    w = BinaryWriter()
    w.writeUint32LE(tx.inputs[inputIndex].sequence)
    preimage.add(w.data)
  else:
    w = BinaryWriter()
    w.writeUint32LE(uint32(inputIndex))
    preimage.add(w.data)

  # sha_annex (if present)
  if annex.len > 0:
    w = BinaryWriter()
    w.writeVarBytes(annex)
    countSighashBytes(w.data.len)
    preimage.add(sha256(w.data))

  # sha_single_output (for SIGHASH_SINGLE)
  if baseType == uint32(SIGHASH_SINGLE):
    if inputIndex < tx.outputs.len:
      w = BinaryWriter()
      w.writeTxOut(tx.outputs[inputIndex])
      countSighashBytes(w.data.len)
      preimage.add(sha256(w.data))
    else:
      # Return error hash
      var errorHash: array[32, byte]
      return errorHash

  # Tapscript extensions (extFlag != 0)
  if extFlag == 1:
    preimage.add(tapleafHash)

    w = BinaryWriter()
    w.writeUint8(0x00)  # key_version
    preimage.add(w.data)

    w = BinaryWriter()
    w.writeUint32LE(codesepPos)
    preimage.add(w.data)

  countSighashBytes(preimage.len + 64)
  taggedHash("TapSighash", preimage)

# Script pattern detection
proc isP2PKH*(script: seq[byte]): bool =
  ## OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
  script.len == 25 and
    script[0] == OP_DUP and
    script[1] == OP_HASH160 and
    script[2] == 0x14 and  # Push 20 bytes
    script[23] == OP_EQUALVERIFY and
    script[24] == OP_CHECKSIG

proc isP2SH*(script: seq[byte]): bool =
  ## OP_HASH160 <20 bytes> OP_EQUAL
  script.len == 23 and
    script[0] == OP_HASH160 and
    script[1] == 0x14 and  # Push 20 bytes
    script[22] == OP_EQUAL

proc isP2WPKH*(script: seq[byte]): bool =
  ## OP_0 <20 bytes>
  script.len == 22 and
    script[0] == OP_0 and
    script[1] == 0x14  # Push 20 bytes

proc isP2WSH*(script: seq[byte]): bool =
  ## OP_0 <32 bytes>
  script.len == 34 and
    script[0] == OP_0 and
    script[1] == 0x20  # Push 32 bytes

proc isP2TR*(script: seq[byte]): bool =
  ## OP_1 <32 bytes>
  script.len == 34 and
    script[0] == OP_1 and
    script[1] == 0x20  # Push 32 bytes

# Pay-to-Anchor script constant: OP_1 PUSHBYTES_2 0x4e73
const P2AScript* = @[0x51'u8, 0x02, 0x4e, 0x73]

proc isP2A*(script: seq[byte]): bool =
  ## OP_1 <0x4e73> (witness v1 with 2-byte program "Ns")
  ## Pay-to-Anchor output for fee bumping via CPFP
  script == P2AScript

proc isP2AFromProgram*(version: int, program: seq[byte]): bool =
  ## Check if witness program represents a P2A output
  version == 1 and
    program.len == 2 and
    program[0] == 0x4e and
    program[1] == 0x73

proc isWitnessProgram*(script: seq[byte]): (bool, int, seq[byte]) =
  ## Returns (isWitness, version, program)
  if script.len < 4 or script.len > 42:
    return (false, 0, @[])

  # Version opcode: OP_0 = 0, OP_1..OP_16 = 1..16
  let versionOp = script[0]
  var version: int
  if versionOp == OP_0:
    version = 0
  elif versionOp >= OP_1 and versionOp <= OP_16:
    version = int(versionOp - OP_1 + 1)
  else:
    return (false, 0, @[])

  # Push length
  let pushLen = int(script[1])
  if pushLen < 2 or pushLen > 40:
    return (false, 0, @[])

  # Check script is exactly version + push + program
  if script.len != 2 + pushLen:
    return (false, 0, @[])

  return (true, version, script[2 .. script.len - 1])

proc isPushOnly*(script: seq[byte]): bool =
  ## Check if script contains only push operations
  var pc = 0
  while pc < script.len:
    let opcode = script[pc]
    if opcode > OP_16:
      return false

    if opcode >= 0x01 and opcode <= 0x4b:
      pc += 1 + int(opcode)
    elif opcode == OP_PUSHDATA1:
      if pc + 1 >= script.len:
        return false
      pc += 2 + int(script[pc + 1])
    elif opcode == OP_PUSHDATA2:
      if pc + 2 >= script.len:
        return false
      let len = int(script[pc + 1]) or (int(script[pc + 2]) shl 8)
      pc += 3 + len
    elif opcode == OP_PUSHDATA4:
      if pc + 4 >= script.len:
        return false
      let len = int(script[pc + 1]) or (int(script[pc + 2]) shl 8) or
                (int(script[pc + 3]) shl 16) or (int(script[pc + 4]) shl 24)
      pc += 5 + len
    else:
      pc += 1

  true

# Signature checking context
type
  SigCheckContext* = object
    ## `tx` borrows the spending transaction instead of owning a copy (Core's
    ## checker holds `const CTransaction* txTo`). Under ARC a {.cursor.} field
    ## is a non-owning alias: building a context neither copies the tx nor
    ## destroys it. Every verifier builds its context from its own `tx`
    ## parameter, so the tx outlives the context. A copy here cost O(tx size)
    ## per input, O(inputs x tx size) to verify one tx. Code that builds a
    ## context itself must keep the tx alive while the context is used.
    tx* {.cursor.}: Transaction
    inputIndex*: int
    amount*: Satoshi
    scriptPubKey*: seq[byte]
    sigVersion*: SigVersion
    amounts*: seq[Satoshi]
    scriptPubKeys*: seq[seq[byte]]
    annex*: seq[byte]
    tapleafHash*: array[32, byte]
    codesepPos*: uint32
    txdata*: ptr PrecomputedTxData
      ## Per-tx sighash digests shared by every input (Core: the
      ## PrecomputedTransactionData a CScriptCheck points at). nil = none;
      ## for BIP-341 it is set only when `amounts` / `scriptPubKeys` are the
      ## full spent-output arrays it was built from.

# CheckMinimalPush: verify that a push opcode uses the minimal encoding
proc checkMinimalPush(data: seq[byte], opcode: uint8): bool =
  ## Returns true if the push is minimally encoded
  let dataLen = data.len
  if dataLen == 0:
    # Could have used OP_0
    return opcode == OP_0
  elif dataLen == 1 and data[0] >= 1 and data[0] <= 16:
    # Could have used OP_1 .. OP_16
    return opcode == OP_1 + (data[0] - 1)
  elif dataLen == 1 and data[0] == 0x81:
    # Could have used OP_1NEGATE
    return opcode == OP_1NEGATE
  elif dataLen <= 75:
    # Could have used a direct push (opcode == dataLen)
    return opcode == uint8(dataLen)
  elif dataLen <= 255:
    # Must use OP_PUSHDATA1
    return opcode == OP_PUSHDATA1
  elif dataLen <= 65535:
    # Must use OP_PUSHDATA2
    return opcode == OP_PUSHDATA2
  else:
    true

proc isOpSuccess*(opcode: uint8): bool =
  ## BIP-342 OP_SUCCESSx detection. Mirrors Core's `IsOpSuccess`
  ## (script/script.cpp:364): opcodes 80, 98, 126-129, 131-134,
  ## 137-138, 141-142, 149-153, 187-254 unconditionally make the
  ## tapscript succeed (and disable element-size + opcount limits).
  ## A future soft fork may repurpose any of these to a new opcode;
  ## any node that does NOT honor OP_SUCCESS will split off the
  ## chain when the fork activates.
  opcode == 80'u8 or opcode == 98'u8 or
    (opcode >= 126'u8 and opcode <= 129'u8) or
    (opcode >= 131'u8 and opcode <= 134'u8) or
    (opcode >= 137'u8 and opcode <= 138'u8) or
    (opcode >= 141'u8 and opcode <= 142'u8) or
    (opcode >= 149'u8 and opcode <= 153'u8) or
    (opcode >= 187'u8 and opcode <= 254'u8)

proc tapscriptOpSuccessPrePass*(script: openArray[byte]): ScriptError =
  ## Walk a tapscript end-to-end (skipping push-data payloads) and
  ## return seOk on first OP_SUCCESSx encountered (Core
  ## ExecuteWitnessScript at interpreter.cpp:1837-1852). Returns
  ## seInvalidStack on a malformed push-data, seUnknownOpcode if no
  ## OP_SUCCESSx is found in the script (caller should fall through
  ## to normal eval).
  var pc = 0
  let scriptLen = script.len
  while pc < scriptLen:
    let opcode = script[pc]
    pc += 1
    if isOpSuccess(opcode):
      return seOk
    # Skip push-data payloads (and validate length, matching Core's
    # GetOp; a malformed push terminates the pre-pass with BAD_OPCODE).
    if opcode >= 0x01'u8 and opcode <= 0x4b'u8:
      let pushLen = int(opcode)
      if pc + pushLen > scriptLen:
        return seInvalidStack
      pc += pushLen
    elif opcode == OP_PUSHDATA1:
      if pc >= scriptLen: return seInvalidStack
      let pushLen = int(script[pc])
      pc += 1
      if pc + pushLen > scriptLen: return seInvalidStack
      pc += pushLen
    elif opcode == OP_PUSHDATA2:
      if pc + 2 > scriptLen: return seInvalidStack
      let pushLen = int(script[pc]) or (int(script[pc + 1]) shl 8)
      pc += 2
      if pc + pushLen > scriptLen: return seInvalidStack
      pc += pushLen
    elif opcode == OP_PUSHDATA4:
      if pc + 4 > scriptLen: return seInvalidStack
      let pushLen = int(script[pc]) or (int(script[pc + 1]) shl 8) or
                    (int(script[pc + 2]) shl 16) or (int(script[pc + 3]) shl 24)
      pc += 4
      if pc + pushLen > scriptLen: return seInvalidStack
      pc += pushLen
  # No OP_SUCCESSx found; sentinel value telling caller to proceed
  # with normal eval. (We return seUnknownOpcode here as a convenient
  # "did not short-circuit" signal — `eval` interprets it that way.)
  seUnknownOpcode

# Core evaluation function
proc eval*(interp: var ScriptInterpreter, script: openArray[byte],
           ctx: SigCheckContext): ScriptError =
  ## Execute script and return error code

  # BIP 342: tapscript removes the 10,000-byte script size limit
  if ctx.sigVersion != sigTapscript and script.len > MaxScriptSize:
    return seScriptSize

  var pc = 0
  let scriptLen = script.len
  # BIP-341: opcode counter (0-based index of each opcode in the script).
  # Mirrors Core's `opcode_pos` (interpreter.cpp:433, incremented at the top
  # of the for-loop).  Used by the OP_CODESEPARATOR handler to record the
  # position committed to the tapscript sigmsg (Core interpreter.cpp:1055,1565).
  # Every opcode — including push-data ops — increments this counter exactly
  # once, matching `++opcode_pos` in Core.
  var opcodePos: uint32 = 0

  # BIP-341/342: reset the tapscript codeseparator position to the "no
  # codesep" sentinel at the start of every script evaluation, mirroring
  # Core's `execdata.m_codeseparator_pos = 0xFFFFFFFF` at the top of each
  # EvalScript (interpreter.cpp:433-434). The OP_CODESEPARATOR handler below
  # overwrites it with the executed opcode index; the tapscript CHECKSIG/
  # CHECKSIGADD sigmsg then commits that live value. This field is
  # tapscript-only (legacy / SegWit-v0 use codesepByteOffset, untouched here).
  interp.codesepPos = 0xFFFFFFFF'u32

  while pc < scriptLen:
    let opcode = script[pc]
    pc += 1
    # Capture the position of this opcode BEFORE we might `continue`.
    let currentOpcodePos = opcodePos
    opcodePos += 1

    # Count non-push opcodes (BIP 342: tapscript replaces this with sigops budget)
    if ctx.sigVersion != sigTapscript and opcode.countsTowardOpLimit:
      interp.opCount += 1
      if interp.opCount > MaxOpsPerScript:
        return seOpCount

    # Check for disabled opcodes (always fail, even in non-executing branch)
    if opcode.isDisabled:
      return seDisabledOpcode

    # SCRIPT_VERIFY_CONST_SCRIPTCODE (Core interpreter.cpp:474-476): in
    # pre-segwit (BASE) script, OP_CODESEPARATOR is rejected even in an
    # unexecuted branch when the flag is set. Fires before the executing
    # dispatch below, exactly like Core (which checks before `if (fExec ...)`).
    if opcode == OP_CODESEPARATOR and ctx.sigVersion == sigBase and
       sfConstScriptCode in interp.flags:
      return seOpCodeSeparator

    let executing = interp.isExecuting()

    # Push data opcodes (1-75 bytes)
    if opcode >= 0x01 and opcode <= 0x4b:
      let pushLen = int(opcode)
      if pc + pushLen > scriptLen:
        return seInvalidStack
      # Push size check is unconditional (even in non-executed branches)
      if pushLen > MaxScriptElementSize:
        return sePushSize
      if executing:
        let pushData = script[pc ..< pc + pushLen].toSeq
        # MINIMALDATA: check that pushes use the smallest possible opcode
        if sfMinimalData in interp.flags:
          if not checkMinimalPush(pushData, opcode):
            return seMinimalData
        interp.push(pushData)
      pc += pushLen
      # Core (interpreter.cpp:1221-1223) runs the stack-size limit at the
      # bottom of the opcode loop after EVERY opcode, including data pushes.
      # Enforce it here before `continue` so a script of >1000 pushes is
      # rejected (SCRIPT_ERR_STACK_SIZE). Exactly 1000 stays valid.
      if interp.combinedStackSize() > MaxStackElements:
        return seStackSize
      continue

    elif opcode == OP_PUSHDATA1:
      if pc >= scriptLen:
        return seInvalidStack
      let pushLen = int(script[pc])
      pc += 1
      if pc + pushLen > scriptLen:
        return seInvalidStack
      # Push size check is unconditional (even in non-executed branches)
      if pushLen > MaxScriptElementSize:
        return sePushSize
      if executing:
        let pushData = script[pc ..< pc + pushLen].toSeq
        # Check minimal push encoding
        if sfMinimalData in interp.flags:
          if not checkMinimalPush(pushData, OP_PUSHDATA1):
            return seMinimalData
        interp.push(pushData)
      pc += pushLen
      # Core stack-size limit runs after every opcode, including pushes.
      if interp.combinedStackSize() > MaxStackElements:
        return seStackSize
      continue

    elif opcode == OP_PUSHDATA2:
      if pc + 2 > scriptLen:
        return seInvalidStack
      let pushLen = int(script[pc]) or (int(script[pc + 1]) shl 8)
      pc += 2
      if pc + pushLen > scriptLen:
        return seInvalidStack
      # Push size check is unconditional (even in non-executed branches)
      if pushLen > MaxScriptElementSize:
        return sePushSize
      if executing:
        let pushData = script[pc ..< pc + pushLen].toSeq
        if sfMinimalData in interp.flags:
          if not checkMinimalPush(pushData, OP_PUSHDATA2):
            return seMinimalData
        interp.push(pushData)
      pc += pushLen
      # Core stack-size limit runs after every opcode, including pushes.
      if interp.combinedStackSize() > MaxStackElements:
        return seStackSize
      continue

    elif opcode == OP_PUSHDATA4:
      if pc + 4 > scriptLen:
        return seInvalidStack
      let pushLen = int(script[pc]) or (int(script[pc + 1]) shl 8) or
                    (int(script[pc + 2]) shl 16) or (int(script[pc + 3]) shl 24)
      pc += 4
      if pc + pushLen > scriptLen:
        return seInvalidStack
      # Push size check is unconditional (even in non-executed branches)
      if pushLen > MaxScriptElementSize:
        return sePushSize
      if executing:
        let pushData = script[pc ..< pc + pushLen].toSeq
        if sfMinimalData in interp.flags:
          if not checkMinimalPush(pushData, OP_PUSHDATA4):
            return seMinimalData
        interp.push(pushData)
      pc += pushLen
      # Core stack-size limit runs after every opcode, including pushes.
      if interp.combinedStackSize() > MaxStackElements:
        return seStackSize
      continue

    # Non-executing branch: only process control flow
    if not executing:
      case opcode
      of OP_IF, OP_NOTIF:
        interp.condStack.pushBack(false)
      of OP_ELSE:
        if interp.condStack.empty:
          return seUnbalancedConditional
        interp.condStack.toggleTop()
      of OP_ENDIF:
        if interp.condStack.empty:
          return seUnbalancedConditional
        interp.condStack.popBack()
      of OP_RETURN:
        # OP_RETURN in non-executing branch does NOT terminate
        discard
      else:
        discard
      continue

    # Executing opcodes
    case opcode
    of OP_0:
      interp.push(@[])

    of OP_1NEGATE:
      interp.push(fromScriptNum(-1))

    of OP_1..OP_16:
      interp.push(@[byte(opcode - OP_1 + 1)])

    of OP_NOP:
      discard

    of OP_NOP1, OP_NOP4..OP_NOP10:
      # NOP for soft-fork upgrades
      if sfDiscourageUpgradableNops in interp.flags:
        return seDiscourageUpgradableNops

    of OP_IF, OP_NOTIF:
      if interp.stack.len < 1:
        return seInvalidStack
      var val = interp.pop()
      var condition = toBool(val)

      # Tapscript requires minimal IF/NOTIF inputs as a consensus rule.
      # The input argument must be exactly empty (false) or exactly @[0x01] (true).
      if ctx.sigVersion == sigTapscript:
        if val.len > 1 or (val.len == 1 and val[0] != 1):
          return seTapscriptMinimalIf

      # Under witness v0 rules it is only a policy rule, enabled through sfMinimalIf.
      # Same check: must be empty or exactly @[0x01].
      if ctx.sigVersion == sigWitnessV0 and sfMinimalIf in interp.flags:
        if val.len > 1 or (val.len == 1 and val[0] != 1):
          return seMinimalIf

      if opcode == OP_NOTIF:
        condition = not condition
      interp.condStack.pushBack(condition)

    of OP_ELSE:
      if interp.condStack.empty:
        return seUnbalancedConditional
      interp.condStack.toggleTop()

    of OP_ENDIF:
      if interp.condStack.empty:
        return seUnbalancedConditional
      interp.condStack.popBack()

    of OP_VERIFY:
      if interp.stack.len < 1:
        return seInvalidStack
      if not toBool(interp.pop()):
        return seVerify

    of OP_RETURN:
      return seOpReturn

    # Stack operations
    of OP_TOALTSTACK:
      if interp.stack.len < 1:
        return seInvalidStack
      interp.altStack.add(interp.pop())

    of OP_FROMALTSTACK:
      if interp.altStack.len < 1:
        return seInvalidStack
      interp.push(interp.altStack.pop())

    of OP_2DROP:
      if interp.stack.len < 2:
        return seInvalidStack
      discard interp.pop()
      discard interp.pop()

    of OP_2DUP:
      if interp.stack.len < 2:
        return seInvalidStack
      let a = interp.peekAt(1)
      let b = interp.peekAt(0)
      interp.push(a)
      interp.push(b)

    of OP_3DUP:
      if interp.stack.len < 3:
        return seInvalidStack
      let a = interp.peekAt(2)
      let b = interp.peekAt(1)
      let c = interp.peekAt(0)
      interp.push(a)
      interp.push(b)
      interp.push(c)

    of OP_2OVER:
      if interp.stack.len < 4:
        return seInvalidStack
      let a = interp.peekAt(3)
      let b = interp.peekAt(2)
      interp.push(a)
      interp.push(b)

    of OP_2ROT:
      if interp.stack.len < 6:
        return seInvalidStack
      let a = interp.stack[interp.stack.len - 6]
      let b = interp.stack[interp.stack.len - 5]
      interp.stack.delete(interp.stack.len - 6)
      interp.stack.delete(interp.stack.len - 5)
      interp.push(a)
      interp.push(b)

    of OP_2SWAP:
      if interp.stack.len < 4:
        return seInvalidStack
      swap(interp.stack[interp.stack.len - 4], interp.stack[interp.stack.len - 2])
      swap(interp.stack[interp.stack.len - 3], interp.stack[interp.stack.len - 1])

    of OP_IFDUP:
      if interp.stack.len < 1:
        return seInvalidStack
      if toBool(interp.peek()):
        interp.push(interp.peek())

    of OP_DEPTH:
      interp.push(fromScriptNum(int64(interp.stack.len)))

    of OP_DROP:
      if interp.stack.len < 1:
        return seInvalidStack
      discard interp.pop()

    of OP_DUP:
      if interp.stack.len < 1:
        return seInvalidStack
      interp.push(interp.peek())

    of OP_NIP:
      if interp.stack.len < 2:
        return seInvalidStack
      interp.stack.delete(interp.stack.len - 2)

    of OP_OVER:
      if interp.stack.len < 2:
        return seInvalidStack
      interp.push(interp.peekAt(1))

    of OP_PICK:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok or n < 0:
        return seInvalidStack
      if int(n) >= interp.stack.len:
        return seInvalidStack
      interp.push(interp.peekAt(int(n)))

    of OP_ROLL:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok or n < 0:
        return seInvalidStack
      if int(n) >= interp.stack.len:
        return seInvalidStack
      let idx = interp.stack.len - 1 - int(n)
      let val = interp.stack[idx]
      interp.stack.delete(idx)
      interp.push(val)

    of OP_ROT:
      if interp.stack.len < 3:
        return seInvalidStack
      let c = interp.pop()
      let b = interp.pop()
      let a = interp.pop()
      interp.push(b)
      interp.push(c)
      interp.push(a)

    of OP_SWAP:
      if interp.stack.len < 2:
        return seInvalidStack
      swap(interp.stack[interp.stack.len - 1], interp.stack[interp.stack.len - 2])

    of OP_TUCK:
      if interp.stack.len < 2:
        return seInvalidStack
      let top = interp.peek()
      interp.stack.insert(top, interp.stack.len - 2)

    of OP_SIZE:
      if interp.stack.len < 1:
        return seInvalidStack
      interp.push(fromScriptNum(int64(interp.peek().len)))

    # Bitwise logic
    of OP_EQUAL:
      if interp.stack.len < 2:
        return seInvalidStack
      let a = interp.pop()
      let b = interp.pop()
      if a == b:
        interp.push(@[1'u8])
      else:
        interp.push(@[])

    of OP_EQUALVERIFY:
      if interp.stack.len < 2:
        return seInvalidStack
      let a = interp.pop()
      let b = interp.pop()
      if a != b:
        return seEqualVerify

    # Arithmetic
    of OP_1ADD:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok:
        return seInvalidStack
      interp.push(fromScriptNum(n + 1))

    of OP_1SUB:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok:
        return seInvalidStack
      interp.push(fromScriptNum(n - 1))

    of OP_NEGATE:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok:
        return seInvalidStack
      interp.push(fromScriptNum(-n))

    of OP_ABS:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok:
        return seInvalidStack
      interp.push(fromScriptNum(if n < 0: -n else: n))

    of OP_NOT:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok:
        return seInvalidStack
      interp.push(fromScriptNum(if n == 0: 1 else: 0))

    of OP_0NOTEQUAL:
      if interp.stack.len < 1:
        return seInvalidStack
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not ok:
        return seInvalidStack
      interp.push(fromScriptNum(if n != 0: 1 else: 0))

    of OP_ADD:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(a + b))

    of OP_SUB:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(a - b))

    of OP_BOOLAND:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a != 0 and b != 0: 1 else: 0))

    of OP_BOOLOR:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a != 0 or b != 0: 1 else: 0))

    of OP_NUMEQUAL:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a == b: 1 else: 0))

    of OP_NUMEQUALVERIFY:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      if a != b:
        return seNumEqualVerify

    of OP_NUMNOTEQUAL:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a != b: 1 else: 0))

    of OP_LESSTHAN:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a < b: 1 else: 0))

    of OP_GREATERTHAN:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a > b: 1 else: 0))

    of OP_LESSTHANOREQUAL:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a <= b: 1 else: 0))

    of OP_GREATERTHANOREQUAL:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a >= b: 1 else: 0))

    of OP_MIN:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a < b: a else: b))

    of OP_MAX:
      if interp.stack.len < 2:
        return seInvalidStack
      let (b, okB) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (a, okA) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okA or not okB:
        return seInvalidStack
      interp.push(fromScriptNum(if a > b: a else: b))

    of OP_WITHIN:
      if interp.stack.len < 3:
        return seInvalidStack
      let (max, okMax) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (min, okMin) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let (x, okX) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okMax or not okMin or not okX:
        return seInvalidStack
      interp.push(fromScriptNum(if x >= min and x < max: 1 else: 0))

    # Crypto operations
    of OP_RIPEMD160:
      if interp.stack.len < 1:
        return seInvalidStack
      let data = interp.pop()
      let hashed = ripemd160(data)
      interp.push(@hashed)

    of OP_SHA1:
      if interp.stack.len < 1:
        return seInvalidStack
      let data = interp.pop()
      var sha1ctx: sha1
      sha1ctx.init()
      sha1ctx.update(data)
      let hashed = sha1ctx.finish().data
      interp.push(@hashed)

    of OP_SHA256:
      if interp.stack.len < 1:
        return seInvalidStack
      let data = interp.pop()
      let hashed = sha256(data)
      interp.push(@hashed)

    of OP_HASH160:
      if interp.stack.len < 1:
        return seInvalidStack
      let data = interp.pop()
      let hashed = hash160(data)
      interp.push(@hashed)

    of OP_HASH256:
      if interp.stack.len < 1:
        return seInvalidStack
      let data = interp.pop()
      let hashed = doubleSha256(data)
      interp.push(@hashed)

    of OP_CODESEPARATOR:
      # BIP-341: record the OPCODE INDEX, not the byte position.
      # Core stores `opcode_pos` (interpreter.cpp:1055), the 0-based counter
      # of opcodes processed so far, committed to the tapscript sigmsg at
      # interpreter.cpp:1565.  The old `uint32(pc)` was the byte position
      # AFTER the opcode byte (since pc was already incremented), which
      # diverges from Core whenever any pushdata opcode precedes the
      # OP_CODESEPARATOR (pushdata byte size > 1, so byte pos > opcode idx).
      interp.codesepPos = currentOpcodePos
      # Legacy / SegWit-v0 sighash: Core sets `pbegincodehash = pc`
      # (interpreter.cpp:1054) — the BYTE position just AFTER the
      # OP_CODESEPARATOR opcode. `pc` has already been advanced past the
      # opcode byte above (pc += 1), so it is exactly that byte offset.
      interp.codesepByteOffset = uint32(pc)

    of OP_CHECKSIG, OP_CHECKSIGVERIFY:
      if interp.stack.len < 2:
        return seInvalidStack

      # Pop pubkey first (top of stack), then signature
      let pubkey = interp.pop()
      let sig = interp.pop()

      var success = false

      # BASE scriptCode + FindAndDelete, BEFORE the encoding checks and for
      # every sig, empty included (Core EvalChecksigPreTapscript,
      # interpreter.cpp:326-333). scriptCode = CScript(pbegincodehash, pend):
      # the subscript from the BYTE position just after the last executed
      # OP_CODESEPARATOR (codesepByteOffset, not the opcode index in
      # codesepPos). FindAndDelete deletes `CScript() << vchSig`, which for an
      # empty sig is OP_0. If it removed anything and CONST_SCRIPTCODE is set
      # (policy only; never a block flag), that is SIG_FINDANDDELETE, and it
      # wins over a bad sig or pubkey encoding. Without the flag the stripped
      # scriptCode only feeds the legacy sighash below, exactly as before.
      var baseScriptCode: seq[byte]
      if ctx.sigVersion == sigBase:
        if interp.codesepByteOffset != 0xFFFFFFFF'u32 and int(interp.codesepByteOffset) <= script.len:
          baseScriptCode = script[int(interp.codesepByteOffset) ..< script.len]
        else:
          baseScriptCode = @script
        let scriptCodeBefore = baseScriptCode
        baseScriptCode = findAndDelete(baseScriptCode, sig)
        if baseScriptCode != scriptCodeBefore and sfConstScriptCode in interp.flags:
          return seSigFindAndDelete

      # Encoding checks (DERSIG, STRICTENC, LOW_S) - done before verification,
      # even if pubkey is empty (Bitcoin Core checks sig encoding regardless)
      if ctx.sigVersion == sigBase or ctx.sigVersion == sigWitnessV0:
        let sigErr = checkSignatureEncoding(sig, interp.flags)
        if sigErr != seOk:
          return sigErr
        let pkErr = checkPubKeyEncoding(pubkey, interp.flags, ctx.sigVersion)
        if pkErr != seOk:
          return pkErr

      # BIP-342 validation-weight budget: in tapscript, decrement by 50
      # BEFORE pubkey inspection, gated on sig.len > 0. Mirrors Core's
      # `success = !sig.empty()` check at interpreter.cpp:357-366.
      # Per Core's comment, "Passing with an upgradable public key
      # version is also counted", so the deduction fires before the
      # 32-byte vs unknown branching below.
      if ctx.sigVersion == sigTapscript and sig.len > 0:
        let budgetErr = consumeValidationWeight(interp)
        if budgetErr != seOk:
          return budgetErr

      # BIP342: In tapscript, OP_CHECKSIG with empty pubkey (0 bytes) is an error
      if ctx.sigVersion == sigTapscript and pubkey.len == 0:
        return seTapscriptEmptyPubkey

      # BIP-342 / Core EvalChecksigTapscript (interpreter.cpp:367-385):
      # the DISCOURAGE_UPGRADABLE_PUBKEYTYPE check fires on any non-empty,
      # non-32-byte pubkey REGARDLESS of whether the sig is empty —
      # the unknown-type branch is reached before the Schnorr check.
      if ctx.sigVersion == sigTapscript and
         pubkey.len != 0 and pubkey.len != 32 and
         sfDiscourageUpgradablePubkeyType in interp.flags:
        return seDiscourageUpgradablePubkeyType

      if sig.len > 0 and pubkey.len > 0:
        case ctx.sigVersion
        of sigBase:
          # Legacy signature check
          if sig.len >= 1:
            let hashType = uint32(sig[sig.len - 1])
            let sigWithoutHashType = sig[0 ..< sig.len - 1]

            # baseScriptCode: the subscript after the last executed
            # OP_CODESEPARATOR with this sig FindAndDelete'd, built above
            # before the encoding checks.
            let sighash = computeSighashLegacy(ctx.tx, ctx.inputIndex, baseScriptCode, hashType)
            # W160 BUG-11 fix: per-sig cache keyed on (sighash, pubkey, sig) —
            # mirrors Core's ComputeEntryECDSA in sigcache.cpp:39-50. Two
            # different (sig, pubkey) tuples that happen to share an input no
            # longer short-circuit each other.
            if globalSigCache.lookup(sighash, pubkey, sigWithoutHashType):
              success = true
            else:
              success = verifyDerLax(pubkey, sighash, sigWithoutHashType)
              if success:
                globalSigCache.insert(sighash, pubkey, sigWithoutHashType)

        of sigWitnessV0:
          # SegWit v0 signature check (BIP143)
          if sig.len >= 1:
            let hashType = uint32(sig[sig.len - 1])
            let sigWithoutHashType = sig[0 ..< sig.len - 1]

            # For P2WPKH, scriptCode is OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
            # For P2WSH, scriptCode is the witness script being executed (passed as `script`)
            var scriptCode: seq[byte]
            if ctx.scriptPubKey.isP2WPKH() or
               (ctx.scriptPubKey.isP2SH() and script.len == 25 and
                script[0] == OP_DUP and script[1] == OP_HASH160):
              # P2WPKH: reconstruct from pubkey
              let pubkeyHash = hash160(pubkey)
              scriptCode = @[OP_DUP, OP_HASH160, 0x14'u8]
              scriptCode.add(pubkeyHash)
              scriptCode.add([OP_EQUALVERIFY, OP_CHECKSIG])
            else:
              # P2WSH: scriptCode = the witnessScript being executed, sliced at
              # the BYTE position just after the last executed OP_CODESEPARATOR
              # (Core EvalChecksigPreTapscript scriptCode(pbegincodehash, pend),
              # interpreter.cpp:326 — same rule as BASE, but NO FindAndDelete).
              if interp.codesepByteOffset != 0xFFFFFFFF'u32 and int(interp.codesepByteOffset) <= script.len:
                scriptCode = script[int(interp.codesepByteOffset) ..< script.len]
              else:
                scriptCode = @script

            let sighash = computeSighashSegwitV0(ctx.tx, ctx.inputIndex, scriptCode, ctx.amount, hashType,
                                                  ctx.txdata)
            # W160 BUG-11 fix: per-sig cache; see legacy branch above.
            if globalSigCache.lookup(sighash, pubkey, sigWithoutHashType):
              success = true
            else:
              success = verifyDerLax(pubkey, sighash, sigWithoutHashType)
              if success:
                globalSigCache.insert(sighash, pubkey, sigWithoutHashType)

        of sigTaproot, sigTapscript:
          # BIP-342: unknown (non-32-byte, non-empty) pubkey types succeed
          # for forward soft-fork compat. The DISCOURAGE_UPGRADABLE_PUBKEYTYPE
          # gate already fired above (and short-circuited if set), so here
          # we leave `success = true` for the unknown-type path (mirrors
          # Core leaving `success = !sig.empty()` unchanged).
          if ctx.sigVersion == sigTapscript and pubkey.len != 0 and pubkey.len != 32:
            success = true
          # Taproot Schnorr signature check (BIP340).
          # In tapscript (sigTapscript), a non-empty sig on a 32-byte
          # pubkey that fails ANY of these gates is a HARD error per
          # Core's CheckSchnorrSignature (interpreter.cpp:1721-1741):
          #   * sig.size() != 64 && != 65   -> SCRIPT_ERR_SCHNORR_SIG_SIZE
          #   * explicit SIGHASH_DEFAULT byte in 65-byte sig
          #                                 -> SCRIPT_ERR_SCHNORR_SIG_HASHTYPE
          #   * hash_type byte out of {0x01,0x02,0x03,0x81,0x82,0x83}
          #                                 -> SCRIPT_ERR_SCHNORR_SIG_HASHTYPE
          #   * Schnorr verify returns false -> SCRIPT_ERR_SCHNORR_SIG
          # There is no NULLFAIL fall-through here; the failures are
          # hard errors regardless of the NULLFAIL flag (which is a
          # legacy/segwit-v0 concept; BIP-342 NULLFAIL is implied via
          # the hard-error path).
          elif pubkey.len == 32:
            # Hard-size-gate. Only reached with sig.len > 0 because the
            # outer `if sig.len > 0 and pubkey.len > 0` admitted us.
            if sig.len != 64 and sig.len != 65:
              if ctx.sigVersion == sigTapscript:
                return seSchnorrSigSize
              # sigTaproot inside EvalScript is dead code (key-path verify
              # happens in verifyWitnessProgram), but mirror Core's
              # CheckSchnorrSignature: non-{64,65} is always an error.
              return seSchnorrSigSize

            var hashType: uint8 = SIGHASH_DEFAULT
            var sigBytes: array[64, byte]

            if sig.len == 65:
              hashType = sig[64]
              # Explicit SIGHASH_DEFAULT byte is invalid (BIP-341): the
              # 64-byte form is the canonical encoding of SIGHASH_DEFAULT.
              if hashType == SIGHASH_DEFAULT:
                if ctx.sigVersion == sigTapscript:
                  return seSchnorrSigHashtype
                return seSchnorrSigHashtype
              # Validate hashType against the BIP-341 allowed set
              # {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}. Equivalent to
              # `hashType <= 0x03 or (0x81 <= hashType <= 0x83)`.
              if not (hashType <= 0x03'u8 or
                      (hashType >= 0x81'u8 and hashType <= 0x83'u8)):
                if ctx.sigVersion == sigTapscript:
                  return seSchnorrSigHashtype
                return seSchnorrSigHashtype

            for i in 0 ..< 64:
              sigBytes[i] = sig[i]

            var xonlyPk: array[32, byte]
            for i in 0 ..< 32:
              xonlyPk[i] = pubkey[i]

            let extFlag = if ctx.sigVersion == sigTapscript: 1'u8 else: 0'u8
            # BIP-342 sigmsg commits the position of the LAST executed
            # OP_CODESEPARATOR (Core: `ss << execdata.m_codeseparator_pos`,
            # interpreter.cpp:1564-1565). That live value is tracked in
            # interp.codesepPos (updated by the OP_CODESEPARATOR handler at
            # the top of this proc, reset to 0xFFFFFFFF per-eval), NOT in the
            # by-value ctx (which was constructed with the 0xFFFFFFFF sentinel
            # and never synced). Reading ctx here stuck codesep_pos at
            # 0xFFFFFFFF regardless of any executed OP_CODESEPARATOR.
            let sighash = computeSighashTaproot(
              ctx.tx, ctx.inputIndex, ctx.amounts, ctx.scriptPubKeys,
              hashType, extFlag, ctx.annex, ctx.tapleafHash, interp.codesepPos,
              ctx.txdata
            )
            # SIGHASH_SINGLE out-of-range output: computeSighashTaproot
            # returns the all-zero sentinel; treat as hard hashtype error
            # to match Core's `if (in_pos >= tx_to.vout.size()) return
            # false;` -> SCRIPT_ERR_SCHNORR_SIG_HASHTYPE.
            let baseType = (if hashType == 0x00: SIGHASH_ALL else: hashType) and 0x1f
            if baseType == SIGHASH_SINGLE and ctx.inputIndex >= ctx.tx.outputs.len:
              if ctx.sigVersion == sigTapscript:
                return seSchnorrSigHashtype

            # W160 BUG-11 fix: per-sig cache for Schnorr. Mirrors Core's
            # ComputeEntrySchnorr in sigcache.cpp:39-50. Closes the
            # tapscript-multisig short-circuit described in the W160 audit.
            if globalSigCache.lookup(sighash, xonlyPk, sigBytes):
              success = true
            else:
              success = verifySchnorr(xonlyPk, @sighash, sigBytes)
              if success:
                globalSigCache.insert(sighash, xonlyPk, sigBytes)
            # In tapscript, a non-empty Schnorr sig that fails verify is
            # a HARD error (Core: SCRIPT_ERR_SCHNORR_SIG). Skip NULLFAIL
            # fall-through entirely for tapscript Schnorr.
            if not success and ctx.sigVersion == sigTapscript:
              return seSchnorrSig

      # BIP146 NULLFAIL: if signature check failed and NULLFAIL flag is set,
      # the signature must be empty
      if not success and sfNullFail in interp.flags and sig.len > 0:
        return seNullFail

      if opcode == OP_CHECKSIGVERIFY:
        if not success:
          return seCheckSigVerify
      else:
        interp.push(if success: @[1'u8] else: @[])

    of OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY:
      # BIP342: OP_CHECKMULTISIG is disabled in tapscript
      if ctx.sigVersion == sigTapscript:
        return seTapscriptCheckmultisig

      # CHECKMULTISIG has the famous off-by-one bug
      if interp.stack.len < 1:
        return seInvalidStack

      let (nPubkeys, okN) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okN or nPubkeys < 0 or nPubkeys > MaxPubkeysPerMultisig:
        return sePubkeyCount

      interp.opCount += int(nPubkeys)
      if interp.opCount > MaxOpsPerScript:
        return seOpCount

      if interp.stack.len < int(nPubkeys):
        return seInvalidStack

      var pubkeys: seq[seq[byte]]
      for i in 0 ..< int(nPubkeys):
        pubkeys.add(interp.pop())

      if interp.stack.len < 1:
        return seInvalidStack

      let (nSigs, okS) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      if not okS or nSigs < 0 or nSigs > nPubkeys:
        return seSigCount

      if interp.stack.len < int(nSigs):
        return seInvalidStack

      var sigs: seq[seq[byte]]
      for i in 0 ..< int(nSigs):
        sigs.add(interp.pop())

      # Pop the dummy element (off-by-one bug in the original Bitcoin CHECKMULTISIG).
      # Note: NULLDUMMY check is deferred until AFTER the verify loop and NULLFAIL
      # check, matching Bitcoin Core's cleanup order (interpreter.cpp:1183-1203):
      # Core pops items during a cleanup pass that fires NULLFAIL per-sig first,
      # then checks NULLDUMMY on the dummy element last.
      if interp.stack.len < 1:
        return seInvalidStack
      let dummy = interp.pop()

      # CONST_SCRIPTCODE FindAndDelete reject (Core interpreter.cpp:1142-1150):
      # in pre-segwit (BASE) execution Core runs FindAndDelete for EVERY pushed
      # signature over the scriptCode BEFORE the verification loop, and if any
      # removal happened (found > 0) while CONST_SCRIPTCODE is set it is a hard
      # error. Done here as a standalone pass to match Core's ordering (fires
      # before encoding checks / verification).
      if ctx.sigVersion == sigBase and sfConstScriptCode in interp.flags:
        var fadScriptCode: seq[byte]
        if interp.codesepByteOffset != 0xFFFFFFFF'u32 and int(interp.codesepByteOffset) <= script.len:
          fadScriptCode = script[int(interp.codesepByteOffset) ..< script.len]
        else:
          fadScriptCode = @script
        for s in sigs:
          let before = fadScriptCode
          fadScriptCode = findAndDelete(fadScriptCode, s)
          if fadScriptCode != before:
            return seSigFindAndDelete

      # Verify signatures
      var success = true
      var iSig = 0
      var iPubkey = 0

      while iSig < int(nSigs) and success:
        let sig = sigs[iSig]
        let pubkey = pubkeys[iPubkey]

        # Encoding checks done per-pair (matching Bitcoin Core's loop behavior)
        if ctx.sigVersion == sigBase or ctx.sigVersion == sigWitnessV0:
          let sigErr = checkSignatureEncoding(sig, interp.flags)
          if sigErr != seOk:
            return sigErr
          let pkErr = checkPubKeyEncoding(pubkey, interp.flags, ctx.sigVersion)
          if pkErr != seOk:
            return pkErr

        var verified = false
        if sig.len > 0 and pubkey.len > 0:
          case ctx.sigVersion
          of sigBase:
            if sig.len >= 1:
              let hashType = uint32(sig[sig.len - 1])
              let sigWithoutHashType = sig[0 ..< sig.len - 1]
              # scriptCode = CScript(pbegincodehash, pend) sliced at the BYTE
              # offset after the last executed OP_CODESEPARATOR (not opcode idx).
              var scriptCode: seq[byte]
              if interp.codesepByteOffset != 0xFFFFFFFF'u32 and int(interp.codesepByteOffset) <= script.len:
                scriptCode = script[int(interp.codesepByteOffset) ..< script.len]
              else:
                scriptCode = @script
              # FindAndDelete all signatures (only for legacy)
              for s in sigs:
                scriptCode = findAndDelete(scriptCode, s)
              let sighash = computeSighashLegacy(ctx.tx, ctx.inputIndex, scriptCode, hashType)
              verified = verifyDerLax(pubkey, sighash, sigWithoutHashType)

          of sigWitnessV0:
            if sig.len >= 1:
              let hashType = uint32(sig[sig.len - 1])
              let sigWithoutHashType = sig[0 ..< sig.len - 1]
              # P2WSH scriptCode = the witnessScript sliced at the BYTE offset
              # after the last executed OP_CODESEPARATOR (Core
              # EvalChecksigPreTapscript scriptCode(pbegincodehash, pend);
              # WITNESS_V0 has NO FindAndDelete).
              var scriptCode: seq[byte]
              if interp.codesepByteOffset != 0xFFFFFFFF'u32 and int(interp.codesepByteOffset) <= script.len:
                scriptCode = script[int(interp.codesepByteOffset) ..< script.len]
              else:
                scriptCode = @script
              let sighash = computeSighashSegwitV0(ctx.tx, ctx.inputIndex, scriptCode, ctx.amount, hashType,
                                                  ctx.txdata)
              verified = verifyDerLax(pubkey, sighash, sigWithoutHashType)

          else:
            # Tapscript doesn't use CHECKMULTISIG
            discard

        if verified:
          iSig += 1
        iPubkey += 1

        # Not enough pubkeys left
        if int(nSigs) - iSig > int(nPubkeys) - iPubkey:
          success = false

      # BIP146 NULLFAIL: if multisig failed and NULLFAIL flag is set,
      # ALL signatures must be empty. Checked BEFORE NULLDUMMY to match Core's
      # cleanup-loop order (interpreter.cpp:1186 fires before line 1201).
      if not success and sfNullFail in interp.flags:
        for sigItem in sigs:
          if sigItem.len > 0:
            return seNullFail

      # BIP147 NULLDUMMY: dummy element must be empty. Checked AFTER NULLFAIL,
      # matching Core's interpreter.cpp:1201 (fires after the cleanup loop).
      if sfNullDummy in interp.flags and dummy.len > 0:
        return seNullDummy

      if opcode == OP_CHECKMULTISIGVERIFY:
        if not success:
          return seCheckMultisigVerify
      else:
        interp.push(if success: @[1'u8] else: @[])

    of OP_CHECKLOCKTIMEVERIFY:
      if sfCheckLockTimeVerify notin interp.flags:
        # Not enabled: a plain NOP2. Core (interpreter.cpp:524-527) does NOT
        # apply DISCOURAGE_UPGRADABLE_NOPS here.
        discard
      else:
        if interp.stack.len < 1:
          return seInvalidStack

        let (locktime, ok) = toScriptNum(interp.peek(), sfMinimalData in interp.flags, 5)
        # Decode failure (overflow or non-minimal) → stack error, matching Core
        # SCRIPT_ERR_SCRIPTNUM (caught exception in CheckLockTime, interpreter.cpp:1226).
        if not ok:
          return seInvalidStack
        # Negative locktime → SCRIPT_ERR_NEGATIVE_LOCKTIME (interpreter.cpp:551-552).
        if locktime < 0:
          return seNegativeLocktime

        # Check locktime type consistency
        let txLocktime = int64(ctx.tx.lockTime)
        let isBlockLocktime = locktime < 500_000_000
        let isTxBlockLocktime = txLocktime < 500_000_000

        if isBlockLocktime != isTxBlockLocktime:
          return seUnsatisfiedLocktime

        # Check locktime value
        if locktime > txLocktime:
          return seUnsatisfiedLocktime

        # Check sequence isn't disabled
        if ctx.tx.inputs[ctx.inputIndex].sequence == 0xFFFFFFFF'u32:
          return seUnsatisfiedLocktime

    of OP_CHECKSEQUENCEVERIFY:
      if sfCheckSequenceVerify notin interp.flags:
        # Not enabled: a plain NOP3. Core (interpreter.cpp:563-566) does NOT
        # apply DISCOURAGE_UPGRADABLE_NOPS here.
        discard
      else:
        if interp.stack.len < 1:
          return seInvalidStack

        let (sequence, ok) = toScriptNum(interp.peek(), sfMinimalData in interp.flags, 5)
        if not ok or sequence < 0:
          return seNegativeLocktime

        # If disable flag is set, skip checks
        if (uint32(sequence) and SEQUENCE_LOCKTIME_DISABLE_FLAG) != 0:
          discard
        else:
          # Check tx version. Core (interpreter.cpp:1790) compares
          # `txTo->version < 2` where version is uint32_t — an UNSIGNED
          # comparison. nimrod stores version as int32, so a high-bit-set
          # version (e.g. 0xFFFFFFFF) would be negative and spuriously fail a
          # signed `< 2`. Compare the raw bits as uint32 to match Core, so a
          # tx with version 0xFFFFFFFF (= 4294967295u, NOT < 2) satisfies the
          # BIP-68 version gate. (tx_valid case: "Valid CHECKSEQUENCEVERIFY
          # even with negative tx version number".)
          if cast[uint32](ctx.tx.version) < 2'u32:
            return seUnsatisfiedLocktime

          let txSequence = ctx.tx.inputs[ctx.inputIndex].sequence

          # Check sequence disable flag
          if (txSequence and SEQUENCE_LOCKTIME_DISABLE_FLAG) != 0:
            return seUnsatisfiedLocktime

          # Check type consistency
          let isTimeType = (uint32(sequence) and SEQUENCE_LOCKTIME_TYPE_FLAG) != 0
          let isTxTimeType = (txSequence and SEQUENCE_LOCKTIME_TYPE_FLAG) != 0

          if isTimeType != isTxTimeType:
            return seUnsatisfiedLocktime

          # Check value
          let maskedSeq = uint32(sequence) and SEQUENCE_LOCKTIME_MASK
          let maskedTxSeq = txSequence and SEQUENCE_LOCKTIME_MASK

          if maskedSeq > maskedTxSeq:
            return seUnsatisfiedLocktime

    of OP_CHECKSIGADD:
      # BIP342 tapscript opcode
      if ctx.sigVersion != sigTapscript:
        return seInvalidOpcode

      if interp.stack.len < 3:
        return seInvalidStack

      let pubkey = interp.pop()
      let (n, ok) = toScriptNum(interp.pop(), sfMinimalData in interp.flags)
      let sig = interp.pop()

      if not ok:
        return seInvalidStack

      # BIP-342 validation-weight budget: decrement by 50 BEFORE pubkey
      # inspection / Schnorr verify, gated on sig.len > 0. Same gate
      # used in CHECKSIG; see Core's interpreter.cpp:357-366.
      if sig.len > 0:
        let budgetErr = consumeValidationWeight(interp)
        if budgetErr != seOk:
          return budgetErr

      # Mirror Core's EvalChecksigTapscript (interpreter.cpp:347-385):
      #   success = !sig.empty()
      #   if pubkey.size() == 0:        SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY
      #   elif pubkey.size() == 32:     Schnorr verify (success stays
      #                                 unless verify fails)
      #   else (unknown future type):   SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE
      #                                 OR succeed with `success` unchanged.
      # The crucial bit for CHECKSIGADD parity is that an UNKNOWN pubkey
      # type with a non-empty sig still increments n by 1 (Core leaves
      # `success` as `!sig.empty() == true`); a real-32-byte-bad-sig must
      # stay 0; an empty-pubkey hard-errors.
      if pubkey.len == 0:
        return seTapscriptEmptyPubkey

      # BIP-342 / Core EvalChecksigTapscript (interpreter.cpp:367-385):
      # discourage-upgradable-pubkeytype fires on any non-empty,
      # non-32-byte pubkey regardless of sig contents.
      if pubkey.len != 32 and
         sfDiscourageUpgradablePubkeyType in interp.flags:
        return seDiscourageUpgradablePubkeyType

      var success = sig.len > 0
      if pubkey.len == 32:
        # Defined tapscript pubkey: verify Schnorr signature.
        # In tapscript, ANY failure on a non-empty signature with a
        # 32-byte pubkey is a HARD error per Core's
        # CheckSchnorrSignature (interpreter.cpp:1721-1741).
        if sig.len > 0:
          # SCRIPT_ERR_SCHNORR_SIG_SIZE (BIP-340).
          if sig.len != 64 and sig.len != 65:
            return seSchnorrSigSize

          var hashType: uint8 = SIGHASH_DEFAULT
          var sigBytes: array[64, byte]

          if sig.len == 65:
            hashType = sig[64]
            # BIP-341: explicit SIGHASH_DEFAULT byte in 65-byte sig is
            # invalid (the canonical encoding is the 64-byte form).
            if hashType == SIGHASH_DEFAULT:
              return seSchnorrSigHashtype
            # SIGHASH range gate: {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}.
            if not (hashType <= 0x03'u8 or
                    (hashType >= 0x81'u8 and hashType <= 0x83'u8)):
              return seSchnorrSigHashtype

          for i in 0 ..< 64:
            sigBytes[i] = sig[i]

          var xonlyPk: array[32, byte]
          for i in 0 ..< 32:
            xonlyPk[i] = pubkey[i]

          # BIP-342: commit the live executed OP_CODESEPARATOR position
          # (interp.codesepPos), not the never-synced ctx sentinel. See the
          # OP_CHECKSIG site above for the full rationale.
          let sighash = computeSighashTaproot(
            ctx.tx, ctx.inputIndex, ctx.amounts, ctx.scriptPubKeys,
            hashType, 1, ctx.annex, ctx.tapleafHash, interp.codesepPos,
            ctx.txdata
          )
          # SIGHASH_SINGLE out-of-range output: Core returns false from
          # SignatureHashSchnorr -> SCRIPT_ERR_SCHNORR_SIG_HASHTYPE.
          let baseType = (if hashType == 0x00: SIGHASH_ALL else: hashType) and 0x1f
          if baseType == SIGHASH_SINGLE and ctx.inputIndex >= ctx.tx.outputs.len:
            return seSchnorrSigHashtype

          # W160 BUG-11 fix: per-sig cache for OP_CHECKSIGADD's Schnorr verify.
          # See OP_CHECKSIG above for the rationale.
          if globalSigCache.lookup(sighash, xonlyPk, sigBytes):
            success = true
          else:
            success = verifySchnorr(xonlyPk, @sighash, sigBytes)
            if success:
              globalSigCache.insert(sighash, xonlyPk, sigBytes)
          if not success:
            return seSchnorrSig
        # else sig.empty() — success stays false from initialization
        #                   (n unchanged when pushed below).
      else:
        # Unknown pubkey type (future soft fork). Core: relay-level
        # reject under SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE;
        # otherwise leave `success = !sig.empty()`.
        if sfDiscourageUpgradablePubkeyType in interp.flags:
          return seDiscourageUpgradablePubkeyType
        # success stays as `sig.len > 0`.

      interp.push(fromScriptNum(if success: n + 1 else: n))

    of OP_VER, OP_RESERVED, OP_RESERVED1, OP_RESERVED2:
      return seInvalidOpcode

    else:
      return seUnknownOpcode

    # Check combined stack size
    if interp.combinedStackSize() > MaxStackElements:
      return seStackSize

  # Check for unbalanced conditionals
  if not interp.condStack.empty:
    return seUnbalancedConditional

  seOk

# High-level verification functions

# Forward declaration
proc verifyWitnessProgram*(
  witness: seq[seq[byte]],
  version: int,
  program: seq[byte],
  tx: Transaction,
  inputIndex: int,
  amount: Satoshi,
  flags: set[ScriptFlags],
  allAmounts: seq[Satoshi] = @[],
  allScriptPubKeys: seq[seq[byte]] = @[],
  isP2SH: bool = false,
  txdata: ptr PrecomputedTxData = nil
): bool

proc verifyScript*(
  scriptSig: seq[byte],
  scriptPubKey: seq[byte],
  tx: Transaction,
  inputIndex: int,
  amount: Satoshi = Satoshi(0),
  flags: set[ScriptFlags] = {},
  witness: seq[seq[byte]] = @[],
  allAmounts: seq[Satoshi] = @[],
  allScriptPubKeys: seq[seq[byte]] = @[],
  txdata: ptr PrecomputedTxData = nil
): bool =
  ## Verify a transaction input
  ## allAmounts/allScriptPubKeys: for BIP341 taproot sighash, ALL input amounts
  ## and prevout scriptPubKeys are needed. If empty, falls back to single amount.

  var interp = newInterpreter(flags)

  # Use provided full arrays, or fall back to single-element arrays
  let ctxAmounts = if allAmounts.len == tx.inputs.len: allAmounts
                   else: @[amount]
  let ctxScriptPubKeys = if allScriptPubKeys.len == tx.inputs.len: allScriptPubKeys
                         else: @[scriptPubKey]
  # The per-tx sighash data is only valid with the full spent-output arrays
  # it was built from; without them, every digest is built here as before.
  let td = if allAmounts.len == tx.inputs.len and
              allScriptPubKeys.len == tx.inputs.len: txdata
           else: nil

  # Create signature check context
  var ctx = SigCheckContext(
    tx: tx,
    inputIndex: inputIndex,
    amount: amount,
    scriptPubKey: scriptPubKey,
    sigVersion: sigBase,
    amounts: ctxAmounts,
    scriptPubKeys: ctxScriptPubKeys,
    codesepPos: 0xFFFFFFFF'u32,
    txdata: td
  )

  # SIG_PUSHONLY: scriptSig must be push-only when flag is set
  if sfSigPushOnly in flags:
    if not isPushOnly(scriptSig):
      return false

  # Execute scriptSig
  if scriptSig.len > 0:
    let err = interp.eval(scriptSig, ctx)
    if err != seOk:
      return false

  # Copy stack for P2SH
  let stackCopy = interp.stack

  # Clear altstack and opcount between scriptSig and scriptPubKey execution.
  # Core resets pbegincodehash to script.begin() at the start of each
  # EvalScript (it is a local), so an OP_CODESEPARATOR in the scriptSig must
  # NOT carry into the scriptPubKey's sighash subscript. Mirror the WithError
  # variant (which already resets these) so the consensus bool path matches.
  interp.altStack = @[]
  interp.opCount = 0
  interp.codesepPos = 0xFFFFFFFF'u32
  interp.codesepByteOffset = 0xFFFFFFFF'u32

  # Execute scriptPubKey
  let err = interp.eval(scriptPubKey, ctx)
  if err != seOk:
    return false

  if interp.stack.len == 0 or not toBool(interp.peek()):
    return false

  # Check for witness program
  let (isWitness, witnessVersion, witnessProgram) = isWitnessProgram(scriptPubKey)

  if sfWitness in flags and isWitness:
    if scriptSig.len > 0:
      # Native witness programs must have empty scriptSig
      return false

    return verifyWitnessProgram(
      witness, witnessVersion, witnessProgram, tx, inputIndex, amount, flags,
      ctxAmounts, ctxScriptPubKeys, txdata = td
    )

  # P2SH handling
  # BIP16: P2SH scriptSig must be push-only (unconditional consensus rule)
  # This is NOT gated by SCRIPT_VERIFY_SIGPUSHONLY - it's always enforced for P2SH
  if sfP2SH in flags and isP2SH(scriptPubKey):
    if not isPushOnly(scriptSig):
      return false  # seSigPushOnly

    if stackCopy.len == 0:
      return false

    # The serialized script is the last item pushed by scriptSig
    let serializedScript = stackCopy[stackCopy.len - 1]

    # Reset interpreter with P2SH stack (without the serialized script)
    interp = newInterpreter(flags)
    for i in 0 ..< stackCopy.len - 1:
      interp.push(stackCopy[i])

    ctx.sigVersion = sigBase
    let err = interp.eval(serializedScript, ctx)
    if err != seOk:
      return false

    if interp.stack.len == 0 or not toBool(interp.peek()):
      return false

    # Check for witness program in P2SH
    let (isP2shWitness, p2shVersion, p2shProgram) = isWitnessProgram(serializedScript)

    if sfWitness in flags and isP2shWitness:
      # Core interpreter.cpp:2082-2086: scriptSig must be BYTE-FOR-BYTE equal
      # to the minimal canonical single push of the redeemScript.  A push-only
      # scriptSig that uses a non-minimal encoding (e.g. OP_PUSHDATA1 for a
      # ≤75-byte redeemScript) evaluates identically on the stack but differs
      # as bytes, and Core hard-rejects it as WITNESS_MALLEATED_P2SH.
      # MINIMALDATA is a policy flag and is NOT set under ConnectBlock, so this
      # byte-exact comparison is the ONLY guard against scriptSig malleability.
      if scriptSig != encodePush(serializedScript):
        return false  # seWitnessMalleatedP2SH
      return verifyWitnessProgram(
        witness, p2shVersion, p2shProgram, tx, inputIndex, amount, flags,
        ctxAmounts, ctxScriptPubKeys, isP2SH = true, txdata = td
      )

  # BIP141: if WITNESS flag is set and the script is NOT a witness program,
  # the witness must be empty (Core interpreter.cpp:2115-2116,
  # SCRIPT_ERR_WITNESS_UNEXPECTED). Mirror the WithError variant so the
  # consensus bool path rejects witness data on a non-witness input.
  if sfWitness in flags:
    let (isWit, _, _) = isWitnessProgram(scriptPubKey)
    if not isWit and witness.len > 0:
      return false  # seWitnessUnexpected

  # Clean stack check
  if sfCleanStack in flags:
    if interp.stack.len != 1:
      return false

  true

# Forward declaration for verifyScriptWithError
proc verifyWitnessProgramWithError*(
  witness: seq[seq[byte]],
  version: int,
  program: seq[byte],
  tx: Transaction,
  inputIndex: int,
  amount: Satoshi,
  flags: set[ScriptFlags],
  allAmounts: seq[Satoshi] = @[],
  allScriptPubKeys: seq[seq[byte]] = @[],
  isP2SH: bool = false,
  txdata: ptr PrecomputedTxData = nil
): ScriptError

proc verifyScriptWithError*(
  scriptSig: seq[byte],
  scriptPubKey: seq[byte],
  tx: Transaction,
  inputIndex: int,
  amount: Satoshi = Satoshi(0),
  flags: set[ScriptFlags] = {},
  witness: seq[seq[byte]] = @[],
  allAmounts: seq[Satoshi] = @[],
  allScriptPubKeys: seq[seq[byte]] = @[],
  txdata: ptr PrecomputedTxData = nil
): ScriptError =
  ## Verify a transaction input, returning the specific error on failure

  var interp = newInterpreter(flags)

  # Use provided full arrays, or fall back to single-element arrays
  let ctxAmounts = if allAmounts.len == tx.inputs.len: allAmounts
                   else: @[amount]
  let ctxScriptPubKeys = if allScriptPubKeys.len == tx.inputs.len: allScriptPubKeys
                         else: @[scriptPubKey]
  # The per-tx sighash data is only valid with the full spent-output arrays
  # it was built from; without them, every digest is built here as before.
  let td = if allAmounts.len == tx.inputs.len and
              allScriptPubKeys.len == tx.inputs.len: txdata
           else: nil

  # Create signature check context
  var ctx = SigCheckContext(
    tx: tx,
    inputIndex: inputIndex,
    amount: amount,
    scriptPubKey: scriptPubKey,
    sigVersion: sigBase,
    amounts: ctxAmounts,
    scriptPubKeys: ctxScriptPubKeys,
    codesepPos: 0xFFFFFFFF'u32,
    txdata: td
  )

  # SIG_PUSHONLY: scriptSig must be push-only when flag is set
  if sfSigPushOnly in flags:
    if not isPushOnly(scriptSig):
      return seSigPushOnly

  # Execute scriptSig
  if scriptSig.len > 0:
    let err = interp.eval(scriptSig, ctx)
    if err != seOk:
      return err

  # Copy stack for P2SH
  let stackCopy = interp.stack

  # Clear altstack and opcount between scriptSig and scriptPubKey execution
  # (Bitcoin Core resets opcount per-script via separate EvalScript calls).
  # Core also resets pbegincodehash to script.begin() at the start of each
  # EvalScript (it is a local), so an OP_CODESEPARATOR in the scriptSig must
  # NOT carry into the scriptPubKey's sighash subscript.
  interp.altStack = @[]
  interp.opCount = 0
  interp.codesepPos = 0xFFFFFFFF'u32
  interp.codesepByteOffset = 0xFFFFFFFF'u32

  # Execute scriptPubKey
  let err = interp.eval(scriptPubKey, ctx)
  if err != seOk:
    return err

  if interp.stack.len == 0 or not toBool(interp.peek()):
    return seVerify

  # Check for witness program
  let (isWitness, witnessVersion, witnessProgram) = isWitnessProgram(scriptPubKey)

  if sfWitness in flags and isWitness:
    if scriptSig.len > 0:
      # Native witness programs must have empty scriptSig
      return seWitnessMalleated

    return verifyWitnessProgramWithError(
      witness, witnessVersion, witnessProgram, tx, inputIndex, amount, flags,
      ctxAmounts, ctxScriptPubKeys, txdata = td
    )

  # P2SH handling
  # BIP16: P2SH scriptSig must be push-only (unconditional consensus rule)
  # This is NOT gated by SCRIPT_VERIFY_SIGPUSHONLY - it's always enforced for P2SH
  if sfP2SH in flags and isP2SH(scriptPubKey):
    if not isPushOnly(scriptSig):
      return seSigPushOnly

    if stackCopy.len == 0:
      return seVerify

    # The serialized script is the last item pushed by scriptSig
    let serializedScript = stackCopy[stackCopy.len - 1]

    # Reset interpreter with P2SH stack (without the serialized script)
    interp = newInterpreter(flags)
    for i in 0 ..< stackCopy.len - 1:
      interp.push(stackCopy[i])

    ctx.sigVersion = sigBase
    let scriptErr = interp.eval(serializedScript, ctx)
    if scriptErr != seOk:
      return scriptErr

    if interp.stack.len == 0 or not toBool(interp.peek()):
      return seVerify

    # Check for witness program in P2SH
    let (isP2shWitness, p2shVersion, p2shProgram) = isWitnessProgram(serializedScript)

    if sfWitness in flags and isP2shWitness:
      # Core interpreter.cpp:2082-2086: scriptSig must be BYTE-FOR-BYTE equal
      # to the minimal canonical single push of the redeemScript.  A push-only
      # scriptSig that uses a non-minimal encoding (e.g. OP_PUSHDATA1 for a
      # ≤75-byte redeemScript) evaluates identically on the stack but differs
      # as bytes, and Core hard-rejects it as WITNESS_MALLEATED_P2SH.
      # MINIMALDATA is a policy flag and is NOT set under ConnectBlock, so this
      # byte-exact comparison is the ONLY guard against scriptSig malleability.
      if scriptSig != encodePush(serializedScript):
        return seWitnessMalleatedP2SH
      return verifyWitnessProgramWithError(
        witness, p2shVersion, p2shProgram, tx, inputIndex, amount, flags,
        ctxAmounts, ctxScriptPubKeys, isP2SH = true, txdata = td
      )

  # BIP141: if WITNESS flag is set and script is NOT a witness program,
  # the witness must be empty
  if sfWitness in flags:
    let (isWit, _, _) = isWitnessProgram(scriptPubKey)
    if not isWit and witness.len > 0:
      return seWitnessUnexpected

  # Clean stack check
  if sfCleanStack in flags:
    if interp.stack.len != 1:
      return seCleanStack

  seOk

proc verifyWitnessProgram*(
  witness: seq[seq[byte]],
  version: int,
  program: seq[byte],
  tx: Transaction,
  inputIndex: int,
  amount: Satoshi,
  flags: set[ScriptFlags],
  allAmounts: seq[Satoshi] = @[],
  allScriptPubKeys: seq[seq[byte]] = @[],
  isP2SH: bool = false,
  txdata: ptr PrecomputedTxData = nil
): bool =
  ## Verify a witness program
  ## allAmounts/allScriptPubKeys: for BIP341 taproot, ALL input prevout data
  ## isP2SH: true when the witness program came from a P2SH redeemScript; gates
  ## the Taproot verifier per Core interpreter.cpp:1947 (!is_p2sh)

  if version == 0:
    # SegWit v0
    if program.len == 20:
      # P2WPKH
      if witness.len != 2:
        return false

      # BIP-141 / Core ExecuteWitnessScript element-size gate
      # (interpreter.cpp:1858-1861): no initial witness item may exceed
      # MAX_SCRIPT_ELEMENT_SIZE (520). Applies to both v0 and tapscript.
      for item in witness:
        if item.len > MaxScriptElementSize:
          return false

      # Construct P2PKH script
      var scriptCode: seq[byte] = @[OP_DUP, OP_HASH160, 0x14'u8]
      scriptCode.add(program)
      scriptCode.add([OP_EQUALVERIFY, OP_CHECKSIG])

      var interp = newInterpreter(flags)
      # Push witness items onto stack (wire order is bottom-to-top)
      for item in witness:
        interp.push(item)

      var ctx = SigCheckContext(
        tx: tx,
        inputIndex: inputIndex,
        amount: amount,
        scriptPubKey: @[OP_0, 0x14'u8] & program,
        sigVersion: sigWitnessV0,
        amounts: @[amount],
        scriptPubKeys: @[@[OP_0, 0x14'u8] & program],
        codesepPos: 0xFFFFFFFF'u32,
        txdata: txdata
      )

      let err = interp.eval(scriptCode, ctx)
      if err != seOk:
        return false

      # Witness scripts implicitly require cleanstack: exactly one element on stack
      # This is NOT gated by the CLEANSTACK flag - it's always enforced for witness
      if interp.stack.len != 1:
        return false

      return castToBool(interp.peek())

    elif program.len == 32:
      # P2WSH
      if witness.len == 0:
        return false

      # Last witness item is the script
      let witnessScript = witness[witness.len - 1]

      # Verify script hash
      let computedHash = sha256(witnessScript)
      if program.len != 32:
        return false
      for i in 0 ..< 32:
        if computedHash[i] != program[i]:
          return false

      # BIP-141 / Core ExecuteWitnessScript element-size gate
      # (interpreter.cpp:1858-1861): after the witness script is popped,
      # every remaining initial stack item must be <= MAX_SCRIPT_ELEMENT_SIZE.
      for i in 0 ..< witness.len - 1:
        if witness[i].len > MaxScriptElementSize:
          return false

      var interp = newInterpreter(flags)
      # Push witness items (except script) onto stack
      # Wire order is bottom-to-top, so we push in order
      for i in 0 ..< witness.len - 1:
        interp.push(witness[i])

      var ctx = SigCheckContext(
        tx: tx,
        inputIndex: inputIndex,
        amount: amount,
        scriptPubKey: @[OP_0, 0x20'u8] & program,
        sigVersion: sigWitnessV0,
        amounts: @[amount],
        scriptPubKeys: @[@[OP_0, 0x20'u8] & program],
        codesepPos: 0xFFFFFFFF'u32,
        txdata: txdata
      )

      let err = interp.eval(witnessScript, ctx)
      if err != seOk:
        return false

      # Witness scripts implicitly require cleanstack: exactly one element on stack
      # This is NOT gated by the CLEANSTACK flag - it's always enforced for witness
      if interp.stack.len != 1:
        return false

      return castToBool(interp.peek())

    else:
      return false

  elif version == 1 and program.len == 32 and not isP2SH:
    # Taproot (SegWit v1). Core interpreter.cpp:1947-1949: BIP-341 applies to
    # a NATIVE 32-byte v1 program only, and succeeds at once when TAPROOT is
    # not active. A P2SH-wrapped v1+32, every other v1 size and a P2SH-wrapped
    # P2A all take the upgradable branch at the end (DISCOURAGE-gated).
    if sfTaproot notin flags:
      return true

    if witness.len == 0:
      return false

    # Check for annex
    var annex: seq[byte]
    var witnessStack = witness
    if witnessStack.len >= 2 and witnessStack[witnessStack.len - 1].len > 0 and
       witnessStack[witnessStack.len - 1][0] == 0x50:
      annex = witnessStack[witnessStack.len - 1]
      witnessStack = witnessStack[0 ..< witnessStack.len - 1]

    if witnessStack.len == 1:
      # Key path spend
      let sig = witnessStack[0]
      if sig.len != 64 and sig.len != 65:
        return false

      var hashType: uint8 = SIGHASH_DEFAULT
      var sigBytes: array[64, byte]

      if sig.len == 65:
        hashType = sig[64]
        if hashType == 0x00:
          return false  # Invalid explicit SIGHASH_DEFAULT
        # BIP-341 / Core SignatureHashSchnorr (interpreter.cpp:1516):
        # only {0x01, 0x02, 0x03, 0x81, 0x82, 0x83} are valid.
        if not (hashType <= 0x03'u8 or
                (hashType >= 0x81'u8 and hashType <= 0x83'u8)):
          return false

      for i in 0 ..< 64:
        sigBytes[i] = sig[i]

      # Get all input amounts and scriptPubKeys for taproot sighash
      # Use provided arrays if available, otherwise fall back to single-input
      var taprootAmounts: seq[Satoshi]
      var taprootScriptPubKeys: seq[seq[byte]]
      var taprootTxdata: ptr PrecomputedTxData = nil
      if allAmounts.len == tx.inputs.len and allScriptPubKeys.len == tx.inputs.len:
        taprootAmounts = allAmounts
        taprootScriptPubKeys = allScriptPubKeys
        taprootTxdata = txdata
      else:
        # Fallback for single-input txs or when full data not available
        for i, inp in tx.inputs:
          if i == inputIndex:
            taprootAmounts.add(amount)
            taprootScriptPubKeys.add(@[OP_1, 0x20'u8] & program)
          else:
            taprootAmounts.add(Satoshi(0))
            taprootScriptPubKeys.add(@[])

      # BIP-341 / Core SignatureHashSchnorr (interpreter.cpp:1550):
      # SIGHASH_SINGLE with input_index out-of-range for outputs makes
      # the sighash computation fail. Reject before invoking Schnorr.
      let baseType = (if hashType == 0x00: SIGHASH_ALL else: hashType) and 0x1f
      if baseType == SIGHASH_SINGLE and inputIndex >= tx.outputs.len:
        return false

      let sighash = computeSighashTaproot(
        tx, inputIndex, taprootAmounts, taprootScriptPubKeys, hashType, 0, annex,
        txdata = taprootTxdata
      )

      var xonlyPk: array[32, byte]
      for i in 0 ..< 32:
        xonlyPk[i] = program[i]

      return verifySchnorr(xonlyPk, @sighash, sigBytes)

    else:
      # Script path spend
      if witnessStack.len < 2:
        return false

      let controlBlock = witnessStack[witnessStack.len - 1]
      let tapscript = witnessStack[witnessStack.len - 2]

      # BIP-341: control block size must be in
      # [TAPROOT_CONTROL_BASE_SIZE, TAPROOT_CONTROL_MAX_SIZE]
      # = [33, 33 + 32*128] = [33, 4129] and divisible after the base.
      # Reference: bitcoin-core/src/script/interpreter.cpp:1970.
      if controlBlock.len < 33 or controlBlock.len > 4129 or
         (controlBlock.len - 33) mod 32 != 0:
        return false

      # Extract leaf version (mask with 0xFE to strip parity bit).
      # Core: `control[0] & TAPROOT_LEAF_MASK` at interpreter.cpp:1973.
      let leafVersion = controlBlock[0] and 0xFE

      # Compute leaf hash BEFORE the leaf-version branch — Core does this
      # before checking the leaf version (interpreter.cpp:1973) so
      # the commitment is verified even for unknown leaf versions, and
      # only AFTER the commitment passes do we check for the tapscript
      # leaf version (0xC0).
      var leafData: seq[byte]
      leafData.add(leafVersion)
      var w = BinaryWriter()
      w.writeVarBytes(tapscript)
      leafData.add(w.data)
      let tapleafHash = taggedHash("TapLeaf", leafData)

      # Verify merkle proof and compute taproot output key
      var k = tapleafHash
      let pathLen = (controlBlock.len - 33) div 32

      for i in 0 ..< pathLen:
        var sibling: array[32, byte]
        for j in 0 ..< 32:
          sibling[j] = controlBlock[33 + i * 32 + j]

        var combined: seq[byte]
        # Lexicographic ordering
        var kLess = false
        for j in 0 ..< 32:
          if k[j] < sibling[j]:
            kLess = true
            break
          elif k[j] > sibling[j]:
            break
        if kLess:
          combined.add(k)
          combined.add(sibling)
        else:
          combined.add(sibling)
          combined.add(k)

        k = taggedHash("TapBranch", combined)

      # Extract internal pubkey from control block
      var internalPk: array[32, byte]
      for i in 0 ..< 32:
        internalPk[i] = controlBlock[1 + i]

      # Compute taptweak
      var tweakData: seq[byte]
      tweakData.add(internalPk)
      tweakData.add(k)
      let taptweak = taggedHash("TapTweak", tweakData)

      # BIP-341 §"Script validation rules" step 5: verify that the
      # taproot output commitment matches, i.e.
      #   Q == lift_x(P) + int(t)*G
      # where P is the internal pubkey from the control block, t is the
      # taptweak just computed, and Q is the 32-byte witness program.
      # The control-block parity bit (bit 0 of byte 0) must equal the
      # parity of the tweaked output key.
      # Reference: bitcoin-core/src/script/interpreter.cpp:1980-1990
      # (`VerifyTaprootCommitment`).
      let parity = int(controlBlock[0] and 0x01'u8)
      let (computedQ, computedParity) =
        try:
          tweakXonlyPubkey(internalPk, taptweak)
        except Secp256k1Error:
          return false
      if computedParity != parity:
        return false
      for i in 0 ..< 32:
        if computedQ[i] != program[i]:
          return false

      # Currently only leaf version 0xC0 (tapscript) is defined.
      # Core interpreter.cpp:1978-1988: if the leaf is NOT tapscript and
      # SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION is set, reject;
      # otherwise the script is anyone-can-spend (for future soft-forks).
      if leafVersion != 0xC0:
        if sfDiscourageUpgradableTaprootVersion in flags:
          return false
        return true

      # BIP-342 OP_SUCCESSx pre-pass (Core ExecuteWitnessScript at
      # script/interpreter.cpp:1837-1852). If the tapscript contains
      # ANY OP_SUCCESSx opcode, the script unconditionally succeeds —
      # bypassing stack-element-size limits, disabled-opcode checks,
      # AND the cleanstack check. Must run BEFORE normal eval and
      # before pushing witness args, so cleanstack is naturally
      # bypassed (we just return true).
      let preSuccess = tapscriptOpSuccessPrePass(tapscript)
      if preSuccess == seOk:
        # SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS (Core interpreter.cpp:1847-1849):
        # policy flag that rejects scripts containing OP_SUCCESSx at relay/IBD.
        # Consensus-wise such scripts still succeed, but a policy node refuses
        # to forward them so users don't accidentally lock funds behind an
        # opcode that may be repurposed by a future soft fork.
        if sfDiscourageOpSuccess in flags:
          return false
        return true
      if preSuccess == seInvalidStack:
        return false

      # BIP-342 / Core ExecuteWitnessScript element-size + stack-size gates
      # (interpreter.cpp:1854-1861). Run AFTER the OP_SUCCESS pre-pass
      # so OP_SUCCESSx still wins, and BEFORE pushing args so any oversized
      # initial witness item is rejected before tapscript opcodes execute.
      # `stack` for these checks is the witness stack MINUS the control
      # block and the leaf script (the args that we are about to push).
      let argCount = witnessStack.len - 2
      if argCount > MaxStackSize:
        return false
      for i in 0 ..< argCount:
        if witnessStack[i].len > MaxScriptElementSize:
          return false

      # Execute tapscript
      var interp = newInterpreter(flags)
      # Push witness items (except control block and script) onto stack
      for i in 0 ..< argCount:
        interp.push(witnessStack[i])

      # BIP-342 validation-weight budget (interpreter.cpp:1981):
      #   m_validation_weight_left = GetSerializeSize(witness.stack)
      #                              + VALIDATION_WEIGHT_OFFSET (50)
      # `witness` here is the ORIGINAL pre-pop witness stack (annex
      # INCLUDED, control block + script INCLUDED, args INCLUDED), which
      # is what Core passes to ::GetSerializeSize(witness.stack).
      interp.validationWeightLeft = int64(serializedWitnessStackSize(witness)) + 50'i64
      interp.validationWeightInit = true

      # Get all input amounts and scriptPubKeys for taproot sighash
      var tapAmounts: seq[Satoshi]
      var tapScriptPubKeys: seq[seq[byte]]
      var tapTxdata: ptr PrecomputedTxData = nil
      if allAmounts.len == tx.inputs.len and allScriptPubKeys.len == tx.inputs.len:
        tapAmounts = allAmounts
        tapScriptPubKeys = allScriptPubKeys
        tapTxdata = txdata
      else:
        for i, inp in tx.inputs:
          if i == inputIndex:
            tapAmounts.add(amount)
            tapScriptPubKeys.add(@[OP_1, 0x20'u8] & program)
          else:
            tapAmounts.add(Satoshi(0))
            tapScriptPubKeys.add(@[])

      var ctx = SigCheckContext(
        tx: tx,
        inputIndex: inputIndex,
        amount: amount,
        scriptPubKey: @[OP_1, 0x20'u8] & program,
        sigVersion: sigTapscript,
        amounts: tapAmounts,
        scriptPubKeys: tapScriptPubKeys,
        annex: annex,
        tapleafHash: tapleafHash,
        codesepPos: 0xFFFFFFFF'u32,
        txdata: tapTxdata
      )

      let err = interp.eval(tapscript, ctx)
      if err != seOk:
        return false

      # Witness scripts implicitly require cleanstack: exactly one element on stack
      # This is NOT gated by the CLEANSTACK flag - it's always enforced for witness
      if interp.stack.len != 1:
        return false

      return castToBool(interp.peek())

  elif not isP2SH and isP2AFromProgram(version, program):
    # BIP-444 Pay-to-Anchor: a NATIVE OP_1 <0x4e73> always succeeds, even
    # under DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM (Core interpreter.cpp:1990).
    return true

  else:
    # Unknown witness version (incl. v1 + non-32 non-P2A, P2SH-wrapped v1
    # programs including P2SH-P2A, and v2-v16): anyone-can-spend per BIP-141
    # forward soft-fork compatibility. Per Core script/interpreter.cpp:
    # 1992-1997, witness contents are NOT checked here.
    if sfDiscourageUpgradableWitnessProgram in flags:
      return false
    return true

proc verifyWitnessProgramWithError*(
  witness: seq[seq[byte]],
  version: int,
  program: seq[byte],
  tx: Transaction,
  inputIndex: int,
  amount: Satoshi,
  flags: set[ScriptFlags],
  allAmounts: seq[Satoshi] = @[],
  allScriptPubKeys: seq[seq[byte]] = @[],
  isP2SH: bool = false,
  txdata: ptr PrecomputedTxData = nil
): ScriptError =
  ## Verify a witness program, returning the specific error on failure
  ## isP2SH: true when the witness program came from a P2SH redeemScript; gates
  ## the Taproot verifier per Core interpreter.cpp:1947 (!is_p2sh)

  if version == 0:
    # SegWit v0
    if program.len == 20:
      # P2WPKH
      if witness.len != 2:
        return seWitnessProgramMismatch

      # Core ExecuteWitnessScript element-size gate (interpreter.cpp:1858).
      for item in witness:
        if item.len > MaxScriptElementSize:
          return sePushSize

      # Construct P2PKH script
      var scriptCode: seq[byte] = @[OP_DUP, OP_HASH160, 0x14'u8]
      scriptCode.add(program)
      scriptCode.add([OP_EQUALVERIFY, OP_CHECKSIG])

      var interp = newInterpreter(flags)
      for item in witness:
        interp.push(item)

      var ctx = SigCheckContext(
        tx: tx,
        inputIndex: inputIndex,
        amount: amount,
        scriptPubKey: @[OP_0, 0x14'u8] & program,
        sigVersion: sigWitnessV0,
        amounts: @[amount],
        scriptPubKeys: @[@[OP_0, 0x14'u8] & program],
        codesepPos: 0xFFFFFFFF'u32,
        txdata: txdata
      )

      let err = interp.eval(scriptCode, ctx)
      if err != seOk:
        return err

      # Witness cleanstack: must have exactly one element
      if interp.stack.len != 1:
        return seCleanStack

      if not castToBool(interp.peek()):
        return seVerify

      return seOk

    elif program.len == 32:
      # P2WSH
      if witness.len == 0:
        return seWitnessProgramMismatch

      let witnessScript = witness[witness.len - 1]
      let computedHash = sha256(witnessScript)
      for i in 0 ..< 32:
        if computedHash[i] != program[i]:
          return seWitnessProgramMismatch

      # Core ExecuteWitnessScript element-size gate (interpreter.cpp:1858).
      for i in 0 ..< witness.len - 1:
        if witness[i].len > MaxScriptElementSize:
          return sePushSize

      var interp = newInterpreter(flags)
      for i in 0 ..< witness.len - 1:
        interp.push(witness[i])

      var ctx = SigCheckContext(
        tx: tx,
        inputIndex: inputIndex,
        amount: amount,
        scriptPubKey: @[OP_0, 0x20'u8] & program,
        sigVersion: sigWitnessV0,
        amounts: @[amount],
        scriptPubKeys: @[@[OP_0, 0x20'u8] & program],
        codesepPos: 0xFFFFFFFF'u32,
        txdata: txdata
      )

      let err = interp.eval(witnessScript, ctx)
      if err != seOk:
        return err

      # Witness cleanstack: must have exactly one element
      if interp.stack.len != 1:
        return seCleanStack

      if not castToBool(interp.peek()):
        return seVerify

      return seOk

    else:
      return seWitnessProgramMismatch

  elif version == 1 and program.len == 32 and not isP2SH:
    # Taproot (SegWit v1, native 32-byte program). Core interpreter.cpp:
    # 1947-1949: succeeds at once when TAPROOT is not active; a P2SH-wrapped
    # v1+32 takes the upgradable branch at the end.
    if sfTaproot notin flags:
      return seOk

    if witness.len == 0:
      return seWitnessProgramMismatch

    # Check for annex
    var annex: seq[byte]
    var witnessStack = witness
    if witnessStack.len >= 2 and witnessStack[witnessStack.len - 1].len > 0 and
       witnessStack[witnessStack.len - 1][0] == 0x50:
      annex = witnessStack[witnessStack.len - 1]
      witnessStack = witnessStack[0 ..< witnessStack.len - 1]

    if witnessStack.len == 1:
      # Key path spend - delegate to bool version for signature check
      if verifyWitnessProgram(witness, version, program, tx, inputIndex, amount, flags,
                              allAmounts, allScriptPubKeys, txdata = txdata):
        return seOk
      else:
        return seTaprootError

    else:
      # Script path spend
      if witnessStack.len < 2:
        return seWitnessProgramMismatch

      let controlBlock = witnessStack[witnessStack.len - 1]
      let tapscript = witnessStack[witnessStack.len - 2]

      # BIP-341: control block size must be in
      # [TAPROOT_CONTROL_BASE_SIZE, TAPROOT_CONTROL_MAX_SIZE]
      # = [33, 4129] and divisible after the base.
      # Reference: bitcoin-core/src/script/interpreter.cpp:1970.
      if controlBlock.len < 33 or controlBlock.len > 4129 or
         (controlBlock.len - 33) mod 32 != 0:
        return seTaprootWrongControlSize

      let leafVersion = controlBlock[0] and 0xFE

      # Compute leaf hash BEFORE the leaf-version branch — Core does this
      # before checking the leaf version (interpreter.cpp:1973) so the
      # commitment is verified even for unknown leaf versions.
      var leafData: seq[byte]
      leafData.add(leafVersion)
      var w = BinaryWriter()
      w.writeVarBytes(tapscript)
      leafData.add(w.data)
      let tapleafHash = taggedHash("TapLeaf", leafData)

      # Verify merkle proof and compute taproot output-key tweak.
      # Reference: BIP-341 §"Script validation rules" and Core
      # script/interpreter.cpp:1980-1990 (`VerifyTaprootCommitment`).
      var k = tapleafHash
      let pathLen = (controlBlock.len - 33) div 32

      for i in 0 ..< pathLen:
        var sibling: array[32, byte]
        for j in 0 ..< 32:
          sibling[j] = controlBlock[33 + i * 32 + j]

        var combined: seq[byte]
        # Lexicographic ordering (`TaggedHash("TapBranch", ...)`).
        var kLess = false
        for j in 0 ..< 32:
          if k[j] < sibling[j]:
            kLess = true
            break
          elif k[j] > sibling[j]:
            break
        if kLess:
          combined.add(k)
          combined.add(sibling)
        else:
          combined.add(sibling)
          combined.add(k)

        k = taggedHash("TapBranch", combined)

      # Extract internal pubkey from control block.
      var internalPk: array[32, byte]
      for i in 0 ..< 32:
        internalPk[i] = controlBlock[1 + i]

      # Compute taptweak = TapTweak(internal_pubkey || merkle_root).
      var tweakData: seq[byte]
      tweakData.add(internalPk)
      tweakData.add(k)
      let taptweak = taggedHash("TapTweak", tweakData)

      # Verify Q == lift_x(P) + int(t)*G AND parity matches the
      # control-block parity bit. Without this, any control block can
      # spend any P2TR output via the script path.
      let parity = int(controlBlock[0] and 0x01'u8)
      let (computedQ, computedParity) =
        try:
          tweakXonlyPubkey(internalPk, taptweak)
        except Secp256k1Error:
          # Core: secp256k1_xonly_pubkey_parse failure ⇒ CheckTapTweak
          # returns false ⇒ VerifyTaprootCommitment returns false ⇒
          # SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH (interpreter.cpp:1975).
          return seWitnessProgramMismatch
      if computedParity != parity:
        return seWitnessProgramMismatch
      for i in 0 ..< 32:
        if computedQ[i] != program[i]:
          return seWitnessProgramMismatch

      # After commitment passes, check the leaf version. Unknown leaf
      # versions are anyone-can-spend (Core interpreter.cpp:1978-1988),
      # but the discourage flag turns that into a relay-level reject.
      if leafVersion != 0xC0:
        if sfDiscourageUpgradableTaprootVersion in flags:
          return seDiscourageUpgradableTaprootVersion
        return seOk

      # BIP-342 OP_SUCCESSx pre-pass; see bool variant comment.
      let preSuccess = tapscriptOpSuccessPrePass(tapscript)
      if preSuccess == seOk:
        if sfDiscourageOpSuccess in flags:
          return seDiscourageOpSuccess
        return seOk
      if preSuccess == seInvalidStack:
        return seBadOpcode

      # BIP-342 / Core ExecuteWitnessScript element-size + stack-size
      # gates (interpreter.cpp:1854-1861). Run AFTER the OP_SUCCESS
      # pre-pass and BEFORE pushing args so any oversized initial
      # witness item is rejected before tapscript opcodes execute.
      let argCount2 = witnessStack.len - 2
      if argCount2 > MaxStackSize:
        return seStackSize
      for i in 0 ..< argCount2:
        if witnessStack[i].len > MaxScriptElementSize:
          return sePushSize

      # Execute tapscript
      var interp = newInterpreter(flags)
      for i in 0 ..< argCount2:
        interp.push(witnessStack[i])

      # BIP-342 validation-weight budget (interpreter.cpp:1981).
      # Use the ORIGINAL pre-pop `witness` (annex + control + script
      # + args) as Core does in ::GetSerializeSize(witness.stack).
      interp.validationWeightLeft = int64(serializedWitnessStackSize(witness)) + 50'i64
      interp.validationWeightInit = true

      # Get all input amounts and scriptPubKeys for taproot sighash
      var tapAmts: seq[Satoshi]
      var tapSpks: seq[seq[byte]]
      var tapTxdata: ptr PrecomputedTxData = nil
      if allAmounts.len == tx.inputs.len and allScriptPubKeys.len == tx.inputs.len:
        tapAmts = allAmounts
        tapSpks = allScriptPubKeys
        tapTxdata = txdata
      else:
        for i, inp in tx.inputs:
          if i == inputIndex:
            tapAmts.add(amount)
            tapSpks.add(@[OP_1, 0x20'u8] & program)
          else:
            tapAmts.add(Satoshi(0))
            tapSpks.add(@[])

      var ctx = SigCheckContext(
        tx: tx,
        inputIndex: inputIndex,
        amount: amount,
        scriptPubKey: @[OP_1, 0x20'u8] & program,
        sigVersion: sigTapscript,
        amounts: tapAmts,
        scriptPubKeys: tapSpks,
        annex: annex,
        tapleafHash: tapleafHash,
        codesepPos: 0xFFFFFFFF'u32,
        txdata: tapTxdata
      )

      let err = interp.eval(tapscript, ctx)
      if err != seOk:
        return err

      # Witness cleanstack: must have exactly one element
      if interp.stack.len != 1:
        return seCleanStack

      if not castToBool(interp.peek()):
        return seVerify

      return seOk

  elif not isP2SH and isP2AFromProgram(version, program):
    # BIP-444 Pay-to-Anchor (P2A): a NATIVE OP_1 <0x4e73> is always
    # spendable; DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM does NOT apply (Core
    # interpreter.cpp:1990 `!is_p2sh && IsPayToAnchor`). P2SH-wrapped P2A
    # takes the upgradable branch below.
    return seOk

  else:
    # Unknown witness version (incl. v1 + non-32 non-P2A, P2SH-wrapped v1
    # programs including P2SH-P2A, and v2-v16): anyone-can-spend per BIP-141
    # forward soft-fork compatibility. Per Core script/interpreter.cpp:
    # 1992-1997, witness contents are NOT checked here.
    if sfDiscourageUpgradableWitnessProgram in flags:
      return seDiscourageUpgradableWitnessProgram
    return seOk

# Backward compatibility: simple execute without full tx context
proc execute*(
  interp: var ScriptInterpreter,
  script: seq[byte],
  sigChecker: proc(sig, pubkey: seq[byte]): bool = nil
): bool =
  ## Execute a script, returning true if successful (legacy API)
  var emptyTx = Transaction()
  var ctx = SigCheckContext(
    tx: emptyTx,
    inputIndex: 0,
    amount: Satoshi(0),
    sigVersion: sigBase,
    codesepPos: 0xFFFFFFFF'u32
  )

  let err = interp.eval(script, ctx)
  if err != seOk:
    return false

  if interp.stackSize == 0:
    return false

  toBool(interp.peek())
