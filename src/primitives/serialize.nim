## Binary serialization for Bitcoin protocol
## Stream-based BinaryWriter/BinaryReader for wire format
## Little-endian encoding for all integer types
## CompactSize (varint) encoding for variable-length data
## Segwit transaction support with txid/wtxid computation

import ./types

type
  BinaryWriter* = object
    data*: seq[byte]

  BinaryReader* = object
    data*: seq[byte]
    pos*: int

# BinaryWriter procedures

proc writeUint8*(w: var BinaryWriter, v: uint8) =
  w.data.add(v)

proc writeUint16LE*(w: var BinaryWriter, v: uint16) =
  w.data.add(byte(v and 0xFF))
  w.data.add(byte((v shr 8) and 0xFF))

proc writeUint32LE*(w: var BinaryWriter, v: uint32) =
  for i in 0 ..< 4:
    w.data.add(byte((v shr (i * 8)) and 0xFF))

proc writeUint64LE*(w: var BinaryWriter, v: uint64) =
  for i in 0 ..< 8:
    w.data.add(byte((v shr (i * 8)) and 0xFF))

proc writeInt32LE*(w: var BinaryWriter, v: int32) =
  w.writeUint32LE(cast[uint32](v))

proc writeInt64LE*(w: var BinaryWriter, v: int64) =
  w.writeUint64LE(cast[uint64](v))

proc writeBytes*(w: var BinaryWriter, b: openArray[byte]) =
  for x in b:
    w.data.add(x)

proc writeHash*(w: var BinaryWriter, h: array[32, byte]) =
  w.writeBytes(h)

proc writeCompactSize*(w: var BinaryWriter, v: uint64) =
  if v < 0xFD:
    w.writeUint8(uint8(v))
  elif v <= 0xFFFF:
    w.writeUint8(0xFD)
    w.writeUint16LE(uint16(v))
  elif v <= 0xFFFFFFFF'u64:
    w.writeUint8(0xFE)
    w.writeUint32LE(uint32(v))
  else:
    w.writeUint8(0xFF)
    w.writeUint64LE(v)

proc writeVarBytes*(w: var BinaryWriter, b: openArray[byte]) =
  w.writeCompactSize(uint64(b.len))
  w.writeBytes(b)

# BinaryReader procedures

proc remaining*(r: BinaryReader): int =
  r.data.len - r.pos

proc readUint8*(r: var BinaryReader): uint8 =
  if r.pos >= r.data.len:
    raise newException(SerializationError, "unexpected end of data")
  result = r.data[r.pos]
  inc r.pos

proc readUint16LE*(r: var BinaryReader): uint16 =
  if r.pos + 2 > r.data.len:
    raise newException(SerializationError, "unexpected end of data")
  result = uint16(r.data[r.pos]) or (uint16(r.data[r.pos + 1]) shl 8)
  r.pos += 2

proc readUint32LE*(r: var BinaryReader): uint32 =
  if r.pos + 4 > r.data.len:
    raise newException(SerializationError, "unexpected end of data")
  for i in 0 ..< 4:
    result = result or (uint32(r.data[r.pos + i]) shl (i * 8))
  r.pos += 4

proc readUint64LE*(r: var BinaryReader): uint64 =
  if r.pos + 8 > r.data.len:
    raise newException(SerializationError, "unexpected end of data")
  for i in 0 ..< 8:
    result = result or (uint64(r.data[r.pos + i]) shl (i * 8))
  r.pos += 8

proc readInt32LE*(r: var BinaryReader): int32 =
  cast[int32](r.readUint32LE())

proc readInt64LE*(r: var BinaryReader): int64 =
  cast[int64](r.readUint64LE())

proc readBytes*(r: var BinaryReader, n: int): seq[byte] =
  if r.pos + n > r.data.len:
    raise newException(SerializationError, "unexpected end of data")
  result = r.data[r.pos ..< r.pos + n]
  r.pos += n

proc readHash*(r: var BinaryReader): array[32, byte] =
  if r.pos + 32 > r.data.len:
    raise newException(SerializationError, "unexpected end of data")
  copyMem(addr result[0], addr r.data[r.pos], 32)
  r.pos += 32

const MAX_SIZE* = 0x02000000'u64  ## Maximum serialized object size (Core MAX_SIZE)

proc readCompactSize*(r: var BinaryReader, range_check: bool = true): uint64 =
  ## Read a CompactSize-encoded integer.
  ## Raises SerializationError on non-canonical encoding (matches Core behaviour).
  ## When range_check=true (default), also raises if the value exceeds MAX_SIZE.
  ## Set range_check=false only for service-bits / raw-encoding paths where
  ## values are not used as container lengths.
  let first = r.readUint8()
  if first < 0xFD:
    result = uint64(first)
  elif first == 0xFD:
    result = uint64(r.readUint16LE())
    if result < 0xFD'u64:
      raise newException(SerializationError, "non-canonical ReadCompactSize()")
  elif first == 0xFE:
    result = uint64(r.readUint32LE())
    if result < 0x10000'u64:
      raise newException(SerializationError, "non-canonical ReadCompactSize()")
  else:
    result = r.readUint64LE()
    if result < 0x100000000'u64:
      raise newException(SerializationError, "non-canonical ReadCompactSize()")
  if range_check and result > MAX_SIZE:
    raise newException(SerializationError, "ReadCompactSize(): size too large")

proc readVarBytes*(r: var BinaryReader): seq[byte] =
  let length = r.readCompactSize()
  r.readBytes(int(length))

# ============================================================================
# Bitcoin VARINT (NOT CompactSize) — bitcoin-core/src/serialize.h WriteVarInt
# ============================================================================
# This is a distinct encoding from CompactSize: 7 data bits per byte,
# MSB=continuation bit on all bytes except the last.  Used by the undo
# serialization format (TxInUndoFormatter) and the snapshot coin format
# (TxOutCompression).  For code >= 128 the two encodings diverge:
#   CompactSize(128) = [0x80]           (1 byte)
#   WriteVarInt(128) = [0x80, 0x00]     (2 bytes)

proc writeVarInt*(w: var BinaryWriter, n: uint64) =
  ## Bitcoin VARINT: 7 data bits per byte, big-endian-ish chain,
  ## MSB=continuation bit on all but the last byte.
  ## Matches bitcoin-core/src/serialize.h::WriteVarInt.
  var tmp: array[10, byte]
  var len = 0
  var v = n
  while true:
    tmp[len] = byte(v and 0x7F) or (if len > 0: 0x80'u8 else: 0x00'u8)
    if v <= 0x7F:
      break
    v = (v shr 7) - 1
    inc len
  while true:
    w.writeUint8(tmp[len])
    if len == 0:
      break
    dec len

proc readVarInt*(r: var BinaryReader): uint64 =
  ## Inverse of writeVarInt.  Matches bitcoin-core/src/serialize.h::ReadVarInt.
  var n: uint64 = 0
  while true:
    let ch = r.readUint8()
    if n > (high(uint64) shr 7):
      raise newException(SerializationError, "VARINT overflow")
    n = (n shl 7) or uint64(ch and 0x7F)
    if (ch and 0x80) != 0:
      if n == high(uint64):
        raise newException(SerializationError, "VARINT overflow")
      inc n
    else:
      return n

# High-level serialization for Bitcoin types

proc writeTxId*(w: var BinaryWriter, txid: TxId) =
  w.writeHash(array[32, byte](txid))

proc writeBlockHash*(w: var BinaryWriter, hash: BlockHash) =
  w.writeHash(array[32, byte](hash))

proc readTxId*(r: var BinaryReader): TxId =
  TxId(r.readHash())

proc readBlockHash*(r: var BinaryReader): BlockHash =
  BlockHash(r.readHash())

proc writeOutPoint*(w: var BinaryWriter, op: OutPoint) =
  w.writeTxId(op.txid)
  w.writeUint32LE(op.vout)

proc readOutPoint*(r: var BinaryReader): OutPoint =
  result.txid = r.readTxId()
  result.vout = r.readUint32LE()

proc writeTxIn*(w: var BinaryWriter, txin: TxIn) =
  w.writeOutPoint(txin.prevOut)
  w.writeVarBytes(txin.scriptSig)
  w.writeUint32LE(txin.sequence)

proc readTxIn*(r: var BinaryReader): TxIn =
  result.prevOut = r.readOutPoint()
  result.scriptSig = r.readVarBytes()
  result.sequence = r.readUint32LE()

proc writeTxOut*(w: var BinaryWriter, txout: TxOut) =
  w.writeInt64LE(int64(txout.value))
  w.writeVarBytes(txout.scriptPubKey)

proc readTxOut*(r: var BinaryReader): TxOut =
  result.value = Satoshi(r.readInt64LE())
  result.scriptPubKey = r.readVarBytes()

proc writeWitness*(w: var BinaryWriter, witness: seq[seq[byte]]) =
  ## Write a single input's witness stack
  w.writeCompactSize(uint64(witness.len))
  for item in witness:
    w.writeVarBytes(item)

proc readWitness*(r: var BinaryReader): seq[seq[byte]] =
  ## Read a single input's witness stack
  let count = r.readCompactSize()
  for i in 0 ..< int(count):
    result.add(r.readVarBytes())

proc writeTransaction*(w: var BinaryWriter, tx: Transaction, includeWitness: bool = true) =
  ## Write transaction in wire format
  ## If includeWitness is true and tx has witness data, writes segwit format.
  ## Like Core's SerializeTransaction, "has witness data" means some input has
  ## a NON-EMPTY stack (HasWitness): a witnesses seq holding only empty stacks
  ## is written in the legacy form, never as a superfluous witness record.
  let hasWitness = includeWitness and tx.isSegwit()

  w.writeInt32LE(tx.version)

  if hasWitness:
    # Segwit marker and flag
    w.writeUint8(0x00)
    w.writeUint8(0x01)

  # Inputs
  w.writeCompactSize(uint64(tx.inputs.len))
  for input in tx.inputs:
    w.writeTxIn(input)

  # Outputs
  w.writeCompactSize(uint64(tx.outputs.len))
  for output in tx.outputs:
    w.writeTxOut(output)

  # Witness data (if segwit)
  if hasWitness:
    for i in 0 ..< tx.inputs.len:
      if i < tx.witnesses.len:
        w.writeWitness(tx.witnesses[i])
      else:
        w.writeCompactSize(0)  # Empty witness stack

  w.writeUint32LE(tx.lockTime)

proc readTransaction*(r: var BinaryReader): Transaction =
  ## Read transaction from wire format, auto-detecting segwit
  result.version = r.readInt32LE()

  # Check for segwit marker
  let marker = r.readUint8()
  var isSegwit = false

  if marker == 0x00:
    # Potential segwit transaction
    let flag = r.readUint8()
    if flag == 0x00:
      # Core UnserializeTransaction: an empty vin followed by flags == 0 reads
      # neither vin/vout again nor witnesses, so `version 00 00 locktime` is a
      # tx with no inputs and no outputs (CheckTransaction then rejects it
      # bad-txns-vin-empty).
      result.lockTime = r.readUint32LE()
      return
    if flag != 0x01:
      raise newException(SerializationError, "invalid segwit flag")
    isSegwit = true
  else:
    # Legacy transaction — `marker` was actually the first byte of the input-count
    # CompactSize.  Back up one position and delegate to readCompactSize, which
    # enforces canonical encoding ("non-canonical ReadCompactSize()") and the
    # MAX_SIZE cap, exactly as Bitcoin Core serialize.h::ReadCompactSize does.
    # Without this, non-minimal encodings such as 0xFD 0x01 0x00 (count=1 via the
    # 2-byte form when a single byte 0x01 is required) were silently accepted.
    # Reference: bitcoin-core/src/serialize.h:343-356.
    dec r.pos  # un-consume the marker byte; readCompactSize will re-read it
    let inputCount = r.readCompactSize()

    for i in 0 ..< int(inputCount):
      result.inputs.add(r.readTxIn())

    let outputCount = r.readCompactSize()
    for i in 0 ..< int(outputCount):
      result.outputs.add(r.readTxOut())

    result.lockTime = r.readUint32LE()
    return

  # Continue reading segwit transaction
  let inputCount = r.readCompactSize()
  for i in 0 ..< int(inputCount):
    result.inputs.add(r.readTxIn())

  let outputCount = r.readCompactSize()
  for i in 0 ..< int(outputCount):
    result.outputs.add(r.readTxOut())

  # Read witness data
  for i in 0 ..< result.inputs.len:
    result.witnesses.add(r.readWitness())

  # Core primitives/transaction.h:228-231: if the segwit marker+flag were
  # present but every input's witness stack is empty, the encoding is illegal
  # ("Superfluous witness record").  HasWitness() in Core returns true iff at
  # least one input has a non-empty stack.
  var hasWitness = false
  for w in result.witnesses:
    if w.len > 0:
      hasWitness = true
      break
  if not hasWitness:
    raise newException(SerializationError, "Superfluous witness record")

  result.lockTime = r.readUint32LE()

proc writeBlockHeader*(w: var BinaryWriter, header: BlockHeader) =
  w.writeInt32LE(header.version)
  w.writeBlockHash(header.prevBlock)
  w.writeHash(header.merkleRoot)
  w.writeUint32LE(header.timestamp)
  w.writeUint32LE(header.bits)
  w.writeUint32LE(header.nonce)

proc readBlockHeader*(r: var BinaryReader): BlockHeader =
  result.version = r.readInt32LE()
  result.prevBlock = r.readBlockHash()
  result.merkleRoot = r.readHash()
  result.timestamp = r.readUint32LE()
  result.bits = r.readUint32LE()
  result.nonce = r.readUint32LE()

proc writeBlock*(w: var BinaryWriter, blk: Block, includeWitness: bool = true) =
  w.writeBlockHeader(blk.header)
  w.writeCompactSize(uint64(blk.txs.len))
  for tx in blk.txs:
    w.writeTransaction(tx, includeWitness)

proc readBlock*(r: var BinaryReader): Block =
  result.header = r.readBlockHeader()
  let txCount = r.readCompactSize()
  for i in 0 ..< int(txCount):
    result.txs.add(r.readTransaction())

# Convenience serialization functions

proc serialize*(tx: Transaction, includeWitness: bool = true): seq[byte] =
  var w = BinaryWriter()
  w.writeTransaction(tx, includeWitness)
  result = w.data

proc serializeLegacy*(tx: Transaction): seq[byte] =
  ## Serialize without witness data (for txid computation)
  serialize(tx, includeWitness = false)

proc serialize*(header: BlockHeader): seq[byte] =
  var w = BinaryWriter()
  w.writeBlockHeader(header)
  result = w.data

proc serialize*(blk: Block): seq[byte] =
  var w = BinaryWriter()
  w.writeBlock(blk)
  result = w.data

proc deserializeTransaction*(data: seq[byte]): Transaction =
  var r = BinaryReader(data: data, pos: 0)
  r.readTransaction()

proc deserializeTransactionLegacyForced*(data: seq[byte]): Transaction =
  ## Parse a raw tx WITHOUT the segwit-marker heuristic (Core's DecodeHexTx
  ## try_witness=false / TX_NO_WITNESS path). Needed because a tx with an empty
  ## vin serializes as `version | 0x00 (vin count) | vout… | locktime`, and the
  ## witness-aware readTransaction mis-reads that leading 0x00 as a segwit
  ## marker (dropping the real outputs). The PSBT global unsigned tx is likewise
  ## always TX_NO_WITNESS (Core psbt.h), so it must be decoded with this proc.
  var r = BinaryReader(data: data, pos: 0)
  result.version = r.readInt32LE()
  let inputCount = r.readCompactSize()
  for i in 0 ..< int(inputCount):
    result.inputs.add(r.readTxIn())
  let outputCount = r.readCompactSize()
  for i in 0 ..< int(outputCount):
    result.outputs.add(r.readTxOut())
  result.lockTime = r.readUint32LE()
  result.witnesses = newSeq[seq[seq[byte]]](result.inputs.len)

proc hasValidScriptOps*(script: openArray[byte]): bool =
  ## Mirrors Bitcoin Core's CScript::HasValidOps() (src/script/script.cpp:299-310)
  ## and GetScriptOp (src/script/script.cpp:312-362).
  ## Rejects truncated pushes, push elements > MAX_SCRIPT_ELEMENT_SIZE (520),
  ## and opcodes > MAX_OPCODE (OP_NOP10 = 0xb9, src/script/script.h:216).
  const
    MaxScriptElementSize = 520'u32
    MaxOpcode = 0xb9'u8  # OP_NOP10
  var pos = 0
  let n = script.len
  while pos < n:
    let opcode = script[pos]
    inc pos
    if opcode <= 0x4e'u8:  # OP_PUSHDATA4
      var pushLen: uint32
      if opcode < 0x4c'u8:  # direct push 0x00..0x4b
        pushLen = uint32(opcode)
      elif opcode == 0x4c'u8:  # OP_PUSHDATA1
        if n - pos < 1:
          return false
        pushLen = uint32(script[pos])
        inc pos
      elif opcode == 0x4d'u8:  # OP_PUSHDATA2
        if n - pos < 2:
          return false
        pushLen = uint32(script[pos]) or (uint32(script[pos + 1]) shl 8)
        pos += 2
      else:  # 0x4e OP_PUSHDATA4
        if n - pos < 4:
          return false
        pushLen = uint32(script[pos]) or
                  (uint32(script[pos + 1]) shl 8) or
                  (uint32(script[pos + 2]) shl 16) or
                  (uint32(script[pos + 3]) shl 24)
        pos += 4
      if uint64(n - pos) < uint64(pushLen):
        return false
      if pushLen > MaxScriptElementSize:
        return false
      pos += int(pushLen)
    elif opcode > MaxOpcode:
      return false
  true

proc checkTxScriptsSanity*(tx: Transaction): bool =
  ## Mirrors Bitcoin Core's CheckTxScriptsSanity (src/core_io.cpp:136-154).
  ## Coinbase inputs carry arbitrary bytes in scriptSig and are skipped;
  ## a 0-input tx is NOT coinbase (CTransaction::IsCoinBase requires
  ## vin.size() == 1 && vin[0].prevout.IsNull()).
  const ZeroTxId = TxId(default(array[32, byte]))
  let isCb = tx.inputs.len == 1 and
             tx.inputs[0].prevOut.txid == ZeroTxId and
             tx.inputs[0].prevOut.vout == 0xFFFF_FFFF'u32
  if not isCb:
    for inp in tx.inputs:
      if inp.scriptSig.len > MaxScriptSizeBytes or not hasValidScriptOps(inp.scriptSig):
        return false
  for outp in tx.outputs:
    if outp.scriptPubKey.len > MaxScriptSizeBytes or not hasValidScriptOps(outp.scriptPubKey):
      return false
  true

proc deserializeTransactionExact*(data: seq[byte], tryWitness = true,
                                  tryNoWitness = true): Transaction =
  ## Core's DecodeTx (bitcoin-core/src/core_io.cpp:156-225): a hex tx is
  ## accepted only if a parse CONSUMES THE WHOLE STREAM. Core tries
  ## TX_WITH_WITNESS first (when tryWitness), returning immediately if it
  ## passes CheckTxScriptsSanity; then tries TX_NO_WITNESS (when tryNoWitness),
  ## returning it if it passes CheckTxScriptsSanity. When neither passes
  ## sanity, Core breaks ties in favor of TX_WITH_WITNESS, then TX_NO_WITNESS.
  ## Raises SerializationError when no permitted parse consumes every byte.
  var
    txExtended, txLegacy: Transaction
    okExtended = false
    okLegacy = false

  if tryWitness:
    try:
      var r = BinaryReader(data: data, pos: 0)
      txExtended = r.readTransaction()
      if r.pos == data.len:
        okExtended = true
    except CatchableError:
      okExtended = false

  if okExtended and checkTxScriptsSanity(txExtended):
    return txExtended

  if tryNoWitness:
    try:
      var r = BinaryReader(data: data, pos: 0)
      txLegacy.version = r.readInt32LE()
      let inputCount = r.readCompactSize()
      for i in 0 ..< int(inputCount):
        txLegacy.inputs.add(r.readTxIn())
      let outputCount = r.readCompactSize()
      for i in 0 ..< int(outputCount):
        txLegacy.outputs.add(r.readTxOut())
      txLegacy.lockTime = r.readUint32LE()
      # witnesses stays empty, as in readTransaction's legacy path: a non-empty
      # witnesses seq makes serialize() emit the segwit marker/flag.
      if r.pos == data.len:
        okLegacy = true
    except CatchableError:
      okLegacy = false

  if okLegacy and checkTxScriptsSanity(txLegacy):
    return txLegacy

  if okExtended:
    return txExtended

  if okLegacy:
    return txLegacy

  raise newException(SerializationError, "TX decode failed")

proc deserializeBlockHeader*(data: seq[byte]): BlockHeader =
  var r = BinaryReader(data: data, pos: 0)
  r.readBlockHeader()

proc deserializeBlock*(data: seq[byte]): Block =
  var r = BinaryReader(data: data, pos: 0)
  r.readBlock()

# txid and wtxid computation
import ../crypto/hashing

proc txid*(tx: Transaction): TxId =
  ## Compute transaction ID (hash of legacy serialization, excludes witness)
  let legacyData = tx.serializeLegacy()
  TxId(doubleSha256(legacyData))

proc wtxid*(tx: Transaction): TxId =
  ## Compute witness transaction ID (hash of full serialization)
  ## For non-segwit transactions, wtxid equals txid
  let fullData = tx.serialize(includeWitness = true)
  TxId(doubleSha256(fullData))
