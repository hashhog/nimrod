## Core DecodeTx witness-first order and CheckTxScriptsSanity parity in
## deserializeTransactionExact and submitpackage.
##
## Bitcoin Core's DecodeTx (src/core_io.cpp:156-225) tries TX_WITH_WITNESS
## first and returns immediately if it consumes the entire stream and passes
## CheckTxScriptsSanity (src/core_io.cpp:136-154, CScript::HasValidOps in
## src/script/script.cpp:299-310). Otherwise it tries TX_NO_WITNESS and returns
## that if it consumes the entire stream and passes CheckTxScriptsSanity. If
## neither passes sanity, Core breaks ties in favor of TX_WITH_WITNESS.
##
## Also verifies submitpackage uses deserializeTransactionExact so trailing
## bytes are rejected with RPC_DESERIALIZATION_ERROR (-22), matching
## bitcoin-core/src/rpc/mempool.cpp:1381.

import unittest2
import std/[json, os, strutils, tempfiles]
import ../src/rpc/server
import ../src/mempool/mempool
import ../src/storage/chainstate
import ../src/consensus/params
import ../src/mining/fees
import ../src/primitives/[types, serialize]

const
  # Case 1: Valid 1-in/1-out segwit tx crafted so raw[14] == len(raw) - 19
  # (len=66, raw[14]=0x2f=47). Both extended and legacy parses consume the full
  # stream and pass CheckTxScriptsSanity; witness-first must return extended
  # (inputs.len == 1, witness intact). Verified against bitcoin-tx v31.1:
  # vin=1, vout=1, txid=43dfe8663c66..., hash=189d971e0cd6...
  AmbigSegwitSaneHex =
    "02000000000101" &
    "616161616161612f616161616161616161616161616161616161616161616161" &
    "00000000" & "00" & "61616161" &
    "01" & "0000000000000000" & "0151" &
    "01" & "0151" &
    "00000000"

  # Case 2a: Ambiguous segwit tx (len=70, raw[14]=0x33=51) with malformed
  # scriptSig (0x4d 0x02 0x00 0xff = truncated OP_PUSHDATA2) AND witness ending
  # in 0x4c (truncated OP_PUSHDATA1 in synthetic legacy outputs[0].scriptPubKey).
  # Both extended and legacy fail CheckTxScriptsSanity; Core's ok_extended
  # tie-breaker must return extended (inputs.len == 1).
  # Verified against bitcoin-tx v31.1: vin=1, vout=1.
  AmbigBothInsaneTruncHex =
    "02000000000101" &
    "6161616161616133616161616161616161616161616161616161616161616161" &
    "00000000" & "044d0200ff" & "61616161" &
    "01" & "0000000000000000" & "0151" &
    "01" & "014c" &
    "00000000"

  # Case 2b: Exact gen-fuzz vector for mempool/reason/nonstandard|tx-check
  # (len=143, raw[14]=0x7c=124). Extended has truncated OP_PUSHDATA2
  # (4d 02 00 ff) in scriptSig; synthetic legacy scriptPubKey contains 0xdc >
  # MAX_OPCODE (OP_NOP10 = 0xb9) so HasValidOps() is false on both parses.
  # Core's ok_extended tie-breaker returns extended (vin=1, vout=1).
  AmbigGenFuzzNonstandardHex =
    "02000000000101ab095fca20fb6f7c7753b381dc7f5c1635918c5df8dc01aa9e" &
    "a313e5c697dc2800000000044d0200fffeffffff01d07e010000000000220020" &
    "4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260" &
    "02070161040000008021c079be667ef9dcbbac55a06295ce870b07029bfcdb2d" &
    "ce28d959f2815b16f8179800000000"

  # Case 3: Ambiguous segwit tx (len=70, raw[14]=0x33=51) whose extended
  # scriptSig has truncated OP_PUSHDATA2 (4d 02 00 51) so extended fails
  # CheckTxScriptsSanity, while every opcode/push in the synthetic legacy
  # outputs[0].scriptPubKey is valid (<= 0xb9, pushes <= 520 B, len <= 10000 B).
  # Core (core_io.cpp:206-209) must return the 0-input legacy parse.
  # Verified against bitcoin-tx v31.1: vin=0, vout=1.
  AmbigExtInsaneLegSaneHex =
    "02000000000101" &
    "6161616161616133616161616161616161616161616161616161616161616161" &
    "00000000" & "044d020051" & "61616161" &
    "01" & "0000000000000000" & "0151" &
    "01" & "0151" &
    "00000000"

  # Genuine 0-input legacy txs (as produced by `createrawtransaction [] [...]`).
  # 1-output with value=0: 0x00 0x01 triggers readTransaction segwit branch with
  # inputCount=0 -> raises "Superfluous witness record", falling back to legacy.
  ZeroIn1OutVal0Hex = "0200000000010000000000000000015100000000"
  # 1-output with value=100000 sat (P2WPKH output): readTransaction hits EOF in
  # segwit branch and falls back to legacy.
  ZeroIn1OutVal100kHex =
    "020000000001a086010000000000160014" & "22".repeat(20) & "00000000"
  # 2-output: 0x00 0x02 triggers readTransaction "invalid segwit flag" and falls
  # back to legacy.
  ZeroIn2OutHex =
    "020000000002a0860100000000000151a086010000000000015200000000"

  # Non-ambiguous segwit and legacy txs for mode and submitpackage checks.
  NormalSegwitHex =
    "02000000000101" & "11".repeat(32) & "00000000" & "00" &
    "fdffffff01" & "f0ca052a01000000" & "16" & "0014" & "22".repeat(20) &
    "02" & "01" & "aa" & "01" & "bb" & "00000000"
  NormalLegacyHex =
    "02000000" & "01" & "11".repeat(32) & "00000000" & "00" &
    "fdffffff01" & "f0ca052a01000000" & "16" & "0014" & "22".repeat(20) &
    "00000000"

proc hexToBytesLocal(hex: string): seq[byte] =
  result = newSeq[byte](hex.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(hex[i*2 .. i*2 + 1]))

proc bareRpc(): RpcServer =
  RpcServer(port: 0, running: false, blockSubmissionPaused: false)

template captureRpcErr(body: untyped): tuple[code: int, msg: string] =
  var captured = (code: 0, msg: "(no error - call succeeded)")
  try:
    discard body
  except RpcError as e:
    captured = (code: e.code, msg: e.msg)
  except CatchableError as e:
    captured = (code: -32603, msg: "unexpected exception: " & e.msg)
  captured

suite "Core DecodeTx witness-first order and CheckTxScriptsSanity":
  test "valid segwit tx with raw[14] == len(raw) - 19 decodes witness-first":
    let raw = hexToBytesLocal(AmbigSegwitSaneHex)
    check raw[14] == byte(raw.len - 19)
    let tx = deserializeTransactionExact(raw)
    check tx.inputs.len == 1
    check tx.outputs.len == 1
    check tx.witnesses.len == 1
    check tx.witnesses[0] == @[@[0x51'u8]]
    check serialize(tx, includeWitness = true) == raw

    let decoded = bareRpc().handleMethod("decoderawtransaction", %*[AmbigSegwitSaneHex])
    check decoded["vin"].len == 1
    check decoded["vout"].len == 1
    check decoded["txid"].getStr().startsWith("43dfe8663c66")
    check decoded["hash"].getStr().startsWith("189d971e0cd6")

  test "both extended and legacy fail sanity (truncated pushes): extended tie-breaker wins":
    let raw = hexToBytesLocal(AmbigBothInsaneTruncHex)
    check raw[14] == byte(raw.len - 19)
    let tx = deserializeTransactionExact(raw)
    check tx.inputs.len == 1
    check tx.outputs.len == 1
    check tx.witnesses.len == 1
    check tx.witnesses[0] == @[@[0x4c'u8]]
    check serialize(tx, includeWitness = true) == raw

  test "both extended and legacy fail sanity (gen-fuzz nonstandard|tx-check, 0xdc > MAX_OPCODE): extended tie-breaker wins":
    let raw = hexToBytesLocal(AmbigGenFuzzNonstandardHex)
    check raw[14] == byte(raw.len - 19)
    let tx = deserializeTransactionExact(raw)
    check tx.inputs.len == 1
    check tx.outputs.len == 1
    check tx.witnesses.len == 1
    check tx.inputs[0].scriptSig == @[0x4d'u8, 0x02, 0x00, 0xff]
    check serialize(tx, includeWitness = true) == raw

    let decoded = bareRpc().handleMethod("decoderawtransaction", %*[AmbigGenFuzzNonstandardHex])
    check decoded["vin"].len == 1
    check decoded["txid"].getStr().startsWith("6f5040d367e3")

  test "extended fails sanity while legacy passes sanity: legacy wins (core_io.cpp:206-209)":
    let raw = hexToBytesLocal(AmbigExtInsaneLegSaneHex)
    check raw[14] == byte(raw.len - 19)
    let tx = deserializeTransactionExact(raw)
    check tx.inputs.len == 0
    check tx.outputs.len == 1
    check tx.witnesses.len == 0
    check serialize(tx, includeWitness = true) == raw

    let decoded = bareRpc().handleMethod("decoderawtransaction", %*[AmbigExtInsaneLegSaneHex])
    check decoded["vin"].len == 0
    check decoded["vout"].len == 1
    check decoded["txid"].getStr().startsWith("8383818c22f8")

  test "genuine 0-input legacy transactions (1-output and 2-output) round-trip":
    for pair in [
      (ZeroIn1OutVal0Hex, 1),
      (ZeroIn1OutVal100kHex, 1),
      (ZeroIn2OutHex, 2),
    ]:
      let raw = hexToBytesLocal(pair[0])
      let expectedOuts = pair[1]
      let tx = deserializeTransactionExact(raw, tryWitness = true, tryNoWitness = true)
      check tx.inputs.len == 0
      check tx.outputs.len == expectedOuts
      check tx.witnesses.len == 0
      check serialize(tx, includeWitness = true) == raw

      let decoded = bareRpc().handleMethod("decoderawtransaction", %*[pair[0]])
      check decoded["vin"].len == 0
      check decoded["vout"].len == expectedOuts

  test "tryWitness=false (iswitness=false) and tryNoWitness=false (iswitness=true) modes":
    # Ambiguous segwit tx: tryWitness=false forces legacy (0-in/1-out);
    # tryNoWitness=false forces witness-aware (1-in/1-out).
    let ambigRaw = hexToBytesLocal(AmbigSegwitSaneHex)
    let forcedLeg = deserializeTransactionExact(ambigRaw, tryWitness = false, tryNoWitness = true)
    check forcedLeg.inputs.len == 0
    check forcedLeg.outputs.len == 1
    let forcedWit = deserializeTransactionExact(ambigRaw, tryWitness = true, tryNoWitness = false)
    check forcedWit.inputs.len == 1
    check forcedWit.witnesses.len == 1

    # Ambiguous ext-insane/leg-sane tx: tryNoWitness=false forces extended (1-in).
    let extInsaneRaw = hexToBytesLocal(AmbigExtInsaneLegSaneHex)
    let forcedExt = deserializeTransactionExact(extInsaneRaw, tryWitness = true, tryNoWitness = false)
    check forcedExt.inputs.len == 1

    # Non-ambiguous segwit tx: tryWitness=false fails; tryNoWitness=false succeeds.
    let normSegwitRaw = hexToBytesLocal(NormalSegwitHex)
    expect SerializationError:
      discard deserializeTransactionExact(normSegwitRaw, tryWitness = false, tryNoWitness = true)
    check deserializeTransactionExact(normSegwitRaw, tryWitness = true, tryNoWitness = false).inputs.len == 1

    # Genuine 0-input legacy txs: tryNoWitness=false fails; tryWitness=false succeeds.
    for hexStr in [ZeroIn1OutVal0Hex, ZeroIn2OutHex]:
      let raw = hexToBytesLocal(hexStr)
      expect SerializationError:
        discard deserializeTransactionExact(raw, tryWitness = true, tryNoWitness = false)
      check deserializeTransactionExact(raw, tryWitness = false, tryNoWitness = true).inputs.len == 0

  test "submitpackage rejects raw tx hex with trailing bytes (-22)":
    let dir = createTempDir("nimrod_decodetx_submitpkg_", "")
    let params = regtestParams()
    var cs = newChainState(dir / "db", params)
    let mp = newMempool(cs, params)
    let rpc = newRpcServer(port = 0'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = params)
    defer:
      cs.close()
      removeDir(dir)

    for raw in [NormalSegwitHex & "00", NormalLegacyHex & "00", AmbigSegwitSaneHex & "00"]:
      let e = captureRpcErr(rpc.handleMethod("submitpackage", %*[[raw]]))
      check e.code == -22
      check e.msg == "TX decode failed"

  test "checkTxScriptsSanity and hasValidScriptOps boundaries match Core":
    when declared(checkTxScriptsSanity):
      # Coinbase input scriptSig is skipped; 0-input tx is NOT coinbase.
      let cbTx = Transaction(
        version: 1,
        inputs: @[TxIn(
          prevOut: OutPoint(txid: TxId(default(array[32, byte])), vout: 0xFFFF_FFFF'u32),
          scriptSig: @[0x4d'u8, 0x02, 0x00, 0xff],  # truncated OP_PUSHDATA2
          sequence: 0xFFFF_FFFF'u32
        )],
        outputs: @[TxOut(value: Satoshi(50_000_000), scriptPubKey: @[0x51'u8])],
        witnesses: @[],
        lockTime: 0
      )
      check checkTxScriptsSanity(cbTx)

      # Non-coinbase with malformed scriptSig fails sanity.
      var nonCbTx = cbTx
      nonCbTx.inputs[0].prevOut.vout = 0'u32
      check not checkTxScriptsSanity(nonCbTx)

      # 0-input tx is NOT coinbase; invalid scriptPubKey fails sanity.
      let zeroInBadOut = Transaction(
        version: 2,
        inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: @[0x4c'u8])],
        witnesses: @[],
        lockTime: 0
      )
      check not checkTxScriptsSanity(zeroInBadOut)

      # MAX_SCRIPT_SIZE = 10_000 passes; 10_001 fails.
      var s10k = newSeq[byte](10_000)
      for i in 0 ..< s10k.len: s10k[i] = 0x61'u8  # OP_NOP
      let tx10k = Transaction(
        version: 2,
        inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: s10k)],
        witnesses: @[],
        lockTime: 0
      )
      check checkTxScriptsSanity(tx10k)
      var s10k1 = s10k
      s10k1.add(0x61'u8)
      let tx10k1 = Transaction(
        version: 2,
        inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: s10k1)],
        witnesses: @[],
        lockTime: 0
      )
      check not checkTxScriptsSanity(tx10k1)

      # MAX_SCRIPT_ELEMENT_SIZE = 520 passes; 521 fails.
      var push520 = @[0x4d'u8, 0x08, 0x02] & newSeq[byte](520)  # OP_PUSHDATA2 len=520
      var push521 = @[0x4d'u8, 0x09, 0x02] & newSeq[byte](521)  # OP_PUSHDATA2 len=521
      check checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: push520)],
        witnesses: @[], lockTime: 0))
      check not checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: push521)],
        witnesses: @[], lockTime: 0))

      # MAX_OPCODE = OP_NOP10 (0xb9) passes; 0xba (OP_CHECKSIGADD) and 0xff fail.
      check checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: @[0xb9'u8])],
        witnesses: @[], lockTime: 0))
      check not checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: @[0xba'u8])],
        witnesses: @[], lockTime: 0))
      check not checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: @[0xff'u8])],
        witnesses: @[], lockTime: 0))

      # OP_PUSHDATA4 valid push passes; huge length (0xFFFF_FFFF) fails safely.
      let pd4Ok = @[0x4e'u8, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb]
      let pd4Huge = @[0x4e'u8, 0xff, 0xff, 0xff, 0xff, 0xaa]
      check checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: pd4Ok)],
        witnesses: @[], lockTime: 0))
      check not checkTxScriptsSanity(Transaction(
        version: 2, inputs: @[],
        outputs: @[TxOut(value: Satoshi(0), scriptPubKey: pd4Huge)],
        witnesses: @[], lockTime: 0))
    else:
      # Fails by name on unmodified origin/master where checkTxScriptsSanity
      # is not yet implemented, while still compiling cleanly.
      check false
