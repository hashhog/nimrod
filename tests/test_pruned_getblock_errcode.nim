## Regression tests for getblock error code on pruned / below-bodyFloor blocks.
##
## Live mainnet fleet-snapshot (2026-11-30):
##   FLOOR MISMATCH vs Core: nimrod(pruned@952185): getblock -5 'Block not found'
##   (Core: -1 'Block not available (pruned data)')
##
## Core v31.1 (rpc/blockchain.cpp::getblock / CheckBlockDataAvailability):
##   - Unknown hash (LookupBlockIndex == nullptr) -> -5 "Block not found"
##   - Known block index entry whose body is missing due to pruning or a body
##     floor -> -1 "Block not available (pruned data)" (no archive backfill)
##
## Control:
##   nim c -r tests/test_pruned_getblock_errcode.nim

import unittest2
import std/[os, json, options, sets]
import ../src/rpc/server
import ../src/storage/[db, chainstate, blockstore, pruner]
import ../src/primitives/[types, serialize]
import ../src/crypto/hashing
import ../src/consensus/params
import ../src/mempool/mempool
import ../src/mining/fees

var testDbSeq = 0

proc freshDbPath(): string =
  inc testDbSeq
  result = "/tmp/nimrod_pruned_getblock_errcode_" & $getCurrentProcessId() & "_" & $testDbSeq
  if dirExists(result):
    removeDir(result)

proc cleanupDb(path: string) =
  if dirExists(path):
    try:
      removeDir(path)
    except CatchableError, OSError:
      discard

proc makeCoinbaseTx(height: int32): Transaction =
  Transaction(
    version: 1,
    inputs: @[TxIn(
      prevOut: OutPoint(
        txid: TxId(default(array[32, byte])),
        vout: 0xFFFFFFFF'u32
      ),
      scriptSig: @[
        byte(height and 0xff),
        byte((height shr 8) and 0xff),
        byte((height shr 16) and 0xff),
        byte((height shr 24) and 0xff)
      ],
      sequence: 0xFFFFFFFF'u32
    )],
    outputs: @[TxOut(
      value: Satoshi(50_0000_0000),
      scriptPubKey: @[byte(0x6a)]  # OP_RETURN
    )],
    witnesses: @[],
    lockTime: 0
  )

proc makeSimpleBlock(prevHash: BlockHash, height: int32): Block =
  let coinbase = makeCoinbaseTx(height)
  let txHashes = @[array[32, byte](coinbase.txid())]
  Block(
    header: BlockHeader(
      version: 1,
      prevBlock: prevHash,
      merkleRoot: merkleRoot(txHashes),
      timestamp: 1_700_000_000'u32 + uint32(height * 600),
      bits: 0x207fffff'u32,
      nonce: uint32(height)
    ),
    txs: @[coinbase]
  )

proc computeBlockHash(blk: Block): BlockHash =
  BlockHash(doubleSha256(serialize(blk.header)))

proc toHexLower(b: openArray[byte]): string =
  const hx = "0123456789abcdef"
  result = newStringOfCap(b.len * 2)
  for x in b:
    result.add(hx[(x shr 4) and 0xf])
    result.add(hx[x and 0xf])

proc displayHash(h: BlockHash): string =
  let hex = toHexLower(array[32, byte](h))
  result = newStringOfCap(64)
  var i = hex.len - 2
  while i >= 0:
    result.add(hex[i .. i + 1])
    i -= 2

proc connectChain(cs: var ChainState, tip: int32): seq[BlockHash] =
  result = @[]
  var prev = BlockHash(default(array[32, byte]))
  for h in 0'i32 .. tip:
    let blk = makeSimpleBlock(prev, h)
    check cs.connectBlock(blk, h).isOk
    let bh = computeBlockHash(blk)
    result.add(bh)
    prev = bh

proc rpcWithChainState(cs: ChainState): RpcServer =
  let params = regtestParams()
  let mp = newMempool(cs, params, fullRbf = false)
  let fe = newFeeEstimator()
  newRpcServer(
    port = 18443'u16,
    chainState = cs,
    mempool = mp,
    peerManager = nil,
    feeEstimator = fe,
    params = params)

proc rpcErr(rpc: RpcServer, methodName: string,
            params: JsonNode): tuple[code: int, msg: string] =
  try:
    discard rpc.handleMethod(methodName, params)
    (code: 0, msg: "(no error)")
  except RpcError as e:
    (code: e.code, msg: e.msg)

proc bfmBlockIndexKey(hash: BlockHash): seq[byte] =
  ## Matches blockstore.blockIndexKey ('b' & 32-byte raw hash).
  result = newSeq[byte](33)
  result[0] = byte('b')
  let raw = array[32, byte](hash)
  for i in 0 ..< 32:
    result[1 + i] = raw[i]

suite "getblock error code on pruned and below-bodyFloor blocks":
  test "unknown block hash returns -5 Block not found":
    let dbPath = freshDbPath()
    var cs = newChainState(dbPath, regtestParams())
    defer:
      cs.close()
      cleanupDb(dbPath)
    discard connectChain(cs, 10)
    for h in 1'i32 .. 5'i32:
      cs.db.deleteBlockBody(cs.db.getBlockHashByHeight(h).get())
    let rpc = rpcWithChainState(cs)
    let unknownHex = "0000000000000000000000000000000000000000000000000000000000000001"
    let r0 = rpc.rpcErr("getblock", %*[unknownHex, 0])
    check r0.code == -5
    check r0.msg == "Block not found"
    let r1 = rpc.rpcErr("getblock", %*[unknownHex, 1])
    check r1.code == -5
    check r1.msg == "Block not found"

  test "known block below discoverBodyFloor returns -1 pruned data (bfm nil)":
    let dbPath = freshDbPath()
    var cs = newChainState(dbPath, regtestParams())
    defer:
      cs.close()
      cleanupDb(dbPath)
    let hashes = connectChain(cs, 20)
    for h in 1'i32 .. 9'i32:
      cs.db.deleteBlockBody(hashes[h])
    let rpc = rpcWithChainState(cs)
    check rpc.blockFileManager == nil
    check rpc.pruner == nil

    let info = rpc.handleMethod("getblockchaininfo", %*[])
    check info["pruned"].getBool() == true
    check info["pruneheight"].getInt() == 10

    let r1v0 = rpc.rpcErr("getblock", %*[displayHash(hashes[1]), 0])
    check r1v0.code == -1
    check r1v0.msg == "Block not available (pruned data)"
    let r1v1 = rpc.rpcErr("getblock", %*[displayHash(hashes[1]), 1])
    check r1v1.code == -1
    check r1v1.msg == "Block not available (pruned data)"
    let r9 = rpc.rpcErr("getblock", %*[displayHash(hashes[9]), 1])
    check r9.code == -1
    check r9.msg == "Block not available (pruned data)"
    # Below bodyFloor must not enqueue archive backfill.
    check hashes[1] notin cs.pendingBodyRepairs
    check hashes[9] notin cs.pendingBodyRepairs

    # Genesis, floor, and tip bodies are still served.
    check rpc.handleMethod("getblock", %*[displayHash(hashes[0]), 0]).kind == JString
    check rpc.handleMethod("getblock", %*[displayHash(hashes[10]), 0]).kind == JString
    check rpc.handleMethod("getblock", %*[displayHash(hashes[20]), 1])["height"].getInt() == 20

  test "known block below discoverBodyFloor with wired bfm where isBlockPruned is false (mainnet shape)":
    let dbPath = freshDbPath()
    let params = regtestParams()
    var cs = newChainState(dbPath / "cs", params)
    let bfm = newBlockFileManager(dbPath, params, cs.db.db)
    defer:
      bfm.close()
      cs.close()
      cleanupDb(dbPath)
    let hashes = connectChain(cs, 20)
    for h in 1'i32 .. 9'i32:
      cs.db.deleteBlockBody(hashes[h])
      # Remove the BlockFileManager 'b'<hash> entry to match a snapshot/IBD-skip
      # datadir where block 1 was never stored via BlockFileManager.
      cs.db.db.delete(cfBlockIndex, bfmBlockIndexKey(hashes[h]))
    check not bfm.isBlockPruned(hashes[1])
    check cs.db.getBlockIndex(hashes[1]).isSome
    check cs.db.getBlock(hashes[1]).isNone
    check cs.discoverBodyFloor() == 10

    let rpc = rpcWithChainState(cs)
    rpc.blockFileManager = bfm
    let r0 = rpc.rpcErr("getblock", %*[displayHash(hashes[1]), 0])
    check r0.code == -1
    check r0.msg == "Block not available (pruned data)"
    let r1 = rpc.rpcErr("getblock", %*[displayHash(hashes[1]), 1])
    check r1.code == -1
    check r1.msg == "Block not available (pruned data)"
    check hashes[1] notin cs.pendingBodyRepairs

  test "known block pruned via pruner returns -1 pruned data":
    let dbPath = freshDbPath()
    let params = regtestParams()
    var cs = newChainState(dbPath / "cs", params)
    let bfm = newBlockFileManager(dbPath, params, cs.db.db)
    defer:
      bfm.close()
      cs.close()
      cleanupDb(dbPath)
    let hashes = connectChain(cs, 350)
    let p = newPruner(cs, bfm, params, 1)  # manual prune mode
    let prunedH = p.pruneToHeight(50)
    check prunedH >= 49'i32

    let rpc = rpcWithChainState(cs)
    rpc.pruner = p
    rpc.blockFileManager = nil
    # Force cached bodyFloor=0 to prove rpc.pruner itself catches pruned heights.
    cs.historyFloorProbed = true
    cs.historyFloor = 0
    check cs.discoverBodyFloor() == 0

    let r1 = rpc.rpcErr("getblock", %*[displayHash(hashes[1]), 1])
    check r1.code == -1
    check r1.msg == "Block not available (pruned data)"
    let rLast = rpc.rpcErr("getblock", %*[displayHash(hashes[prunedH]), 0])
    check rLast.code == -1
    check rLast.msg == "Block not available (pruned data)"
    check hashes[1] notin cs.pendingBodyRepairs
    check hashes[prunedH] notin cs.pendingBodyRepairs

    # First unpruned block still succeeds.
    check rpc.handleMethod("getblock", %*[displayHash(hashes[prunedH + 1]), 0]).kind == JString

  test "known block pruned via blockFileManager returns -1 pruned data":
    let dbPath = freshDbPath()
    let params = regtestParams()
    var cs = newChainState(dbPath / "cs", params)
    let bfm = newBlockFileManager(dbPath, params, cs.db.db)
    defer:
      bfm.close()
      cs.close()
      cleanupDb(dbPath)
    let hashes = connectChain(cs, 5)
    bfm.pruneOneBlockFile(0, hashes[0 .. 2])
    for h in 0'i32 .. 2'i32:
      cs.db.deleteBlockBody(hashes[h])
    check bfm.isBlockPruned(hashes[1])

    let rpc = rpcWithChainState(cs)
    rpc.blockFileManager = bfm
    let r = rpc.rpcErr("getblock", %*[displayHash(hashes[1]), 1])
    check r.code == -1
    check r.msg == "Block not available (pruned data)"
    check hashes[1] notin cs.pendingBodyRepairs

  test "gapped retention separates unretained prefix, retained island, and interior hole":
    let dbPath = freshDbPath()
    var cs = newChainState(dbPath, regtestParams())
    defer:
      cs.close()
      cleanupDb(dbPath)
    let hashes = connectChain(cs, 20)
    # Prefix 1..5 missing, island 6..10 present, interior hole 11..13 missing, suffix 14..20 present.
    for h in [1'i32, 2, 3, 4, 5, 11, 12, 13]:
      cs.db.deleteBlockBody(hashes[h])
    cs.historyFloorProbed = false
    check cs.discoverBodyFloor() == 14

    let rpc = rpcWithChainState(cs)
    # Unretained prefix -> -1 pruned data, not queued for backfill.
    let rPrefix = rpc.rpcErr("getblock", %*[displayHash(hashes[3]), 0])
    check rPrefix.code == -1
    check rPrefix.msg == "Block not available (pruned data)"
    check hashes[3] notin cs.pendingBodyRepairs

    # Retained island body below discoverBodyFloor is still served.
    check rpc.handleMethod("getblock", %*[displayHash(hashes[10]), 0]).kind == JString
    # Contiguous floor body is served.
    check rpc.handleMethod("getblock", %*[displayHash(hashes[14]), 0]).kind == JString

    # Interior hole above discoverFirstBody still enqueues repair.
    let rHole = rpc.rpcErr("getblock", %*[displayHash(hashes[12]), 0])
    check rHole.code == -5
    check rHole.msg == "Block not found"
    check hashes[12] in cs.pendingBodyRepairs
