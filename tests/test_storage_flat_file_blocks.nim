## Flat-file block storage, byte-bounded IBD checkpoints, and clean IBD shutdown tests.
##
## Covers `perf-fix2-nimrod-flat-file-blocks`:
##   1. Block bodies are written once to `blk*.dat` flat files alongside `rev*.dat`,
##      and `cfBlocks` receives 0 body writes on new blocks (`connectBlock`,
##      `connectBlockIBD`, `storeBlock`, `handleReorg`).
##   2. `cs.ibdBatch` byte size over N IBD blocks excludes serialized block bodies.
##   3. `getblock` / `ChainDb.getBlock` round-trips before and after IBD checkpoint,
##      across reorgs, and falls back to pre-existing `cfBlocks` rows on legacy datadirs.
##   4. `Pruner` (`--prune`) unlinks obsolete `blk*.dat` files once all blocks in a
##      file lie at or below `pruneHeight`.
##   5. `connectBlockIBD` triggers a checkpoint flush before `IbdBatchFlushInterval`
##      (2,000 blocks) when `cs.cacheSize * EstimatedEntryBytes >= cs.maxCacheBytes`
##      (or staged `WriteBatch` bytes reach 256 MiB).
##   6. `SIGKILL` (`kill -9`) mid-window recovery after a byte-bounded IBD checkpoint
##      leaves zero connected-without-body holes.
##   7. `flushStateForShutdown` right after IBD clears clean `cs.utxoCache` entries
##      without building a second full-cache `WriteBatch` (`writeSynced` runs once).
##   8. `ChainDb.applyBlock` (and offline-replay `SyncManager.applyBlock` when
##      `chainState == nil`) retries once and calls `abortNode` without committing
##      the tip, UTXO batch, or `bsValidated` index entry—and without clearing
##      staged `BlockFileManager` entries as committed—when `storeBlock` fails.
##
## Command:
##   nim c -r tests/test_storage_flat_file_blocks.nim

import unittest2
import std/[atomics, json, options, os, posix, strutils]
import ../src/consensus/params
import ../src/crypto/hashing
import ../src/mempool/mempool
import ../src/mining/fees
import ../src/network/peermanager
import ../src/network/sync as netsync
import ../src/primitives/[serialize, types]
import ../src/rpc/server
import ../src/storage/[blockstore, chainstate, db, pruner]
import ../src/util/fatal

proc rocksdb_writebatch_data_ffi(b: RocksDbWriteBatchPtr, sz: ptr csize_t): cstring
  {.importc: "rocksdb_writebatch_data", dynlib: LibRocksDb.}

var dirSeq: Atomic[int]
dirSeq.store(0)

proc freshDir(tag: string): string =
  let n = dirSeq.fetchAdd(1)
  result = getTempDir() / ("nimrod_flat_blk_" & tag & "_" &
                           $getCurrentProcessId() & "_" & $n)
  if dirExists(result):
    removeDir(result)

proc cleanDir(p: string) =
  if p.len > 0 and dirExists(p):
    removeDir(p)

proc toHexLower(b: openArray[byte]): string =
  const hx = "0123456789abcdef"
  result = newStringOfCap(b.len * 2)
  for x in b:
    result.add(hx[(x shr 4) and 0xf])
    result.add(hx[x and 0xf])

proc displayHashHex(h: BlockHash): string =
  let raw = array[32, byte](h)
  result = newStringOfCap(64)
  const hx = "0123456789abcdef"
  for i in countdown(31, 0):
    let x = raw[i]
    result.add(hx[(x shr 4) and 0xf])
    result.add(hx[x and 0xf])

proc p2wpkhScript(seed: int): seq[byte] =
  result = newSeq[byte](22)
  result[0] = 0x00
  result[1] = 0x14
  result[2] = byte(seed and 0xff)
  result[3] = byte((seed shr 8) and 0xff)
  result[4] = byte((seed shr 16) and 0xff)
  result[5] = byte((seed shr 24) and 0xff)
  result[21] = 0x5a

proc makeCoinbase(height: int32, numOutputs: int = 1,
                  perOutSat: int64 = 5_000_000_000'i64,
                  witnessPayloadBytes: int = 0,
                  salt: int = 0): Transaction =
  let scriptSig = @[
    byte(0x04),
    byte(height and 0xff),
    byte((height shr 8) and 0xff),
    byte((height shr 16) and 0xff),
    byte((height shr 24) and 0xff),
    byte(salt and 0xff)
  ]
  var outs = newSeqOfCap[TxOut](numOutputs)
  for i in 0 ..< numOutputs:
    outs.add(TxOut(
      value: Satoshi(perOutSat div max(1, numOutputs)),
      scriptPubKey: p2wpkhScript(int(height) * 4096 + salt * 512 + i)))
  var wit: seq[seq[seq[byte]]] = @[]
  if witnessPayloadBytes > 0:
    var payload = newSeq[byte](witnessPayloadBytes)
    for i in 0 ..< witnessPayloadBytes:
      payload[i] = byte((int(height) + i * 7 + salt) and 0xff)
    wit = @[@[payload]]
  Transaction(
    version: 2,
    inputs: @[TxIn(
      prevOut: OutPoint(txid: TxId(default(array[32, byte])), vout: 0xFFFFFFFF'u32),
      scriptSig: scriptSig,
      sequence: 0xFFFFFFFF'u32)],
    outputs: outs,
    witnesses: wit,
    lockTime: 0)

proc makeBlock(prevHash: BlockHash, height: int32,
               numOutputs: int = 1,
               witnessPayloadBytes: int = 0,
               bits: uint32 = 0x207fffff'u32,
               nonce: uint32 = 0,
               salt: int = 0): Block =
  let cb = makeCoinbase(height, numOutputs = numOutputs,
                        witnessPayloadBytes = witnessPayloadBytes,
                        salt = salt)
  let txHashes = @[array[32, byte](cb.txid())]
  Block(
    header: BlockHeader(
      version: 0x20000000'i32,
      prevBlock: prevHash,
      merkleRoot: merkleRoot(txHashes),
      timestamp: 1_700_000_000'u32 + uint32(height * 600 + salt),
      bits: bits,
      nonce: if nonce != 0: nonce else: uint32(height)),
    txs: @[cb])

proc hashOf(blk: Block): BlockHash =
  BlockHash(doubleSha256(serialize(blk.header)))

proc countCfBlocksRows(cs: ChainState): int =
  for (_, _) in cs.db.db.iterCf(cfBlocks):
    inc result

proc writeBatchByteSize(wb: WriteBatch): int =
  when declared(byteSize):
    wb.byteSize()
  else:
    if wb == nil:
      return 0
    var sz: csize_t = 0
    let rawBatch = cast[ptr RocksDbWriteBatchPtr](wb)[]
    discard rocksdb_writebatch_data_ffi(rawBatch, addr sz)
    int(sz)

proc listBlkFiles(blocksDir: string): seq[string] =
  if not dirExists(blocksDir):
    return @[]
  for kind, path in walkDir(blocksDir):
    if kind == pcFile:
      let name = extractFilename(path)
      if name.startsWith("blk") and name.endsWith(".dat"):
        result.add(path)

proc sumBlkFileBytes(blocksDir: string): int64 =
  for p in listBlkFiles(blocksDir):
    result += getFileSize(p)

suite "flat-file block storage, byte-bounded IBD checkpoints, and clean IBD shutdown":

  test "block body is written once to blk*.dat and cfBlocks receives 0 body writes on new blocks":
    let dir = freshDir("once")
    defer: cleanDir(dir)

    let params = regtestParams()
    var cs = newChainState(dir, params)
    defer: cs.close()

    var expectedDiskBytes: int64 = 0
    var hashes: seq[BlockHash] = @[]
    var blocks: seq[Block] = @[]

    let genesis = makeBlock(BlockHash(default(array[32, byte])), 0, witnessPayloadBytes = 512)
    check cs.connectBlock(genesis, 0).isOk
    blocks.add(genesis)
    hashes.add(hashOf(genesis))
    expectedDiskBytes += int64(serialize(genesis).len + StorageHeaderBytes)

    var prev = hashes[0]
    for h in 1'i32 .. 3'i32:
      let blk = makeBlock(prev, h, witnessPayloadBytes = 1024)
      check cs.connectBlock(blk, h).isOk
      blocks.add(blk)
      prev = hashOf(blk)
      hashes.add(prev)
      expectedDiskBytes += int64(serialize(blk).len + StorageHeaderBytes)

    cs.startIBD()
    for h in 4'i32 .. 10'i32:
      let blk = makeBlock(prev, h, witnessPayloadBytes = 2048)
      check cs.connectBlockIBD(blk, h).isOk
      blocks.add(blk)
      prev = hashOf(blk)
      hashes.add(prev)
      expectedDiskBytes += int64(serialize(blk).len + StorageHeaderBytes)
    cs.stopIBD()

    # Side-branch / standalone storeBlock also writes once to blk*.dat (0 cfBlocks rows)
    let sideBlk = makeBlock(hashes[5], 6, witnessPayloadBytes = 768, nonce = 99999'u32, salt = 7)
    let sideHash = hashOf(sideBlk)
    cs.db.storeBlock(sideBlk)
    expectedDiskBytes += int64(serialize(sideBlk).len + StorageHeaderBytes)
    # Idempotent second storeBlock must NOT duplicate bytes in blk*.dat
    cs.db.storeBlock(sideBlk)

    check countCfBlocksRows(cs) == 0
    let blocksDir = dir / "blocks"
    check fileExists(blocksDir / "blk00000.dat")
    check sumBlkFileBytes(blocksDir) == expectedDiskBytes

    for i, h in hashes:
      check cs.db.hasBlockBody(h)
      let got = cs.db.getBlock(h)
      check got.isSome
      check serialize(got.get()) == serialize(blocks[i])

    check cs.db.hasBlockBody(sideHash)
    let gotSide = cs.db.getBlock(sideHash)
    check gotSide.isSome
    check serialize(gotSide.get()) == serialize(sideBlk)

  test "cs.ibdBatch byte size over N blocks excludes block bodies":
    let dir = freshDir("batch_bytes")
    defer: cleanDir(dir)

    var cs = newChainState(dir, regtestParams())
    defer: cs.close()

    let genesis = makeBlock(BlockHash(default(array[32, byte])), 0)
    check cs.connectBlock(genesis, 0).isOk
    var prev = hashOf(genesis)

    cs.startIBD()
    var totalBodyBytes = 0
    for h in 1'i32 .. 20'i32:
      let blk = makeBlock(prev, h, numOutputs = 2, witnessPayloadBytes = 50_000)
      totalBodyBytes += serialize(blk).len
      check cs.connectBlockIBD(blk, h).isOk
      prev = hashOf(blk)

    let batchBytes = writeBatchByteSize(cs.ibdBatch)
    check totalBodyBytes > 1_000_000
    # Batch must hold the UTXO + BlockIndex rows (> 0) and exclude the ~1 MiB of bodies.
    check batchBytes > 0
    check batchBytes < 50_000
    check countCfBlocksRows(cs) == 0

  test "getblock round-trip before and after checkpoint, across reorg, and fallback read on pre-existing cfBlocks rows":
    let dir = freshDir("roundtrip")
    defer: cleanDir(dir)

    let params = regtestParams()
    var hashes: seq[BlockHash] = @[]
    var blocks: seq[Block] = @[]

    block:
      var cs = newChainState(dir, params)
      let genesis = makeBlock(BlockHash(default(array[32, byte])), 0)
      check cs.connectBlock(genesis, 0).isOk
      blocks.add(genesis)
      hashes.add(hashOf(genesis))

      cs.startIBD()
      var prev = hashes[0]
      for h in 1'i32 .. 6'i32:
        let blk = makeBlock(prev, h, numOutputs = 2, witnessPayloadBytes = 1024)
        check cs.connectBlockIBD(blk, h).isOk
        blocks.add(blk)
        prev = hashOf(blk)
        hashes.add(prev)

      # Unflushed mid-window: getblock RPC and ChainDb.getBlock must already read blk*.dat.
      check cs.ibdBatchBlocks == 6
      var mp = newMempool(cs, params, fullRbf = false)
      let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                             peerManager = nil, feeEstimator = newFeeEstimator(),
                             params = params)
      for i in 0 .. 6:
        check cs.db.hasBlockBody(hashes[i])
        let rawHex = rpc.handleMethod("getblock", %*[displayHashHex(hashes[i]), 0]).getStr()
        check rawHex == toHexLower(serialize(blocks[i]))
        let verbose = rpc.handleMethod("getblock", %*[displayHashHex(hashes[i]), 1])
        check verbose["height"].getInt() == i

      # Checkpoint + stopIBD, then reopen from disk.
      cs.flushIBDBatch()
      cs.stopIBD()
      cs.close()

    block:
      var cs = newChainState(dir, params)
      defer: cs.close()
      var mp = newMempool(cs, params, fullRbf = false)
      let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                             peerManager = nil, feeEstimator = newFeeEstimator(),
                             params = params)

      # Post-checkpoint + restart round-trip.
      for i in 0 .. 6:
        let rawHex = rpc.handleMethod("getblock", %*[displayHashHex(hashes[i]), 0]).getStr()
        check rawHex == toHexLower(serialize(blocks[i]))

      # Connect active blocks 7..8, then reorg onto heavier fork 7b..9b.
      let blk7a = makeBlock(hashes[6], 7, salt = 1)
      check cs.connectBlock(blk7a, 7).isOk
      let h7a = hashOf(blk7a)
      let blk8a = makeBlock(h7a, 8, salt = 1)
      check cs.connectBlock(blk8a, 8).isOk
      let h8a = hashOf(blk8a)

      let blk7b = makeBlock(hashes[6], 7, nonce = 7001'u32, salt = 2)
      let blk8b = makeBlock(hashOf(blk7b), 8, nonce = 8001'u32, salt = 2)
      let blk9b = makeBlock(hashOf(blk8b), 9, nonce = 9001'u32, salt = 2)

      let okValidate = proc(b: Block, pIdx: BlockIndex): tuple[ok: bool, err: string] {.gcsafe, raises: [].} =
        (ok: true, err: "")
      let okHook = proc(b: Block, h: int32): tuple[ok: bool, err: string] {.gcsafe, raises: [].} =
        (ok: true, err: "")
      var discTxs: seq[Transaction] = @[]
      var connBlks: seq[Block] = @[]
      check cs.acceptSideBranchBlock(blk7b, okValidate, okHook, okHook, discTxs, connBlks).outcome == sboSideBranch
      check cs.acceptSideBranchBlock(blk8b, okValidate, okHook, okHook, discTxs, connBlks).outcome == sboSideBranch
      check cs.acceptSideBranchBlock(blk9b, okValidate, okHook, okHook, discTxs, connBlks).outcome == sboReorged
      check cs.bestHeight == 9
      check cs.bestBlockHash == hashOf(blk9b)

      # Both promoted fork blocks and disconnected old-chain blocks remain readable via getblock,
      # with 0 rows written to cfBlocks.
      for (b, h) in [(blk7a, h7a), (blk8a, h8a),
                     (blk7b, hashOf(blk7b)), (blk8b, hashOf(blk8b)), (blk9b, hashOf(blk9b))]:
        let gotHex = rpc.handleMethod("getblock", %*[displayHashHex(h), 0]).getStr()
        check gotHex == toHexLower(serialize(b))
      check countCfBlocksRows(cs) == 0

      # Fallback read on a pre-existing cfBlocks row (simulating a legacy datadir row
      # that has no blk*.dat coordinates).
      let legacyBlk = makeBlock(hashes[6], 7, nonce = 424242'u32, salt = 99)
      let legacyHash = hashOf(legacyBlk)
      cs.db.db.put(cfBlocks, blockKey(array[32, byte](legacyHash)), serialize(legacyBlk))
      cs.db.putBlockIndexHashOnly(BlockIndex(
        hash: legacyHash,
        height: 7,
        status: bsDataStored,
        prevHash: hashes[6],
        header: legacyBlk.header,
        totalWork: cs.totalWork,
        undoPos: FlatFilePos(fileNum: -1, pos: -1),
        failureFlags: BLOCK_NO_FAILURE,
        sequenceId: 0,
        nTx: int32(legacyBlk.txs.len)))

      check cs.db.hasBlockBody(legacyHash)
      let legacyGot = cs.db.getBlock(legacyHash)
      check legacyGot.isSome
      check serialize(legacyGot.get()) == serialize(legacyBlk)
      let legacyHex = rpc.handleMethod("getblock", %*[displayHashHex(legacyHash), 0]).getStr()
      check legacyHex == toHexLower(serialize(legacyBlk))

      # Foreign/stale dataPos (e.g. copied from another datadir on snapshot
      # activation) must report hasBlockBody == false and getBlock == none.
      when compiles(BlockIndex().dataPos):
        let unstoredBlk = makeBlock(hashes[6], 7, witnessPayloadBytes = 256, nonce = 54321'u32, salt = 88)
        let unstoredHash = hashOf(unstoredBlk)
        cs.db.putBlockIndexHashOnly(BlockIndex(
          hash: unstoredHash,
          height: 7,
          status: bsValidated,
          prevHash: hashes[6],
          header: unstoredBlk.header,
          totalWork: cs.totalWork,
          undoPos: FlatFilePos(fileNum: -1, pos: -1),
          failureFlags: BLOCK_NO_FAILURE,
          sequenceId: 0,
          nTx: int32(unstoredBlk.txs.len),
          dataPos: FlatFilePos(fileNum: 0, pos: int32(StorageHeaderBytes))))
        check not cs.db.hasBlockBody(unstoredHash)
        check cs.db.getBlock(unstoredHash).isNone

  test "--prune unlinks blk*.dat files once all blocks in a file are pruned":
    let dir = freshDir("prune_unlink")
    defer: cleanDir(dir)

    let params = regtestParams()
    var cs = newChainState(dir / "cs", params)
    defer: cs.close()
    let bfm = newBlockFileManager(dir, params, cs.db.db)
    defer: bfm.close()

    when compiles((cs.db.blockMgr.maxBlockfileSize = 32 * 1024)):
      cs.db.blockMgr.maxBlockfileSize = 32 * 1024

    var hashes: seq[BlockHash] = @[]
    var prev = BlockHash(default(array[32, byte]))
    for h in 0'i32 .. 360'i32:
      let blk = makeBlock(prev, h, witnessPayloadBytes = 1024)
      check cs.connectBlock(blk, h).isOk
      prev = hashOf(blk)
      hashes.add(prev)

    let blocksDir = dir / "cs" / "blocks"
    check countCfBlocksRows(cs) == 0
    check fileExists(blocksDir / "blk00000.dat")
    check fileExists(blocksDir / "blk00001.dat")
    let filesBefore = listBlkFiles(blocksDir)
    check filesBefore.len >= 4

    let p = newPruner(cs, bfm, params, 550)
    # Usage estimator must reflect blk*.dat bytes even with empty cfBlocks.
    check p.estimateCurrentUsage() >= uint64(sumBlkFileBytes(blocksDir))

    let prunedTo = p.pruneToHeight(70)
    check prunedTo == 70'i32

    # blk00000.dat (~27 blocks <= h=26) and blk00001.dat (~27 blocks <= h=54)
    # lie strictly below pruneHeight=70 and must be physically unlinked.
    check not fileExists(blocksDir / "blk00000.dat")
    check not fileExists(blocksDir / "blk00001.dat")
    check listBlkFiles(blocksDir).len < filesBefore.len

    for h in 0'i32 .. prunedTo:
      check not cs.db.hasBlockBody(hashes[h])
      check cs.db.getBlock(hashes[h]).isNone

    for h in (prunedTo + 1) .. 360'i32:
      check cs.db.hasBlockBody(hashes[h])
      check cs.db.getBlock(hashes[h]).isSome

  test "connectBlockIBD flushes before 2,000 blocks when maxCacheBytes is reached":
    let dirSmall = freshDir("ibd_byte_bound")
    let dirRef = freshDir("ibd_ref")
    defer:
      cleanDir(dirSmall)
      cleanDir(dirRef)

    let params = regtestParams()
    var cs = newChainState(dirSmall, params)
    var csRef = newChainState(dirRef, params)
    defer:
      cs.close()
      csRef.close()

    # 4 MiB cache ceiling (~12,483 entries at 336 B/entry).
    cs.maxCacheBytes = 4 * 1024 * 1024

    let genesis = makeBlock(BlockHash(default(array[32, byte])), 0)
    check cs.connectBlock(genesis, 0).isOk
    check csRef.connectBlock(genesis, 0).isOk

    cs.startIBD()
    csRef.startIBD()

    var prev = hashOf(genesis)
    # 80 blocks * 200 outputs = 16,000 UTXOs (~5.37 MiB > 4 MiB), well below 2,000 blocks.
    for h in 1'i32 .. 80'i32:
      let blk = makeBlock(prev, h, numOutputs = 200)
      check cs.connectBlockIBD(blk, h).isOk
      check csRef.connectBlockIBD(blk, h).isOk
      prev = hashOf(blk)

    # Checkpoint must have fired mid-window (~h=63), persisting to RocksDB and evicting cache.
    check cs.db.bestHeight >= 60'i32
    check cs.ibdBatchBlocks < 80
    check cs.cacheSize * EstimatedEntryBytes <= cs.maxCacheBytes

    let infoSmall = cs.computeUtxoSetInfo(cshtHashSerialized)
    let infoRef = csRef.computeUtxoSetInfo(cshtHashSerialized)
    check infoSmall.txOuts == 16_000'u64
    check infoSmall.hashSerialized == infoRef.hashSerialized

  test "kill -9 mid-window recovery leaves no connected-without-body hole":
    let dir = freshDir("sigkill_ibd")
    let dirRef = freshDir("sigkill_ref")
    defer:
      cleanDir(dir)
      cleanDir(dirRef)

    let params = regtestParams()
    flushFile(stdout)
    flushFile(stderr)
    let pid = fork()
    doAssert pid >= 0, "fork() failed"
    if pid == 0:
      var cs = newChainState(dir, params)
      cs.maxCacheBytes = 4 * 1024 * 1024
      # Suppress periodic flushAllColumnFamilies so ONLY writeSynced + blk*.dat provide durability.
      cs.ibdDiskFlushInterval = 100_000
      let genesis = makeBlock(BlockHash(default(array[32, byte])), 0)
      doAssert cs.connectBlock(genesis, 0).isOk
      cs.startIBD()
      var prev = hashOf(genesis)
      for h in 1'i32 .. 80'i32:
        let blk = makeBlock(prev, h, numOutputs = 200, witnessPayloadBytes = 512)
        doAssert cs.connectBlockIBD(blk, h).isOk
        prev = hashOf(blk)
      # Hard kill -9 mid-window (after ~h=63 checkpoint, with ~17 unflushed blocks).
      discard posix.kill(posix.getpid(), posix.SIGKILL)
      exitnow(1)

    var status: cint = 0
    discard waitpid(pid, status, 0)
    check WIFSIGNALED(status)
    check WTERMSIG(status) == posix.SIGKILL

    # Recover and audit every connected height: zero missing bodies, zero cfBlocks rows.
    var csRec = newChainState(dir, params)
    defer: csRec.close()
    check csRec.bestHeight >= 60'i32
    check csRec.bestHeight < 80'i32
    check countCfBlocksRows(csRec) == 0

    let audit = auditRetainedBodies(csRec.db, csRec.bestHeight)
    check audit.floor == 0
    check audit.holeCount == 0
    for h in 0'i32 .. csRec.bestHeight:
      let bhOpt = csRec.db.getBlockHashByHeight(h)
      check bhOpt.isSome
      check csRec.db.hasBlockBody(bhOpt.get())
      let blkOpt = csRec.db.getBlock(bhOpt.get())
      check blkOpt.isSome
      check hashOf(blkOpt.get()) == bhOpt.get()

    # Replay remaining blocks up to 90 and verify exact UTXO hash parity with a clean chain.
    var csRef = newChainState(dirRef, params)
    defer: csRef.close()
    let genesis = makeBlock(BlockHash(default(array[32, byte])), 0)
    check csRef.connectBlock(genesis, 0).isOk
    csRef.startIBD()
    csRec.startIBD()
    var prev = hashOf(genesis)
    for h in 1'i32 .. 90'i32:
      let blk = makeBlock(prev, h, numOutputs = 200, witnessPayloadBytes = 512)
      check csRef.connectBlockIBD(blk, h).isOk
      if h > csRec.bestHeight:
        check csRec.connectBlockIBD(blk, h).isOk
      prev = hashOf(blk)
    csRef.flushStateForShutdown()
    csRec.flushStateForShutdown()

    let infoRec = csRec.computeUtxoSetInfo(cshtHashSerialized)
    let infoRef = csRef.computeUtxoSetInfo(cshtHashSerialized)
    check infoRec.height == 90
    check infoRec.txOuts == infoRef.txOuts
    check infoRec.hashSerialized == infoRef.hashSerialized

  test "flushStateForShutdown after IBD clears clean utxoCache without a second writeSynced":
    let dir = freshDir("shutdown_ibd")
    defer: cleanDir(dir)

    let params = regtestParams()
    var writeSyncCount {.global.}: Atomic[int]
    writeSyncCount.store(0)

    block:
      var cs = newChainState(dir, params)
      let genesis = makeBlock(BlockHash(default(array[32, byte])), 0)
      check cs.connectBlock(genesis, 0).isOk
      cs.startIBD()
      var prev = hashOf(genesis)
      for h in 1'i32 .. 25'i32:
        let blk = makeBlock(prev, h, numOutputs = 20)
        check cs.connectBlockIBD(blk, h).isOk
        prev = hashOf(blk)
      check cs.cacheSize == 500

      dbFaultHook = proc(op: DbFaultOp, cf: ColumnFamily): bool {.gcsafe, raises: [].} =
        if op == dfoWriteSync:
          discard writeSyncCount.fetchAdd(1)
        false
      defer: dbFaultHook = nil

      cs.flushStateForShutdown()
      check cs.cacheSize == 0
      # Only stopIBD -> flushIBDBatch's writeSynced ran; no redundant full-cache WriteBatch!
      check writeSyncCount.load() == 1
      cs.close()

    block:
      var cs2 = newChainState(dir, params)
      defer: cs2.close()
      check cs2.bestHeight == 25
      let info = cs2.computeUtxoSetInfo(cshtHashSerialized)
      check info.txOuts == 500'u64

  test "ChainDb.applyBlock aborts without advancing tip or clearing staged entries when storeBlock fails":
    resetFatalForTest()
    defer: resetFatalForTest()

    let dir = freshDir("apply_block_fail")
    let dirOff = freshDir("sync_offline_apply_fail")
    let dirPm = freshDir("sync_offline_pm")
    defer:
      cleanDir(dir)
      cleanDir(dirOff)
      cleanDir(dirPm)

    # 1. Direct ChainDb.applyBlock path
    let genesis = makeBlock(BlockHash(default(array[32, byte])), 0, witnessPayloadBytes = 256)
    let genesisHash = hashOf(genesis)
    let blk1 = makeBlock(genesisHash, 1, numOutputs = 2, witnessPayloadBytes = 512)
    let h1 = hashOf(blk1)

    block:
      var cdb = openChainDb(dir)
      defer: cdb.close()

      cdb.applyBlock(genesis, 0)
      check cdb.bestHeight == 0
      check cdb.bestBlockHash == genesisHash

      # Stage an uncommitted BlockIndexEntry so a bogus clearStagedAfterCommit is caught.
      let pendingBatch = cdb.db.newWriteBatch()
      defer: pendingBatch.destroy()
      let stagedBlk = makeBlock(genesisHash, 99, witnessPayloadBytes = 128, nonce = 77777'u32, salt = 55)
      let stagedHash = hashOf(stagedBlk)
      when compiles(cdb.blockMgr):
        let stagedPos = storeBlock(cdb.blockMgr, stagedBlk, 99, pendingBatch)
        check stagedPos.isSome
        check getBlockIndex(cdb.blockMgr, stagedHash).isSome
        cdb.blockMgr.maxBlockfileSize = 64

      # Replace the next target flat file (blk00001.dat) with a directory so open() fails
      # deterministically (EISDIR) on both attempt 1 and retry attempt 2 regardless of uid.
      createDir(dir / "blocks" / "blk00001.dat")

      cdb.applyBlock(blk1, 1)

      check isFatal()
      check cdb.bestHeight == 0
      check cdb.bestBlockHash == genesisHash
      check cdb.getBlockIndex(h1).isNone
      check cdb.getBlockHashByHeight(1).isNone
      check cdb.getUtxo(OutPoint(txid: blk1.txs[0].txid(), vout: 0)).isNone
      when compiles(cdb.blockMgr):
        check getBlockIndex(cdb.blockMgr, stagedHash).isSome

      # Even after clearing the filesystem obstruction, a latched node must not advance.
      removeDir(dir / "blocks" / "blk00001.dat")
      cdb.applyBlock(blk1, 1)
      check cdb.bestHeight == 0
      check cdb.bestBlockHash == genesisHash

    block:
      var cdb2 = openChainDb(dir)
      defer: cdb2.close()
      check cdb2.bestHeight == 0
      check cdb2.bestBlockHash == genesisHash
      check cdb2.getBlockIndex(h1).isNone

    # 2. Offline-replay SyncManager.applyBlock path (chainState == nil)
    resetFatalForTest()
    block:
      let params = regtestParams()
      var cdbOff = openChainDb(dirOff)
      defer: cdbOff.close()
      createDir(dirPm)
      let pm = newPeerManager(params, 8, 2, 117, dirPm)
      let sm = netsync.newSyncManager(pm, cdbOff, params, chainState = nil)

      let regGen = buildGenesisBlock(params)
      cdbOff.applyBlock(regGen, 0)
      sm.chainTip = params.genesisBlockHash
      sm.chainTipHeight = 0
      check cdbOff.bestHeight == 0

      let cb1 = Transaction(
        version: 2,
        inputs: @[TxIn(
          prevOut: OutPoint(txid: TxId(default(array[32, byte])), vout: 0xFFFFFFFF'u32),
          scriptSig: @[byte(0x51), byte(0x00), byte(0x01)],
          sequence: 0xFFFFFFFF'u32)],
        outputs: @[TxOut(value: Satoshi(5_000_000_000'i64), scriptPubKey: @[byte(0x51)])],
        witnesses: @[],
        lockTime: 0)
      var hdr1 = BlockHeader(
        version: 0x20000000'i32,
        prevBlock: params.genesisBlockHash,
        merkleRoot: merkleRoot(@[array[32, byte](cb1.txid())]),
        timestamp: regGen.header.timestamp + 600,
        bits: 0x207fffff'u32,
        nonce: 0)
      while not netsync.validateHeaderPoW(hdr1):
        inc hdr1.nonce
      let regBlk1 = Block(header: hdr1, txs: @[cb1])
      let regH1 = hashOf(regBlk1)

      when compiles(cdbOff.blockMgr):
        cdbOff.blockMgr.maxBlockfileSize = 64
      createDir(dirOff / "blocks" / "blk00001.dat")

      check not netsync.applyBlock(sm, regBlk1, 1)
      check isFatal()
      check sm.lastApplyError.startsWith(fatalErrorToken)
      check sm.chainTipHeight == 0
      check sm.chainTip == params.genesisBlockHash
      check cdbOff.bestHeight == 0
      check cdbOff.bestBlockHash == params.genesisBlockHash
      check cdbOff.getBlockIndex(regH1).isNone
