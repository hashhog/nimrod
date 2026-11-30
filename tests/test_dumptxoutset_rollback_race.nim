## Regression tests for dumptxoutset rollback concurrency & IBD-batch races (DUMP-RB2).
##
## Covers:
## 1. `dumptxoutset` with `targetHeight < originalTipHeight` holds `ChainLock`
##    across the entire `disconnect -> openConsistentSnapshot -> writeUtxoSnapshot
##    -> reapplyAll` window so concurrent P2P block sync / `connectBlock` cannot
##    advance or fork the rewound chainstate mid-dump and break `reapplyAll`.
## 2. `dumptxoutset` rollback stalled writing through a POSIX FIFO (`<path>.incomplete`)
##    blocks a competing sibling block until the snapshot finishes and `reapplyAll`
##    restores the original tip (mirrors `dumptxoutset-rollback-sweep.py` `race`).
## 3. `dumptxoutset` rollback flushes an active `cs.ibdMode` batch BEFORE collecting
##    `disconnectOrder` and calling `disconnectBlock`, so `openConsistentSnapshot`
##    does not replay unflushed IBD coin puts over the disconnected chainstate.
## 4. Chain-management RPCs (`invalidateblock`) serialize behind an active rollback
##    dump, and `activateBestChain` re-checks `isBlockSubmissionPaused()` after
##    acquiring `lockChainScope(cs)`.
## 5. `dumptxoutset ... latest` (`disconnectOrder.len == 0`) and `gettxoutsetinfo`
##    still release `ChainLock` during their RocksDB snapshot walk.

import unittest2
import std/[options, os, json, atomics, times, monotimes]
from std/posix import nil
import ../src/consensus/[params, validation, chain]
from ../src/network/sync import validateHeaderPoW
import ../src/storage/[chainstate, snapshot, chain_lock]
import ../src/primitives/[types, serialize]
import ../src/crypto/hashing
import ../src/mempool/mempool
import ../src/mining/fees
import ../src/rpc/server

when not defined(nimrodRaceHooks):
  {.error: "compile with -d:nimrodRaceHooks".}

proc rbHashOf(h: BlockHeader): BlockHash =
  BlockHash(doubleSha256(serialize(h)))

proc rbHexOf(data: openArray[byte]): string =
  const hx = "0123456789abcdef"
  result = newStringOfCap(data.len * 2)
  for b in data:
    result.add(hx[(b shr 4) and 0xf])
    result.add(hx[b and 0xf])

proc rbDisplayHex(a: array[32, byte]): string =
  const hx = "0123456789abcdef"
  result = newStringOfCap(64)
  for i in countdown(31, 0):
    let b = a[i]
    result.add(hx[(b shr 4) and 0xf])
    result.add(hx[b and 0xf])

proc rbMineBlock(prevHash: BlockHash, height: int32, ts: uint32,
                 extraTag: byte = 0'u8, extraTxs: seq[Transaction] = @[]): Block =
  var scriptSig = encodeBip34Height(height)
  scriptSig.add(0x02'u8)
  scriptSig.add(extraTag)
  scriptSig.add(0xaa'u8)
  let cb = Transaction(
    version: 1,
    inputs: @[TxIn(
      prevOut: OutPoint(txid: TxId(default(array[32, byte])), vout: 0xFFFFFFFF'u32),
      scriptSig: scriptSig,
      sequence: 0xFFFFFFFF'u32)],
    outputs: @[TxOut(value: Satoshi(50_0000_0000'i64), scriptPubKey: @[0x51'u8])],
    witnesses: @[],
    lockTime: 0)
  var txs = @[cb]
  for tx in extraTxs:
    txs.add(tx)
  var txids: seq[array[32, byte]] = @[]
  for tx in txs:
    txids.add(array[32, byte](tx.txid()))
  var hdr = BlockHeader(
    version: 4,
    prevBlock: prevHash,
    merkleRoot: merkleRoot(txids),
    timestamp: ts,
    bits: 0x207fffff'u32,
    nonce: 0)
  while not validateHeaderPoW(hdr):
    hdr.nonce += 1
  Block(header: hdr, txs: txs)

proc rbWaitFlag(f: var Atomic[bool], timeoutMs: int): bool =
  let deadline = epochTime() + timeoutMs.float / 1000.0
  while not f.load(moAcquire):
    if epochTime() > deadline:
      return false
    sleep(1)
  true

var rbParked: Atomic[bool]
var rbRelease: Atomic[bool]
var rbParkedOnce: Atomic[bool]
var rbParkTimedOut: Atomic[bool]

proc rbParkHook(point: string, hash: BlockHash) {.nimcall, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    if point != "utxo.walk":
      return
    if rbParkedOnce.exchange(true, moAcquireRelease):
      return
    rbParked.store(true, moRelease)
    if not rbWaitFlag(rbRelease, 5_000):
      rbParkTimedOut.store(true, moRelease)

proc rbResetPark() =
  rbParked.store(false, moRelease)
  rbRelease.store(false, moRelease)
  rbParkedOnce.store(false, moRelease)
  rbParkTimedOut.store(false, moRelease)
  raceHook = rbParkHook

type
  RbRpcCallArg = object
    rpc: RpcServer
    methodName: string
    paramsJson: string
    resJson: string
    errMsg: string
    done: Atomic[bool]

proc rbRpcThread(arg: ptr RbRpcCallArg) {.thread.} =
  {.cast(gcsafe).}:
    try:
      arg.resJson = $arg.rpc.handleMethod(arg.methodName, parseJson(arg.paramsJson))
    except CatchableError as e:
      arg.errMsg = e.msg
    except Exception as e:
      arg.errMsg = "defect: " & e.msg
  arg.done.store(true, moRelease)

type
  RbContenderArg = object
    cs: ChainState
    blk: Block
    targetAt: int32
    connectHeight: int32
    releaseGate: ptr Atomic[bool]
    enteredBeforeRelease: Atomic[bool]
    observedHeight: Atomic[int32]
    done: Atomic[bool]

proc rbContenderThread(arg: ptr RbContenderArg) {.thread.} =
  {.cast(gcsafe).}:
    var cs = arg.cs
    withChainLock(cs):
      let beforeRelease = not arg.releaseGate[].load(moAcquire)
      arg.enteredBeforeRelease.store(beforeRelease, moRelease)
      arg.observedHeight.store(cs.bestHeight, moRelease)
      if cs.bestHeight == arg.targetAt:
        discard cs.connectBlock(arg.blk, arg.connectHeight)
  arg.done.store(true, moRelease)

when declared(activateBestChain):
  type
    RbActivateArg = object
      rpc: RpcServer
      done: Atomic[bool]

  proc rbActivateThread(arg: ptr RbActivateArg) {.thread.} =
    {.cast(gcsafe).}:
      arg.rpc.activateBestChain()
    arg.done.store(true, moRelease)

suite "dumptxoutset rollback concurrency and IBD-batch safety":

  test "dumptxoutset rollback holds chain lock across snapshot write and reapplyAll":
    let testDir = getTempDir() / ("nimrod_dumptxo_rb_lock_" & $posix.getpid())
    removeDir(testDir)
    createDir(testDir)
    let dbDir = testDir / "cs"
    createDir(dbDir)
    var p = regtestParams()
    var cs = newChainState(dbDir, p)
    let mp = newMempool(cs, p)
    let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = p)
    var dumpThr: Thread[ptr RbRpcCallArg]
    var dumpStarted = false
    var contThr: Thread[ptr RbContenderArg]
    var contStarted = false
    let dumpArg = createShared(RbRpcCallArg)
    let contArg = createShared(RbContenderArg)
    defer:
      rbRelease.store(true, moRelease)
      if dumpStarted:
        joinThread(dumpThr)
      if contStarted:
        joinThread(contThr)
      raceHook = nil
      freeShared(dumpArg)
      freeShared(contArg)
      cs.close()
      try: removeDir(testDir) except OSError: discard

    doAssert cs.connectBlock(buildGenesisBlock(p), 0'i32).isOk
    var hashes = @[p.genesisBlockHash]
    var blks: seq[Block] = @[buildGenesisBlock(p)]
    var expect3: tuple[coinsWritten: uint64, baseHash: BlockHash,
                       baseHeight: int32, txoutsetHash: array[32, byte]]
    var ts = 1_700_000_000'u32
    for h in 1'i32 .. 5'i32:
      ts += 600
      let b = rbMineBlock(hashes[^1], h, ts)
      doAssert cs.connectBlock(b, h).isOk
      blks.add(b)
      hashes.add(rbHashOf(b.header))
      if h == 3'i32:
        expect3 = createSnapshot(cs, testDir / "expect3.dat", p)

    rbResetPark()
    let outPath = testDir / "rb3.dat"
    dumpArg.rpc = rpc
    dumpArg.methodName = "dumptxoutset"
    dumpArg.paramsJson = $(%*[outPath, "rollback", {"rollback": %3}])
    dumpArg.done.store(false, moRelease)
    createThread(dumpThr, rbRpcThread, dumpArg)
    dumpStarted = true

    doAssert rbWaitFlag(rbParked, 5_000), "rollback dump never reached utxo.walk"

    # Simulate P2P sync (`connectStoredBlocks`) attempting to acquire ChainLock
    # and reconnect block 4 while the snapshot write is still parked.
    contArg.cs = cs
    contArg.blk = blks[4]
    contArg.targetAt = 3'i32
    contArg.connectHeight = 4'i32
    contArg.releaseGate = addr rbRelease
    contArg.enteredBeforeRelease.store(false, moRelease)
    contArg.observedHeight.store(-1'i32, moRelease)
    contArg.done.store(false, moRelease)
    createThread(contThr, rbContenderThread, contArg)
    contStarted = true

    let waitStart = getMonoTime()
    while inMilliseconds(getMonoTime() - waitStart) < 250:
      if cs.chainLock.waiterCount() > 0 or contArg.done.load(moAcquire):
        break
      sleep(2)
    # Give an unblocked contender (on broken master) a moment to finish mutating.
    sleep(20)

    rbRelease.store(true, moRelease)
    joinThread(dumpThr)
    dumpStarted = false
    joinThread(contThr)
    contStarted = false

    check not rbParkTimedOut.load(moAcquire)
    check not contArg.enteredBeforeRelease.load(moAcquire)
    check contArg.observedHeight.load(moAcquire) == 5'i32
    check dumpArg.errMsg == ""
    if dumpArg.errMsg == "":
      let res = parseJson(dumpArg.resJson)
      check res["base_height"].getInt() == 3
      check res["base_hash"].getStr() == rbDisplayHex(array[32, byte](hashes[3]))
      check res["coins_written"].getBiggestInt() == int64(expect3.coinsWritten)
      check res["txoutset_hash"].getStr() == rbDisplayHex(expect3.txoutsetHash)
    check cs.bestHeight == 5'i32
    check cs.bestBlockHash == hashes[5]
    check not rpc.isBlockSubmissionPaused()

  test "dumptxoutset rollback through a stalled FIFO blocks competing fork blocks until restore":
    let testDir = getTempDir() / ("nimrod_dumptxo_rb_fifo_" & $posix.getpid())
    removeDir(testDir)
    createDir(testDir)
    let dbDir = testDir / "cs"
    createDir(dbDir)
    var p = regtestParams()
    p.coinbaseMaturity = 1
    var cs = newChainState(dbDir, p)
    let mp = newMempool(cs, p)
    let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = p)
    var dumpThr: Thread[ptr RbRpcCallArg]
    var dumpStarted = false
    var contThr: Thread[ptr RbContenderArg]
    var contStarted = false
    var fifoFd: cint = -1
    var drainGate: Atomic[bool]
    drainGate.store(false, moRelease)
    let dumpArg = createShared(RbRpcCallArg)
    let contArg = createShared(RbContenderArg)
    defer:
      drainGate.store(true, moRelease)
      if fifoFd >= 0:
        var buf: array[16384, byte]
        while dumpStarted and not dumpArg.done.load(moAcquire):
          discard posix.read(fifoFd, addr buf[0], buf.len)
          sleep(1)
        discard posix.close(fifoFd)
        fifoFd = -1
      if dumpStarted:
        joinThread(dumpThr)
      if contStarted:
        joinThread(contThr)
      freeShared(dumpArg)
      freeShared(contArg)
      cs.close()
      try: removeDir(testDir) except OSError: discard

    doAssert cs.connectBlock(buildGenesisBlock(p), 0'i32).isOk
    var hashes = @[p.genesisBlockHash]
    var blks = @[buildGenesisBlock(p)]
    var ts = 1_700_010_000'u32

    # Block 1: mature coinbase for fan-out.
    ts += 600
    let b1 = rbMineBlock(hashes[^1], 1'i32, ts)
    doAssert cs.connectBlock(b1, 1'i32).isOk
    blks.add(b1)
    hashes.add(rbHashOf(b1.header))

    # Block 2: fan-out 4,000 outputs (~160 KiB > 64 KiB pipe buffer so FIFO write blocks).
    const NFan = 4000
    let perOut = (50_0000_0000'i64 - 100_000'i64) div NFan
    var fanOuts = newSeq[TxOut](NFan)
    for i in 0 ..< NFan:
      var spk = newSeq[byte](34)
      spk[0] = 0x51'u8
      spk[1] = 0x20'u8
      spk[2] = byte(i and 0xff)
      spk[3] = byte((i shr 8) and 0xff)
      spk[33] = 0x75'u8
      fanOuts[i] = TxOut(value: Satoshi(perOut), scriptPubKey: spk)
    let fanTx = Transaction(
      version: 2,
      inputs: @[TxIn(prevOut: OutPoint(txid: b1.txs[0].txid(), vout: 0),
                     scriptSig: @[], sequence: 0xFFFFFFFE'u32)],
      outputs: fanOuts,
      witnesses: @[],
      lockTime: 0)
    ts += 600
    let b2 = rbMineBlock(hashes[^1], 2'i32, ts, extraTxs = @[fanTx])
    doAssert cs.connectBlock(b2, 2'i32).isOk
    blks.add(b2)
    hashes.add(rbHashOf(b2.header))

    var expect3: tuple[coinsWritten: uint64, baseHash: BlockHash,
                       baseHeight: int32, txoutsetHash: array[32, byte]]
    for h in 3'i32 .. 5'i32:
      ts += 600
      let b = rbMineBlock(hashes[^1], h, ts)
      doAssert cs.connectBlock(b, h).isOk
      blks.add(b)
      hashes.add(rbHashOf(b.header))
      if h == 3'i32:
        expect3 = createSnapshot(cs, testDir / "expect3.dat", p)

    # Competing sibling of block 4 (child of block 3, like S111 in rollback sweep).
    let sibling4 = rbMineBlock(hashes[3], 4'i32, blks[3].header.timestamp + 7, extraTag = 0x99'u8)

    let outPath = testDir / "fifo-rb.dat"
    let tmpPath = outPath & ".incomplete"
    doAssert posix.mkfifo(tmpPath.cstring, 0o600) == 0
    fifoFd = posix.open(tmpPath.cstring, posix.O_RDONLY or posix.O_NONBLOCK)
    doAssert fifoFd >= 0

    dumpArg.rpc = rpc
    dumpArg.methodName = "dumptxoutset"
    dumpArg.paramsJson = $(%*[outPath, "rollback", {"rollback": %3}])
    dumpArg.done.store(false, moRelease)
    createThread(dumpThr, rbRpcThread, dumpArg)
    dumpStarted = true

    # Wait until the writer has pushed bytes into the FIFO and filled the pipe.
    var sawData = false
    var captured: seq[byte] = @[]
    var probe: array[64, byte]
    let stallDeadline = getMonoTime() + initDuration(seconds = 5)
    while getMonoTime() < stallDeadline and not dumpArg.done.load(moAcquire):
      let n = posix.read(fifoFd, addr probe[0], probe.len)
      if n > 0:
        for i in 0 ..< n:
          captured.add(probe[i])
        sawData = true
        break
      sleep(5)
    check sawData
    # Let the writer fill the remaining kernel pipe buffer and block in write().
    sleep(30)

    contArg.cs = cs
    contArg.blk = sibling4
    contArg.targetAt = 3'i32
    contArg.connectHeight = 4'i32
    contArg.releaseGate = addr drainGate
    contArg.enteredBeforeRelease.store(false, moRelease)
    contArg.observedHeight.store(-1'i32, moRelease)
    contArg.done.store(false, moRelease)
    createThread(contThr, rbContenderThread, contArg)
    contStarted = true

    let w0 = getMonoTime()
    while inMilliseconds(getMonoTime() - w0) < 250:
      if cs.chainLock.waiterCount() > 0 or contArg.done.load(moAcquire):
        break
      sleep(2)
    sleep(20)

    # Now drain the FIFO so writeUtxoSnapshot and reapplyAll complete.
    drainGate.store(true, moRelease)
    var buf: array[16384, byte]
    let drainDeadline = getMonoTime() + initDuration(seconds = 10)
    while getMonoTime() < drainDeadline:
      let n = posix.read(fifoFd, addr buf[0], buf.len)
      if n > 0:
        for i in 0 ..< n:
          captured.add(buf[i])
      elif dumpArg.done.load(moAcquire):
        break
      else:
        sleep(2)

    joinThread(dumpThr)
    dumpStarted = false
    joinThread(contThr)
    contStarted = false

    check not contArg.enteredBeforeRelease.load(moAcquire)
    check contArg.observedHeight.load(moAcquire) == 5'i32
    check dumpArg.errMsg == ""
    if dumpArg.errMsg == "":
      let res = parseJson(dumpArg.resJson)
      check res["base_height"].getInt() == 3
      check res["coins_written"].getBiggestInt() == int64(expect3.coinsWritten)
      check res["txoutset_hash"].getStr() == rbDisplayHex(expect3.txoutsetHash)
    check cs.bestHeight == 5'i32
    check cs.bestBlockHash == hashes[5]
    check cs.getUtxo(OutPoint(txid: sibling4.txs[0].txid(), vout: 0)).isNone

  test "dumptxoutset rollback flushes active ibdMode batch before disconnect and snapshot":
    let testDir = getTempDir() / ("nimrod_dumptxo_rb_ibd_" & $posix.getpid())
    removeDir(testDir)
    createDir(testDir)
    let dbDir = testDir / "cs"
    createDir(dbDir)
    var p = regtestParams()
    var cs = newChainState(dbDir, p)
    let mp = newMempool(cs, p)
    let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = p)
    defer:
      cs.close()
      try: removeDir(testDir) except OSError: discard

    doAssert cs.connectBlock(buildGenesisBlock(p), 0'i32).isOk
    cs.startIBD()
    check cs.ibdMode

    var hashes = @[p.genesisBlockHash]
    var ts = 1_700_020_000'u32
    for h in 1'i32 .. 4'i32:
      ts += 600
      let b = rbMineBlock(hashes[^1], h, ts)
      doAssert cs.connectBlockIBD(b, h).isOk
      let bh = rbHashOf(b.header)
      hashes.add(bh)
      # Provide legacy undo metadata for block 4 so disconnectBlock(4) succeeds
      # while blocks 1..4 are still sitting unflushed inside `cs.ibdBatch`.
      if h == 4'i32:
        cs.db.putUndoData(bh, UndoData())

    check cs.ibdMode
    check cs.ibdBatchBlocks == 4

    let outPath = testDir / "ibd-rb3.dat"
    let res = rpc.handleMethod("dumptxoutset", %*[outPath, "rollback", {"rollback": %3}])
    check not cs.ibdMode
    check res["base_height"].getInt() == 3
    check res["base_hash"].getStr() == rbDisplayHex(array[32, byte](hashes[3]))
    # Genesis coinbase is excluded; heights 1..3 produce exactly 3 coins.
    # If openConsistentSnapshot flushed ibdBatch AFTER disconnectBlock(4),
    # block 4's coinbase was re-inserted into cfUtxo and coins_written became 4.
    check res["coins_written"].getBiggestInt() == 3
    check cs.bestHeight == 4'i32
    check cs.bestBlockHash == hashes[4]

  test "dumptxoutset rollback serializes invalidateblock and activateBestChain re-checks pause under lock":
    let testDir = getTempDir() / ("nimrod_dumptxo_rb_abc_" & $posix.getpid())
    removeDir(testDir)
    createDir(testDir)
    let dbDir = testDir / "cs"
    createDir(dbDir)
    var p = regtestParams()
    var cs = newChainState(dbDir, p)
    let mp = newMempool(cs, p)
    let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = p)
    var dumpThr: Thread[ptr RbRpcCallArg]
    var dumpStarted = false
    var invThr: Thread[ptr RbRpcCallArg]
    var invStarted = false
    let dumpArg = createShared(RbRpcCallArg)
    let invArg = createShared(RbRpcCallArg)
    defer:
      rbRelease.store(true, moRelease)
      if dumpStarted:
        joinThread(dumpThr)
      if invStarted:
        joinThread(invThr)
      raceHook = nil
      freeShared(dumpArg)
      freeShared(invArg)
      cs.close()
      try: removeDir(testDir) except OSError: discard

    doAssert cs.connectBlock(buildGenesisBlock(p), 0'i32).isOk
    var hashes = @[p.genesisBlockHash]
    var blks = @[buildGenesisBlock(p)]
    var ts = 1_700_030_000'u32
    for h in 1'i32 .. 5'i32:
      ts += 600
      let b = rbMineBlock(hashes[^1], h, ts)
      doAssert cs.connectBlock(b, h).isOk
      blks.add(b)
      hashes.add(rbHashOf(b.header))

    rbResetPark()
    let outPath = testDir / "rb-inv.dat"
    dumpArg.rpc = rpc
    dumpArg.methodName = "dumptxoutset"
    dumpArg.paramsJson = $(%*[outPath, "rollback", {"rollback": %3}])
    dumpArg.done.store(false, moRelease)
    createThread(dumpThr, rbRpcThread, dumpArg)
    dumpStarted = true

    doAssert rbWaitFlag(rbParked, 5_000), "rollback dump never reached utxo.walk"

    # Concurrent invalidateblock(height=2) while rollback dump is parked.
    # Must wait for rollback dump + reapplyAll to finish first.
    invArg.rpc = rpc
    invArg.methodName = "invalidateblock"
    invArg.paramsJson = $(%*[rbDisplayHex(array[32, byte](hashes[2]))])
    invArg.done.store(false, moRelease)
    createThread(invThr, rbRpcThread, invArg)
    invStarted = true

    let w0 = getMonoTime()
    while inMilliseconds(getMonoTime() - w0) < 250:
      if cs.chainLock.waiterCount() > 0 or invArg.done.load(moAcquire):
        break
      sleep(2)
    sleep(20)
    let invFinishedDuringDump = invArg.done.load(moAcquire)

    rbRelease.store(true, moRelease)
    joinThread(dumpThr)
    dumpStarted = false
    joinThread(invThr)
    invStarted = false

    check not invFinishedDuringDump
    check dumpArg.errMsg == ""
    check invArg.errMsg == ""
    # After dump finished (restoring 5) and invalidateblock(2) then ran, tip is 1.
    check cs.bestHeight == 1'i32
    check cs.bestBlockHash == hashes[1]

    # Restore active chain via reconsiderblock(2) back to 5.
    discard rpc.handleMethod("reconsiderblock", %*[rbDisplayHex(array[32, byte](hashes[2]))])
    check cs.bestHeight == 5'i32
    check cs.bestBlockHash == hashes[5]

    when declared(activateBestChain):
      # Direct lockChainScope TOCTOU check on activateBestChain:
      # Submit an equal-work sibling B5 at height 5 (stored as side-branch),
      # mark B5 precious while holding ChainLock, let a worker pass the pre-lock
      # check in activateBestChain and block on lockChainScope, then flip
      # blockSubmissionPaused = true before releasing ChainLock.
      let b5Alt = rbMineBlock(hashes[4], 5'i32, blks[4].header.timestamp + 15, extraTag = 0x77'u8)
      let b5AltHash = rbHashOf(b5Alt.header)
      let subRes = rpc.handleMethod("submitblock", %*[rbHexOf(serialize(b5Alt))])
      check subRes.getStr() == "inconclusive"
      check cs.bestBlockHash == hashes[5]

      var actThr: Thread[ptr RbActivateArg]
      var actStarted = false
      let actArg = createShared(RbActivateArg)
      defer:
        rpc.blockSubmissionPaused = false
        if actStarted:
          joinThread(actThr)
        freeShared(actArg)

      withChainLock(cs):
        doAssert cs.preciousBlock(b5AltHash).isOk
        rpc.blockSubmissionPaused = false
        actArg.rpc = rpc
        actArg.done.store(false, moRelease)
        createThread(actThr, rbActivateThread, actArg)
        actStarted = true
        let wAct = getMonoTime()
        while inMilliseconds(getMonoTime() - wAct) < 500:
          if cs.chainLock.waiterCount() > 0:
            break
          sleep(2)
        check cs.chainLock.waiterCount() > 0
        rpc.blockSubmissionPaused = true

      joinThread(actThr)
      actStarted = false
      # Because activateBestChain re-checked isBlockSubmissionPaused() after
      # acquiring lockChainScope(cs), it did NOT switch away from hashes[5].
      check cs.bestBlockHash == hashes[5]

      # Negative control: once unpaused, activateBestChain switches to b5AltHash.
      rpc.blockSubmissionPaused = false
      rpc.activateBestChain()
      check cs.bestBlockHash == b5AltHash

  test "dumptxoutset latest and gettxoutsetinfo still release chain lock during snapshot walk":
    let testDir = getTempDir() / ("nimrod_dumptxo_latest_unlocked_" & $posix.getpid())
    removeDir(testDir)
    createDir(testDir)
    let dbDir = testDir / "cs"
    createDir(dbDir)
    var p = regtestParams()
    var cs = newChainState(dbDir, p)
    let mp = newMempool(cs, p)
    let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = p)
    var walkThr: Thread[ptr RbRpcCallArg]
    var walkStarted = false
    let walkArg = createShared(RbRpcCallArg)
    defer:
      rbRelease.store(true, moRelease)
      if walkStarted:
        joinThread(walkThr)
      raceHook = nil
      freeShared(walkArg)
      cs.close()
      try: removeDir(testDir) except OSError: discard

    doAssert cs.connectBlock(buildGenesisBlock(p), 0'i32).isOk
    var hashes = @[p.genesisBlockHash]
    var ts = 1_700_040_000'u32
    for h in 1'i32 .. 3'i32:
      ts += 600
      let b = rbMineBlock(hashes[^1], h, ts)
      doAssert cs.connectBlock(b, h).isOk
      hashes.add(rbHashOf(b.header))

    # 1. dumptxoutset latest walks off the chain lock.
    ts += 600
    let b4 = rbMineBlock(hashes[^1], 4'i32, ts)
    rbResetPark()
    walkArg.rpc = rpc
    walkArg.methodName = "dumptxoutset"
    walkArg.paramsJson = $(%*[testDir / "latest.dat", "latest"])
    walkArg.errMsg = ""
    walkArg.done.store(false, moRelease)
    createThread(walkThr, rbRpcThread, walkArg)
    walkStarted = true

    doAssert rbWaitFlag(rbParked, 5_000), "latest dump never reached utxo.walk"
    let cr4 = cs.connectBlock(b4, 4'i32)
    let connectedDuringLatest = cr4.isOk and not walkArg.done.load(moAcquire) and
                                not rbParkTimedOut.load(moAcquire)
    hashes.add(rbHashOf(b4.header))
    rbRelease.store(true, moRelease)
    joinThread(walkThr)
    walkStarted = false

    check connectedDuringLatest
    check walkArg.errMsg == ""
    check parseJson(walkArg.resJson)["base_height"].getInt() == 3
    check cs.bestHeight == 4'i32

    # 2. gettxoutsetinfo walks off the chain lock.
    ts += 600
    let b5 = rbMineBlock(hashes[^1], 5'i32, ts)
    rbResetPark()
    walkArg.methodName = "gettxoutsetinfo"
    walkArg.paramsJson = "[]"
    walkArg.errMsg = ""
    walkArg.done.store(false, moRelease)
    createThread(walkThr, rbRpcThread, walkArg)
    walkStarted = true

    doAssert rbWaitFlag(rbParked, 5_000), "gettxoutsetinfo never reached utxo.walk"
    let cr5 = cs.connectBlock(b5, 5'i32)
    let connectedDuringInfo = cr5.isOk and not walkArg.done.load(moAcquire) and
                              not rbParkTimedOut.load(moAcquire)
    rbRelease.store(true, moRelease)
    joinThread(walkThr)
    walkStarted = false

    check connectedDuringInfo
    check walkArg.errMsg == ""
    check parseJson(walkArg.resJson)["height"].getInt() == 4
    check cs.bestHeight == 5'i32

  test "dumptxoutset rollback write failure restores tip, clears pause, and accepts next valid block":
    let testDir = getTempDir() / ("nimrod_dumptxo_rb_ioerr_" & $posix.getpid())
    removeDir(testDir)
    createDir(testDir)
    let dbDir = testDir / "cs"
    createDir(dbDir)
    var p = regtestParams()
    var cs = newChainState(dbDir, p)
    let mp = newMempool(cs, p)
    let rpc = newRpcServer(port = 18443'u16, chainState = cs, mempool = mp,
                           peerManager = nil, feeEstimator = newFeeEstimator(),
                           params = p)
    defer:
      cs.close()
      try: removeDir(testDir) except OSError: discard

    doAssert cs.connectBlock(buildGenesisBlock(p), 0'i32).isOk
    var hashes = @[p.genesisBlockHash]
    var ts = 1_700_050_000'u32
    for h in 1'i32 .. 4'i32:
      ts += 600
      let b = rbMineBlock(hashes[^1], h, ts)
      doAssert cs.connectBlock(b, h).isOk
      hashes.add(rbHashOf(b.header))

    # Missing parent directory causes writeUtxoSnapshot to raise IOError after rollback.
    let badPath = testDir / "missing_parent_dir" / "out.dat"
    expect RpcError:
      discard rpc.handleMethod("dumptxoutset", %*[badPath, "rollback", {"rollback": %2}])

    # Original tip is restored, NetworkDisable is cleared, and a valid block 5 connects.
    check cs.bestHeight == 4'i32
    check cs.bestBlockHash == hashes[4]
    check not rpc.isBlockSubmissionPaused()

    ts += 600
    let b5 = rbMineBlock(hashes[4], 5'i32, ts)
    let subRes = rpc.handleMethod("submitblock", %*[rbHexOf(serialize(b5))])
    check subRes.kind == JNull
    check cs.bestHeight == 5'i32
    check cs.bestBlockHash == rbHashOf(b5.header)

