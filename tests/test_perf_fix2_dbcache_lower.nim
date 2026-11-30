## --dbcache lower-bound and Core MIN_DB_CACHE (4 MiB) parity tests.
##
## Before this fix, `setDbCache` (`src/storage/chainstate.nim`) floored both
## `maxCacheBytes` at `MaxCacheBytes` (2 GiB) and `ibdMaxCacheSize` at
## `IbdMaxCacheEntries` (200,000), so `--dbcache=450` or `--dbcache=4` kept
## the 2 GiB coins-cache ceiling. Bitcoin Core's `CalculateDbCacheBytes`
## (`src/node/caches.cpp`, `MIN_DB_CACHE = 4_MiB` in `src/node/caches.h:16`)
## lets `-dbcache` size the cache down to 4 MiB, clamps any explicit value
## below 4 MiB (including 0 and negative values) to 4 MiB, and keeps the
## built-in default when the flag is absent.
##
## Command:
##   nim c -r tests/test_perf_fix2_dbcache_lower.nim

import unittest2
import std/[atomics, options, os, posix, strutils]
import ../src/consensus/params
import ../src/crypto/hashing
import ../src/primitives/[serialize, types]
import ../src/storage/[chainstate, db]
import ../src/nimrod as nimrod_main

const
  CoreMinDbCacheMiB = 4
  CoreMinDbCacheBytes = CoreMinDbCacheMiB * 1024 * 1024

var dbSeq: Atomic[int]
dbSeq.store(0)

proc freshDbDir(tag: string): string =
  let id = dbSeq.fetchAdd(1)
  result = getTempDir() / ("nimrod_perf_fix2_dbcache_" & tag & "_" &
                           $getCurrentProcessId() & "_" & $id)
  if dirExists(result):
    removeDir(result)

proc cleanupDbDir(path: string) =
  if path.len > 0 and dirExists(path):
    removeDir(path)

proc putSyntheticCoins(cs: var ChainState, count: int, startIdx: int = 0) =
  let spk = @[byte(0x00), 0x14] & newSeq[byte](20)
  for i in startIdx ..< startIdx + count:
    var raw: array[32, byte]
    raw[0] = byte(i and 0xff)
    raw[1] = byte((i shr 8) and 0xff)
    raw[2] = byte((i shr 16) and 0xff)
    raw[3] = byte((i shr 24) and 0xff)
    cs.putUtxoCache(
      OutPoint(txid: TxId(raw), vout: uint32(i and 0x3)),
      UtxoEntry(
        output: TxOut(value: Satoshi(i + 1), scriptPubKey: spk),
        height: int32(i mod 100_000),
        isCoinbase: false))

proc runParseArgsInChild(cmdline: seq[string]): tuple[exitCode: int, output: string, dbcacheMiB: int] =
  ## Run `parseArgs(cmdline)` in a forked child so paths that call `quit(...)`
  ## (such as `--help` exiting 0, or base's `--dbcache=-5` exiting 1) are
  ## captured cleanly without terminating the test runner.
  flushFile(stdout)
  flushFile(stderr)
  var fds: array[2, cint]
  doAssert pipe(fds) == 0, "pipe() failed"
  let pid = fork()
  doAssert pid >= 0, "fork() failed"
  if pid == 0:
    discard posix.close(fds[0])
    discard dup2(fds[1], STDOUT_FILENO)
    let devNull = posix.open("/dev/null", O_WRONLY)
    if devNull >= 0:
      discard dup2(devNull, STDERR_FILENO)
      discard posix.close(devNull)
    discard posix.close(fds[1])
    let parsed = nimrod_main.parseArgs(cmdline)
    echo "PARSED_DBCACHE_MIB=", parsed.config.dbcacheMiB
    flushFile(stdout)
    exitnow(0)

  discard posix.close(fds[1])
  var captured = ""
  var buf: array[4096, char]
  while true:
    let n = posix.read(fds[0], addr buf[0], buf.len)
    if n <= 0:
      break
    let startLen = captured.len
    captured.setLen(startLen + n)
    copyMem(addr captured[startLen], addr buf[0], n)
  discard posix.close(fds[0])

  var status: cint = 0
  discard waitpid(pid, status, 0)
  let rc =
    if WIFEXITED(status): int(WEXITSTATUS(status))
    else: 128 + int(WTERMSIG(status))

  var parsedVal = -999_999
  for line in captured.splitLines():
    if line.startsWith("PARSED_DBCACHE_MIB="):
      try:
        parsedVal = parseInt(line["PARSED_DBCACHE_MIB=".len .. ^1].strip())
      except ValueError:
        discard
  (exitCode: rc, output: captured, dbcacheMiB: parsedVal)

proc p2wpkhScript(seed: int): seq[byte] =
  result = newSeq[byte](22)
  result[0] = 0x00
  result[1] = 0x14
  result[2] = byte(seed and 0xff)
  result[3] = byte((seed shr 8) and 0xff)
  result[4] = byte((seed shr 16) and 0xff)
  result[5] = 0x5a

proc makeCoinbaseTx(height: int32, numOutputs: int, perOutputSat: int64): Transaction =
  var scriptSig = @[byte(0x04),
                    byte(height and 0xff),
                    byte((height shr 8) and 0xff),
                    byte((height shr 16) and 0xff),
                    byte((height shr 24) and 0xff)]
  var outs = newSeqOfCap[TxOut](numOutputs)
  for i in 0 ..< numOutputs:
    outs.add(TxOut(
      value: Satoshi(perOutputSat),
      scriptPubKey: p2wpkhScript(int(height) * 1024 + i)))
  Transaction(
    version: 2,
    inputs: @[TxIn(
      prevOut: OutPoint(txid: TxId(default(array[32, byte])), vout: 0xFFFFFFFF'u32),
      scriptSig: scriptSig,
      sequence: 0xFFFFFFFF'u32)],
    outputs: outs,
    witnesses: @[],
    lockTime: 0)

proc makeSpendTx(spends: seq[OutPoint], numOutputs: int, perOutputSat: int64, salt: int): Transaction =
  var ins = newSeqOfCap[TxIn](spends.len)
  for op in spends:
    ins.add(TxIn(prevOut: op, scriptSig: @[byte(0x51)], sequence: 0xFFFFFFFF'u32))
  var outs = newSeqOfCap[TxOut](numOutputs)
  for i in 0 ..< numOutputs:
    outs.add(TxOut(
      value: Satoshi(perOutputSat),
      scriptPubKey: p2wpkhScript(salt * 2048 + i)))
  Transaction(
    version: 2,
    inputs: ins,
    outputs: outs,
    witnesses: @[],
    lockTime: 0)

proc makeBlock(prevHash: BlockHash, height: int32, txs: seq[Transaction]): Block =
  var hashes = newSeqOfCap[array[32, byte]](txs.len)
  for tx in txs:
    hashes.add(array[32, byte](tx.txid()))
  Block(
    header: BlockHeader(
      version: 0x20000000'i32,
      prevBlock: prevHash,
      merkleRoot: merkleRoot(hashes),
      timestamp: 1296688602'u32 + uint32(height * 600),
      bits: 0x207fffff'u32,
      nonce: uint32(height)),
    txs: txs)

proc blockHashOf(blk: Block): BlockHash =
  BlockHash(doubleSha256(serialize(blk.header)))

proc collectCfUtxoRows(cs: ChainState): seq[tuple[k: seq[byte], v: seq[byte]]] =
  for (k, v) in cs.db.db.iterCf(cfUtxo):
    result.add((k: k, v: v))

suite "dbcache lower bound and Core MIN_DB_CACHE parity":
  setup:
    utxoCacheOverrideMiB = 0

  teardown:
    utxoCacheOverrideMiB = 0

  test "--dbcache=450 bounds maxCacheBytes, ibdMaxCacheSize and IBD eviction at 450 MiB":
    let dir = freshDbDir("450mib")
    defer: cleanupDbDir(dir)

    let parsed = nimrod_main.parseArgs(@["--dbcache=450"])
    check parsed.config.dbcacheMiB == 450

    var cs = newChainState(dir, regtestParams())
    defer: cs.close()

    cs.setDbCache(parsed.config.dbcacheMiB)
    cs.startIBD()

    let budgetBytes = 450 * 1024 * 1024
    let ceilingEntries = budgetBytes div EstimatedEntryBytes
    check cs.maxCacheBytes == budgetBytes
    check cs.ibdMaxCacheSize == ceilingEntries
    check cs.maxCacheSize == ceilingEntries

    # Populate slightly past 450 MiB (~453 MiB), still far below the 2 GiB
    # compiled default: on base eviction is a silent no-op; with the fix it
    # must fire and trim down to half of 450 MiB (~225 MiB).
    putSyntheticCoins(cs, ceilingEntries + 10_000)
    check cs.cacheSize == ceilingEntries + 10_000
    cs.evictCleanEntries()

    let evictTargetEntries = (budgetBytes div 2) div EstimatedEntryBytes
    check cs.cacheSize <= evictTargetEntries + 1

  test "--dbcache below the 4 MiB floor clamps to 4 MiB":
    let floorEntries = CoreMinDbCacheBytes div EstimatedEntryBytes

    for flagVal in [0, 1, 2, 3, 4]:
      let dir = freshDbDir("clamp_" & $flagVal)
      let parsed = nimrod_main.parseArgs(@["--dbcache=" & $flagVal])
      check parsed.config.dbcacheMiB == CoreMinDbCacheMiB

      var cs = newChainState(dir, regtestParams())
      cs.setDbCache(parsed.config.dbcacheMiB)
      check cs.maxCacheBytes == CoreMinDbCacheBytes
      check cs.ibdMaxCacheSize == floorEntries
      check cs.maxCacheSize == floorEntries

      cs.startIBD()
      check cs.maxCacheSize == floorEntries

      putSyntheticCoins(cs, floorEntries * 2)
      cs.evictCleanEntries()
      check cs.cacheSize <= (CoreMinDbCacheBytes div 2) div EstimatedEntryBytes + 1

      cs.stopIBD()
      check cs.maxCacheSize == floorEntries

      cs.close()
      cleanupDbDir(dir)

    # Negative --dbcache clamps to 4 MiB like Core's CalculateDbCacheBytes
    # (`if (*db_cache < 0) db_cache = 0; std::max(MIN_DB_CACHE, ...)`).
    let neg = runParseArgsInChild(@["--dbcache=-5"])
    check neg.exitCode == 0
    check neg.dbcacheMiB == CoreMinDbCacheMiB

    # Direct `setDbCache` call with a positive sub-floor value also clamps.
    let dirDirect = freshDbDir("direct_subfloor")
    defer: cleanupDbDir(dirDirect)
    var csDirect = newChainState(dirDirect, regtestParams())
    defer: csDirect.close()
    csDirect.setDbCache(2)
    check csDirect.maxCacheBytes == CoreMinDbCacheBytes
    check csDirect.ibdMaxCacheSize == floorEntries

  test "omitting --dbcache keeps the 2 GiB ceiling and 200,000 IBD entry target":
    let dir = freshDbDir("default")
    defer: cleanupDbDir(dir)

    let parsed = nimrod_main.parseArgs(@[])
    check parsed.config.dbcacheMiB == 0
    check utxoCacheOverrideMiB == 0

    var cs = newChainState(dir, regtestParams())
    defer: cs.close()

    cs.setDbCache(parsed.config.dbcacheMiB)
    check cs.maxCacheBytes == MaxCacheBytes
    check cs.ibdMaxCacheSize == IbdMaxCacheEntries
    check cs.maxCacheSize == DefaultMaxCacheSize

    cs.startIBD()
    check cs.maxCacheSize == IbdMaxCacheEntries
    cs.stopIBD()
    check cs.maxCacheSize == DefaultMaxCacheSize

    # Raising above the 2 GiB default continues to scale both bounds up.
    cs.setDbCache(4096)
    check cs.maxCacheBytes == 4096 * 1024 * 1024
    check cs.ibdMaxCacheSize == (4096 * 1024 * 1024) div EstimatedEntryBytes

  test "--help documents the 4 MiB floor and lowering below the default":
    let helpRun = runParseArgsInChild(@["--help"])
    check "--dbcache=" in helpRun.output
    check "4 MiB" in helpRun.output
    check "only raises" notin helpRun.output
    check "never shrinks" notin helpRun.output

  test "flushing under --dbcache=4 evicts and leaves the same UTXO set as a large cache":
    let dirSmall = freshDbDir("utxo_small")
    let dirLarge = freshDbDir("utxo_large")
    defer:
      cleanupDbDir(dirSmall)
      cleanupDbDir(dirLarge)

    let cfgSmall = nimrod_main.parseArgs(@["--dbcache=4"]).config
    utxoCacheOverrideMiB = 0
    let cfgLarge = nimrod_main.parseArgs(@[]).config

    var csSmall = newChainState(dirSmall, regtestParams())
    var csLarge = newChainState(dirLarge, regtestParams())
    defer:
      csSmall.close()
      csLarge.close()

    csSmall.setDbCache(cfgSmall.dbcacheMiB)
    csLarge.setDbCache(cfgLarge.dbcacheMiB)

    let genesis = makeBlock(BlockHash(default(array[32, byte])), 0,
                            @[makeCoinbaseTx(0, 1, 5_000_000_000'i64)])
    check csSmall.connectBlock(genesis, 0).isOk
    check csLarge.connectBlock(genesis, 0).isOk

    csSmall.startIBD()
    csLarge.startIBD()

    const OutputsPerCoinbase = 200
    var blocks: seq[Block] = @[genesis]
    var allOutpoints: seq[OutPoint] = @[
      OutPoint(txid: genesis.txs[0].txid(), vout: 0)]
    var coinbaseTxids = newSeq[TxId](101)
    coinbaseTxids[0] = genesis.txs[0].txid()

    let halfTargetEntries = (CoreMinDbCacheBytes div 2) div EstimatedEntryBytes + 1
    var sawHalfTargetEviction = false
    var prevSmallCache = 0
    var prevHash = blockHashOf(genesis)
    # Heights 1..100 create 20,000 UTXOs (> 12,483 entries at 4 MiB).
    for h in 1'i32 .. 100'i32:
      let cb = makeCoinbaseTx(h, OutputsPerCoinbase, 25_000_000'i64)
      let blk = makeBlock(prevHash, h, @[cb])
      check csSmall.connectBlockIBD(blk, h).isOk
      check csLarge.connectBlockIBD(blk, h).isOk
      if csSmall.cacheSize < prevSmallCache and csSmall.cacheSize <= halfTargetEntries:
        sawHalfTargetEviction = true
      prevSmallCache = csSmall.cacheSize
      let cbTxid = cb.txid()
      coinbaseTxids[h] = cbTxid
      for vout in 0 ..< OutputsPerCoinbase:
        allOutpoints.add(OutPoint(txid: cbTxid, vout: uint32(vout)))
      blocks.add(blk)
      prevHash = blockHashOf(blk)

    csSmall.flushIBDBatch()
    csLarge.flushIBDBatch()
    if csSmall.cacheSize <= halfTargetEntries:
      sawHalfTargetEviction = true

    let floorEntries = CoreMinDbCacheBytes div EstimatedEntryBytes
    # Discriminator: small cache actually evicted down to half of 4 MiB (during
    # byte-bounded mid-window connectBlockIBD flushes at h=63/95 or at the
    # explicit flushIBDBatch) and stays strictly below the 4 MiB ceiling, while
    # large cache retained all 20,000 spendable coins in memory (genesis
    # coinbase is unspendable and omitted from the UTXO set).
    check sawHalfTargetEviction
    check csLarge.cacheSize == 100 * OutputsPerCoinbase
    check csSmall.cacheSize < floorEntries

    # Heights 101..120 spend mature outputs from heights 1..20 (mix of evicted
    # DB-resident coins and cached coins on csSmall) plus an intra-block output.
    for k in 1'i32 .. 20'i32:
      let h = 100'i32 + k
      let cb = makeCoinbaseTx(h, 2, 2_500_000_000'i64)
      var spends: seq[OutPoint] = @[]
      for vout in 0 ..< 40:
        spends.add(OutPoint(txid: coinbaseTxids[k], vout: uint32(vout * 4)))
      let spendTx1 = makeSpendTx(spends, 8, 100_000_000'i64, int(h) * 10 + 1)
      let spendTx1Id = spendTx1.txid()
      # Second tx spends an intra-block output from spendTx1 plus another mature coin.
      let spendTx2 = makeSpendTx(
        @[OutPoint(txid: spendTx1Id, vout: 0),
          OutPoint(txid: coinbaseTxids[k], vout: 1)],
        4, 25_000_000'i64, int(h) * 10 + 2)
      let blk = makeBlock(prevHash, h, @[cb, spendTx1, spendTx2])
      check csSmall.connectBlockIBD(blk, h).isOk
      check csLarge.connectBlockIBD(blk, h).isOk
      for tx in [cb, spendTx1, spendTx2]:
        let tid = tx.txid()
        for vout in 0 ..< tx.outputs.len:
          allOutpoints.add(OutPoint(txid: tid, vout: uint32(vout)))
      blocks.add(blk)
      prevHash = blockHashOf(blk)

    csSmall.stopIBD()
    csLarge.stopIBD()

    # Post-IBD connect + disconnect + reconnect across heights 121..122.
    for k in 21'i32 .. 22'i32:
      let h = 100'i32 + k
      let cb = makeCoinbaseTx(h, 2, 2_500_000_000'i64)
      let spendTx = makeSpendTx(
        @[OutPoint(txid: coinbaseTxids[k], vout: 0),
          OutPoint(txid: coinbaseTxids[k], vout: 50),
          OutPoint(txid: coinbaseTxids[k], vout: 150)],
        3, 20_000_000'i64, int(h) * 10 + 3)
      let blk = makeBlock(prevHash, h, @[cb, spendTx])
      check csSmall.connectBlock(blk, h).isOk
      check csLarge.connectBlock(blk, h).isOk
      for tx in [cb, spendTx]:
        let tid = tx.txid()
        for vout in 0 ..< tx.outputs.len:
          allOutpoints.add(OutPoint(txid: tid, vout: uint32(vout)))
      blocks.add(blk)
      prevHash = blockHashOf(blk)

    let blk122 = blocks[^1]
    check csSmall.disconnectBlock(blk122).isOk
    check csLarge.disconnectBlock(blk122).isOk
    check csSmall.connectBlock(blk122, 122).isOk
    check csLarge.connectBlock(blk122, 122).isOk

    # Every historical outpoint (spent or unspent) resolves identically.
    for op in allOutpoints:
      check csSmall.getUtxo(op) == csLarge.getUtxo(op)

    # Flush both chainstates and compare the entire cfUtxo table byte-for-byte.
    csSmall.flushStateForShutdown()
    csLarge.flushStateForShutdown()

    check csSmall.bestHeight == csLarge.bestHeight
    check csSmall.bestBlockHash == csLarge.bestBlockHash
    check csSmall.totalWork == csLarge.totalWork

    let rowsSmall = collectCfUtxoRows(csSmall)
    let rowsLarge = collectCfUtxoRows(csLarge)
    check rowsSmall.len > 19_000
    check rowsSmall == rowsLarge
