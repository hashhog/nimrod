## Out-of-order P2P block buffer (`SyncManager.receivedBlocks`) byte cap.
##
## Covers `perf-fix2-nimrod-received-blocks-byte-cap`:
##   1. `SyncManager` tracks total serialized bytes buffered in `receivedBlocks`
##      (matching `serialize(blk).len` including witness data) against
##      `MaxReceivedBlockBytes` (256 MiB default, configurable per instance).
##   2. Once buffered out-of-order bytes reach the ceiling, `requestBlocks`
##      pauses new higher-height `getdata` requests and `processBlock` drops
##      further out-of-order bodies (both requested and unsolicited) without
##      banning honest peers — even well below `MaxBlocksInFlight = 512`.
##   3. The immediate next connect-height block (`tip + 1`) is ALWAYS allowed
##      to be requested and accepted while at the cap, connecting and draining
##      buffered successors back to 0 tracked bytes so sync can never deadlock.
##   4. Buffer drops (`handleHeadersSyncTimeout`, `invalidChainFound`,
##      `reconcileActiveChain`) lower tracked bytes back to 0.
##
## `when declared(...)` / `when compiles(...)` guards keep this file compiling
## on base `origin/master` so every behavioral test fails there by name.
##
## Command:
##   nim c -r tests/test_sync_received_blocks_byte_cap.nim

import unittest2
import std/[atomics, deques, options, os, sets, tables]
import chronos
import ../src/network/sync
import ../src/network/peer
import ../src/network/peermanager
import ../src/network/messages
import ../src/consensus/[params, validation]
import ../src/storage/chainstate
import ../src/primitives/[types, serialize]
import ../src/crypto/hashing

const EASY_BITS = 0x207fffff'u32

var dirSeq: Atomic[int]
dirSeq.store(0)

proc freshDir(tag: string): string =
  let n = dirSeq.fetchAdd(1)
  result = getTempDir() / ("nimrod_rxbytes_" & tag & "_" &
                           $getCurrentProcessId() & "_" & $n)
  if dirExists(result):
    removeDir(result)
  createDir(result)

proc hashOf(b: Block): BlockHash =
  BlockHash(doubleSha256(serialize(b.header)))

proc paddedCoinbaseTx(height: int32, tag: byte, padOutputs: int): Transaction =
  ## Consensus-valid coinbase padded with OP_RETURN outputs so each block is
  ## several KiB without needing thousands of transactions.
  var outs = @[TxOut(
    value: Satoshi(5_000_000_000'i64),
    scriptPubKey: @[byte(0x51)]
  )]
  var payload = newSeq[byte](77)
  payload[0] = 0x6a'u8 # OP_RETURN
  payload[1] = 75'u8   # push 75 bytes
  for i in 2 ..< payload.len:
    payload[i] = tag
  for _ in 0 ..< padOutputs:
    outs.add(TxOut(value: Satoshi(0), scriptPubKey: payload))
  Transaction(
    version: 1,
    inputs: @[TxIn(
      prevOut: OutPoint(txid: TxId(default(array[32, byte])), vout: 0xFFFFFFFF'u32),
      scriptSig: encodeBip34Height(height) & @[byte(0x00), tag],
      sequence: 0xFFFFFFFF'u32)],
    outputs: outs,
    witnesses: @[],
    lockTime: 0)

proc minePaddedOn(prev: Block, height: int32, tag: byte, padOutputs = 48): Block =
  let cb = paddedCoinbaseTx(height, tag, padOutputs)
  var hdr = BlockHeader(
    version: 4,
    prevBlock: hashOf(prev),
    merkleRoot: merkleRoot(@[array[32, byte](cb.txid())]),
    timestamp: prev.header.timestamp + 600,
    bits: EASY_BITS,
    nonce: 0)
  while not validateHeaderPoW(hdr):
    hdr.nonce += 1
  Block(header: hdr, txs: @[cb])

proc sampleSegwitBlock(prev: Block, height: int32): Block =
  var ghost: array[32, byte]
  ghost[0] = 0x7B
  let spend = Transaction(
    version: 2,
    inputs: @[TxIn(prevOut: OutPoint(txid: TxId(ghost), vout: 0),
                   scriptSig: @[], sequence: 0xFFFFFFFF'u32)],
    outputs: @[TxOut(value: Satoshi(1000), scriptPubKey: @[byte(0x51)])],
    witnesses: @[@[newSeq[byte](300), @[byte(0x01), 0x02]]],
    lockTime: 0)
  var nonce: array[32, byte]
  let commitment = computeWitnessCommitment(
    @[default(array[32, byte]), array[32, byte](spend.wtxid())], nonce)
  var cb = paddedCoinbaseTx(height, 0x5E, 4)
  cb.outputs.add TxOut(value: Satoshi(0),
    scriptPubKey: @[byte(0x6a), 0x24, 0xaa, 0x21, 0xa9, 0xed] & @commitment)
  cb.witnesses = @[@[@nonce]]
  var hdr = BlockHeader(
    version: 4,
    prevBlock: hashOf(prev),
    merkleRoot: merkleRoot(@[array[32, byte](cb.txid()),
                             array[32, byte](spend.txid())]),
    timestamp: prev.header.timestamp + 600,
    bits: EASY_BITS,
    nonce: 0)
  while not validateHeaderPoW(hdr):
    hdr.nonce += 1
  Block(header: hdr, txs: @[cb, spend])

type Fix = object
  path: string
  cs: ChainState
  sm: SyncManager
  pm: PeerManager
  honest, other: Peer
  chain: seq[Block] # genesis .. 2 connected; 3 .. 10 header-only

proc readyPeer(pm: PeerManager, ip: string, p: ConsensusParams, height: int32): Peer =
  result = newPeer(ip, 8333, p, pdInbound)
  result.services = NodeNetwork or NodeWitness
  result.state = psReady
  result.startHeight = height
  pm.peers[ip & ":8333"] = result

proc buildFix(tag: string, tipHeight = 10): Fix =
  let path = freshDir(tag)
  let p = regtestParams()
  var cs = newChainState(path / "chain", p)
  let g = buildGenesisBlock(p)
  doAssert cs.connectBlock(g, 0'i32).isOk
  var chain = @[g]
  for h in 1'i32 .. int32(tipHeight):
    chain.add(minePaddedOn(chain[^1], h, byte(h)))
    if h <= 2:
      doAssert cs.connectBlock(chain[^1], h).isOk
  createDir(path / "pm")
  let pm = newPeerManager(p, 8, 2, 117, path / "pm")
  let sm = newSyncManager(pm, cs.db, p, cs)
  let honest = pm.readyPeer("198.51.100.51", p, int32(tipHeight))
  let other = pm.readyPeer("198.51.100.52", p, int32(tipHeight))
  var hdrs: seq[BlockHeader]
  for h in 3 .. tipHeight:
    hdrs.add(chain[h].header)
  waitFor sm.handleHeaders(honest, hdrs)
  doAssert sm.chainTipHeight == 2
  doAssert sm.headerTipHeight == int32(tipHeight)
  Fix(path: path, cs: cs, sm: sm, pm: pm, honest: honest, other: other, chain: chain)

proc close(f: var Fix) =
  f.cs.close()
  removeDir(f.path)

proc request(f: Fix, height: int, peer: Peer) =
  let h = hashOf(f.chain[height])
  f.sm.requestedHashes.incl(h)
  f.sm.pendingBlocks += 1
  f.sm.noteBlockRequested(h, peer)

proc setByteCap(sm: SyncManager, cap: int) =
  when compiles(sm.maxReceivedBlockBytes):
    sm.maxReceivedBlockBytes = cap

proc trackedBytes(sm: SyncManager): int =
  when compiles(sm.receivedBlockBytes):
    sm.receivedBlockBytes
  else:
    -1

proc queuedHashes(sm: SyncManager): HashSet[BlockHash] =
  result = initHashSet[BlockHash]()
  for h in sm.blockQueue.items:
    result.incl(h)

suite "sync receivedBlocks serialized byte cap":

  test "default byte cap is 256 MiB and serializedBlockBytes matches wire encoding":
    var f = buildFix("default_and_size", tipHeight = 5)
    defer: f.close()
    when declared(MaxReceivedBlockBytes) and declared(serializedBlockBytes):
      check MaxReceivedBlockBytes == 256 * 1024 * 1024
      check f.sm.maxReceivedBlockBytes == MaxReceivedBlockBytes
      check f.sm.receivedBlockBytes == 0
      # Legacy block exact wire length
      check serializedBlockBytes(f.chain[4]) == serialize(f.chain[4]).len
      # Segwit witness block exact wire length
      let segBlk = sampleSegwitBlock(f.chain[4], 5)
      check serializedBlockBytes(segBlk) == serialize(segBlk).len
    else:
      check false

  test "out-of-order bytes reaching cap stop higher-height getdata and buffering without banning":
    var f = buildFix("cap_stops_higher", tipHeight = 10)
    defer: f.close()

    let sz4 = serialize(f.chain[4]).len
    let sz5 = serialize(f.chain[5]).len
    doAssert sz4 > 3000 and sz5 > 3000
    f.sm.setByteCap(sz4 + sz5)

    # Keep tip+1 (height 3) in flight, and request heights 4, 5, 6, 7 (well below 512).
    for h in 3 .. 7:
      f.request(h, f.honest)

    # Heights 4 and 5 arrive out of order and reach the byte ceiling.
    check f.sm.processBlock(f.honest, f.chain[4])
    check f.sm.processBlock(f.honest, f.chain[5])
    check f.sm.receivedBlocks.len == 2
    check f.sm.trackedBytes() == sz4 + sz5

    # Height 6 (already in flight from honest) exceeds the byte cap: dropped
    # without buffering and WITHOUT punishing/banning the honest peer.
    let pendingBefore = f.sm.pendingBlocks
    check not f.sm.processBlock(f.honest, f.chain[6])
    check 6'i32 notin f.sm.receivedBlocks
    check f.sm.receivedBlocks.len == 2
    check f.sm.trackedBytes() == sz4 + sz5
    check f.sm.pendingBlocks == pendingBefore - 1
    check f.honest.misbehaviorScore == 0
    check not f.honest.shouldDisconnect

    # Unsolicited higher-height body while at cap is also rejected without banning.
    check not f.sm.processBlock(f.other, f.chain[8])
    check 8'i32 notin f.sm.receivedBlocks
    check f.other.misbehaviorScore == 0
    check not f.other.shouldDisconnect

    # With tip+1 (height 3) still in flight and the buffer at its byte cap,
    # requestBlocks must NOT enqueue any higher-height blocks (6, 8, 9, 10).
    f.sm.blockQueue.clear()
    waitFor f.sm.requestBlocks(f.honest)
    let queued = f.sm.queuedHashes()
    check queued.len == 0
    for h in [6, 8, 9, 10]:
      check hashOf(f.chain[h]) notin queued

  test "tip+1 still downloads, connects, drains buffered successors, and resets tracked bytes to 0":
    var f = buildFix("next_height_no_stall", tipHeight = 10)
    defer: f.close()

    let sz4 = serialize(f.chain[4]).len
    let sz5 = serialize(f.chain[5]).len
    f.sm.setByteCap(sz4 + sz5)

    # Buffer heights 4 and 5 so the byte cap is full while height 3 (tip+1) is NOT in flight.
    f.request(4, f.honest)
    f.request(5, f.honest)
    check f.sm.processBlock(f.honest, f.chain[4])
    check f.sm.processBlock(f.honest, f.chain[5])
    check f.sm.receivedBlocks.len == 2
    check f.sm.trackedBytes() == sz4 + sz5

    # requestBlocks at full byte cap must STILL request tip+1 (height 3) and ONLY tip+1.
    f.sm.blockQueue.clear()
    waitFor f.sm.requestBlocks(f.honest)
    let queuedAtCap = f.sm.queuedHashes()
    check hashOf(f.chain[3]) in queuedAtCap
    check queuedAtCap.len == 1
    for h in 6 .. 10:
      check hashOf(f.chain[h]) notin queuedAtCap

    # Deliver tip+1 (height 3): connects directly, drains heights 4 and 5,
    # advances tip to 5, and lowers tracked bytes back to 0.
    f.request(3, f.honest)
    check f.sm.processBlock(f.honest, f.chain[3])
    check f.sm.chainTipHeight == 5
    check f.sm.chainTip == hashOf(f.chain[5])
    check f.sm.receivedBlocks.len == 0
    check f.sm.trackedBytes() == 0
    check f.sm.pendingBlocks == 0

    # Once drained below the cap, requestBlocks resumes fetching higher heights (6..10).
    f.sm.blockQueue.clear()
    waitFor f.sm.requestBlocks(f.honest)
    let queuedAfterDrain = f.sm.queuedHashes()
    for h in 6 .. 10:
      check hashOf(f.chain[h]) in queuedAfterDrain

  test "timeout, invalidChainFound, and reconcileActiveChain reset tracked bytes":
    # 1) handleHeadersSyncTimeout clears receivedBlocks and tracked bytes.
    block:
      var f = buildFix("reset_timeout", tipHeight = 6)
      defer: f.close()
      f.request(4, f.honest)
      f.request(5, f.honest)
      check f.sm.processBlock(f.honest, f.chain[4])
      check f.sm.processBlock(f.honest, f.chain[5])
      check f.sm.trackedBytes() == serialize(f.chain[4]).len + serialize(f.chain[5]).len
      f.sm.handleHeadersSyncTimeout()
      check f.sm.receivedBlocks.len == 0
      check f.sm.trackedBytes() == 0

    # 2) invalidChainFound drops dead descendants and subtracts their bytes.
    block:
      var f = buildFix("reset_invalid", tipHeight = 6)
      defer: f.close()
      f.request(4, f.honest)
      f.request(5, f.honest)
      check f.sm.processBlock(f.honest, f.chain[4])
      check f.sm.processBlock(f.honest, f.chain[5])
      check f.sm.trackedBytes() == serialize(f.chain[4]).len + serialize(f.chain[5]).len
      f.sm.invalidChainFound(hashOf(f.chain[4]))
      check f.sm.receivedBlocks.len == 0
      check f.sm.trackedBytes() == 0

    # 3) reconcileActiveChain drops stale buffered blocks above the fork point.
    block:
      var f = buildFix("reset_reconcile", tipHeight = 6)
      defer: f.close()
      f.request(4, f.honest)
      f.request(5, f.honest)
      check f.sm.processBlock(f.honest, f.chain[4])
      check f.sm.processBlock(f.honest, f.chain[5])
      check f.sm.trackedBytes() == serialize(f.chain[4]).len + serialize(f.chain[5]).len
      # Connect a competing block at height 3 directly on ChainState (like RPC submitblock).
      let alt3 = minePaddedOn(f.chain[2], 3, 0xAA, padOutputs = 4)
      doAssert f.cs.connectBlock(alt3, 3'i32).isOk
      discard f.sm.reconcileActiveChain()
      check f.sm.receivedBlocks.len == 0
      check f.sm.trackedBytes() == 0
