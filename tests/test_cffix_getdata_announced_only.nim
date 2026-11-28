## cffix-nimrod-getdata-announced-only: getdata serves a mempool tx to a peer
## only if the tx entered the mempool before the last tx inv we sent that peer.
##
## Core v31.1 FindTxForGetData (net_processing.cpp:2494) answers a tx getdata
## from m_mempool.info_for_relay(gtxid, tx_relay.m_last_inv_sequence), which
## returns the entry only when entry_sequence < last_inv_sequence
## (txmempool.h:529).  m_last_inv_sequence starts at 1 and is set to
## m_mempool.GetSequence() after every tx inv round (net_processing.cpp:6087),
## and surfaced in getpeerinfo as last_inv_sequence (rpc/net.cpp:243).
## A reorg re-add (bypass_limits) gets entry_sequence 0, so it is servable to
## everyone (validation.cpp:921-923).  Anything else goes to NOTFOUND, and the
## tx keeps its unbroadcast mark (RemoveUnbroadcastTx runs only on a serve).
##
## nimrod served any mempool entry to any peer, cleared its unbroadcast mark,
## and hard-coded getpeerinfo last_inv_sequence to 0 (fingerprint
## nimrod:getdata-serves-unannounced-mempool-tx).
##
## Drives the real P2P handler (nimrod.handleMessage, via {.all.}) against a
## real Mempool on a temp regtest ChainState, with the requesting peer P on a
## loopback socket so whatever the handler sends P is read back off the wire.
##
## Command:  nim c -r tests/test_cffix_getdata_announced_only.nim

import unittest2
import std/[json, os, sets, tables, tempfiles]
import chronos
import ../src/nimrod {.all.}
import ../src/mempool/[mempool, orphan]
import ../src/mining/fees
import ../src/rpc/server
import ../src/storage/chainstate
import ../src/network/[peer, peermanager, messages]
import ../src/primitives/[types, serialize]
import ../src/crypto/[hashing, secp256k1]
import ../src/consensus/params
import ../src/script/interpreter

# P2SH(OP_TRUE): standard output, spendable with scriptSig = push(OP_TRUE).
proc p2shTrue(): seq[byte] =
  let h = hash160(@[byte(OP_TRUE)])
  @[byte(OP_HASH160), 0x14] & @h & @[byte(OP_EQUAL)]

proc spendSig(): seq[byte] = @[byte(0x01), byte(OP_TRUE)]

proc coinbaseTx(height: int32): Transaction =
  let sig = @[byte(0x01), byte(height and 0xff), byte(0x00)]
  Transaction(
    version: 1,
    inputs: @[TxIn(prevOut: OutPoint(txid: TxId(default(array[32, byte])),
                                     vout: 0xFFFFFFFF'u32),
                   scriptSig: sig, sequence: 0xFFFFFFFF'u32)],
    outputs: @[TxOut(value: Satoshi(5_000_000_000), scriptPubKey: p2shTrue())],
    witnesses: @[], lockTime: 0)

proc spend(prev: OutPoint, value: int64): Transaction =
  Transaction(version: 2,
              inputs: @[TxIn(prevOut: prev, scriptSig: spendSig(),
                             sequence: 0xFFFFFFFE'u32)],
              outputs: @[TxOut(value: Satoshi(value), scriptPubKey: p2shTrue())],
              witnesses: @[], lockTime: 0)

proc blockOf(prev: BlockHash, height: int32, txs: seq[Transaction]): Block =
  var hs: seq[array[32, byte]]
  for t in txs: hs.add(array[32, byte](t.txid()))
  Block(header: BlockHeader(version: 4, prevBlock: prev,
                            merkleRoot: merkleRoot(hs),
                            timestamp: 1296688602'u32 + uint32(height * 600),
                            bits: 0x207fffff'u32, nonce: uint32(height)),
        txs: txs)

type
  SocketPeer = object
    peer: Peer     ## node's side of the peer socket, registered in PeerManager
    remote: Peer   ## test's side of the peer socket, reads wire messages

  Fixture = object
    dir: string
    cs: ChainState
    state: NodeState
    server: StreamServer
    peer: Peer            ## P, primary requesting peer
    remote: Peer          ## our side of P's socket
    extraPeers: seq[SocketPeer]
    source: Peer          ## relay source peer (no socket)
    coins: seq[TxId]      ## mature coinbase txids (output 0 = 50 BTC to P2SH(OP_TRUE))

proc attachLoopbackPeer(server: StreamServer, params: ConsensusParams,
                        acceptedSlot: ptr StreamTransport,
                        wtxidRelay: bool, hostTag: string): SocketPeer =
  acceptedSlot[] = nil
  let port = server.localAddress().port
  let localConn = waitFor connect(initTAddress("127.0.0.1", port))
  while acceptedSlot[] == nil:
    waitFor sleepAsync(chronos.milliseconds(5))
  let clientPort = uint16(localConn.localAddress().port)
  result.peer = newPeer(hostTag, clientPort, params, pdInbound)
  result.peer.transport = localConn
  result.peer.state = psReady
  result.peer.wtxidRelay = wtxidRelay
  result.remote = newPeer(hostTag, clientPort, params, pdOutbound)
  result.remote.transport = acceptedSlot[]
  result.remote.state = psReady

var gAcceptedTransport {.threadvar.}: StreamTransport

proc setupFixture(wtxidRelay: bool): Fixture =
  let params = regtestParams()
  result.dir = createTempDir("nimrod_getdata_announced_", "")
  result.cs = newChainState(result.dir / "db", params)
  var prev = BlockHash(default(array[32, byte]))
  for h in 0 .. 110:
    let blk = blockOf(prev, int32(h), @[coinbaseTx(int32(h))])
    let r = result.cs.connectBlock(blk, int32(h))
    doAssert r.isOk, "fixture connect failed at " & $h
    if h in 1 .. 6:
      result.coins.add(blk.txs[0].txid())
    prev = BlockHash(doubleSha256(serialize(blk.header)))
  let mp = newMempool(result.cs, params, minFeeRate = 0.0)
  result.state = NodeState(
    params: params, chainState: result.cs, mempool: mp,
    peerManager: newPeerManager(params, 8, 2, 117, result.dir),
    crypto: newCryptoEngine(),
    recentlyRejected: initHashSet[TxId](),
    orphanPool: newOrphanPool())
  # The node's own startup wiring (nimrod.nim, next to newPeerManager).
  when declared(wireMempoolSequence):
    result.state.wireMempoolSequence()

  proc onConn(server: StreamServer, t: StreamTransport) {.async: (raises: []).} =
    gAcceptedTransport = t
  result.server = createStreamServer(initTAddress("127.0.0.1", Port(0)), onConn,
                                     {ServerFlags.ReuseAddr})
  result.server.start()
  let sp = attachLoopbackPeer(result.server, params, addr gAcceptedTransport,
                              wtxidRelay, "127.0.0.1")
  result.peer = sp.peer
  result.remote = sp.remote
  result.state.peerManager.peers[sp.peer.address & ":" & $sp.peer.port] = sp.peer
  result.source = newPeer("203.0.113.9", 8333, params, pdInbound)
  result.source.wtxidRelay = wtxidRelay

proc addSecondPeer(f: var Fixture, wtxidRelay: bool): SocketPeer =
  result = attachLoopbackPeer(f.server, f.state.params, addr gAcceptedTransport,
                              wtxidRelay, "127.0.0.2")
  f.state.peerManager.peers[result.peer.address & ":" & $result.peer.port] = result.peer
  f.extraPeers.add(result)

proc teardownFixture(f: var Fixture) =
  f.state.peerManager.peers.clear()
  for ep in f.extraPeers:
    if not ep.peer.transport.closed: ep.peer.transport.close()
    if not ep.remote.transport.closed: ep.remote.transport.close()
  if not f.peer.transport.closed: f.peer.transport.close()
  if not f.remote.transport.closed: f.remote.transport.close()
  f.server.stop()
  f.server.close()
  f.cs.close()
  removeDir(f.dir)

proc txFor(f: Fixture, i: int): Transaction =
  spend(OutPoint(txid: f.coins[i], vout: 0), 4_999_990_000)

proc submitLocal(f: Fixture, tx: Transaction) =
  ## A local submission (sendrawtransaction's mempool half): in the pool and
  ## unbroadcast, announced to nobody yet.
  let r = f.state.mempool.acceptTransaction(tx, f.state.crypto)
  doAssert r.isOk, "fixture accept failed: " & r.error
  f.state.mempool.addUnbroadcast(tx.txid())

proc relayFromSource(f: Fixture, tx: Transaction) =
  ## Source relays tx; the handler admits it and announces it to every ready peer.
  waitFor handleMessage(f.state, f.source, P2PMessage(kind: mkTx, tx: tx))
  doAssert f.state.mempool.contains(tx.txid()), "relayed tx not admitted"

proc askFrom(f: Fixture, who: Peer, t: InvType, tx: Transaction) =
  let h = if t == invWtx: array[32, byte](tx.wtxid())
          else: array[32, byte](tx.txid())
  waitFor handleMessage(f.state, who,
    newGetData(@[InvVector(invType: t, hash: h)]))

proc askTx(f: Fixture, t: InvType, tx: Transaction) =
  f.askFrom(f.peer, t, tx)

proc replyOn(remote: Peer, ms = 1000): (bool, P2PMessage) =
  ## Read the handler's answer to getdata, skipping any inv messages sent earlier.
  while true:
    let fut = remote.readMessage()
    try:
      if not waitFor fut.withTimeout(chronos.milliseconds(ms)):
        return (false, P2PMessage(kind: mkVerack))
      let m = fut.read()
      if m.kind == mkInv:
        continue
      return (true, m)
    except CatchableError:
      return (false, P2PMessage(kind: mkVerack))

proc expectNotFoundOn(remote: Peer, t: InvType) =
  let (got, msg) = replyOn(remote)
  check got
  if got:
    check msg.kind == mkNotFound
    if msg.kind == mkNotFound:
      check msg.notFound.len == 1
      if msg.notFound.len == 1:
        check msg.notFound[0].invType == t
    else:
      checkpoint "served " & $msg.kind & " for an unannounced tx"

proc expectNotFound(f: Fixture, t: InvType) =
  expectNotFoundOn(f.remote, t)

proc expectServedOn(remote: Peer, tx: Transaction) =
  let (got, msg) = replyOn(remote)
  check got
  if got:
    check msg.kind == mkTx
    if msg.kind == mkTx:
      check msg.tx.txid() == tx.txid()

proc expectServed(f: Fixture, tx: Transaction) =
  expectServedOn(f.remote, tx)

proc unbroadcast(f: Fixture, tx: Transaction): bool =
  tx.txid() in f.state.mempool.unbroadcast

suite "getdata serves only txs announced to the requesting peer (Core FindTxForGetData)":

  test "unannounced tx: getdata(MSG_WTX) answers notfound and the tx stays unbroadcast":
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    f.submitLocal(tx)
    f.askTx(invWtx, tx)
    f.expectNotFound(invWtx)
    check f.unbroadcast(tx)
    f.teardownFixture()

  test "unannounced tx: getdata(MSG_WITNESS_TX) answers notfound and the tx stays unbroadcast":
    var f = setupFixture(wtxidRelay = false)
    let tx = f.txFor(0)
    f.submitLocal(tx)
    f.askTx(invWitnessTx, tx)
    f.expectNotFound(invWitnessTx)
    check f.unbroadcast(tx)
    f.teardownFixture()

  test "unannounced tx: getdata(MSG_TX) answers notfound and the tx stays unbroadcast":
    var f = setupFixture(wtxidRelay = false)
    let tx = f.txFor(0)
    f.submitLocal(tx)
    f.askTx(invTx, tx)
    f.expectNotFound(invTx)
    check f.unbroadcast(tx)
    f.teardownFixture()

  test "a tx added after the last inv to P is refused; the announced one is served":
    var f = setupFixture(wtxidRelay = true)
    let announced = f.txFor(0)
    let later = f.txFor(1)
    f.relayFromSource(announced)   # inv to P: P may fetch `announced`
    f.submitLocal(later)           # entered after that inv
    f.askTx(invWtx, later)
    f.expectNotFound(invWtx)
    check f.unbroadcast(later)
    f.askTx(invWtx, announced)
    f.expectServed(announced)
    f.teardownFixture()

  test "per-peer isolation: announcing and serving to Q does not make the tx servable to P":
    putEnv("NIMROD_PEER_BLOOM_FILTERS", "1")
    var f = setupFixture(wtxidRelay = true)
    let q = f.addSecondPeer(wtxidRelay = true)
    let tx = f.txFor(0)
    f.submitLocal(tx)
    # Q asks for BIP35 mempool, receives inv, and fetches tx (clearing unbroadcast).
    waitFor handleMessage(f.state, q.peer, P2PMessage(kind: mkMempool))
    f.askFrom(q.peer, invWtx, tx)
    expectServedOn(q.remote, tx)
    check not f.unbroadcast(tx)
    # P was never sent an inv for tx: even though unbroadcast is now false, P gets notfound.
    f.askTx(invWtx, tx)
    f.expectNotFound(invWtx)
    delEnv("NIMROD_PEER_BLOOM_FILTERS")
    f.teardownFixture()

  test "control: after an inv to P, a relayed tx is served (MSG_WTX)":
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    f.relayFromSource(tx)
    f.askTx(invWtx, tx)
    f.expectServed(tx)
    f.teardownFixture()

  test "control: after an inv to P, a relayed tx is served (MSG_TX and MSG_WITNESS_TX)":
    var f = setupFixture(wtxidRelay = false)
    let tx = f.txFor(0)
    f.relayFromSource(tx)
    f.askTx(invTx, tx)
    f.expectServed(tx)
    f.askTx(invWitnessTx, tx)
    f.expectServed(tx)
    f.teardownFixture()

  test "control: a broadcast local tx is served and loses its unbroadcast mark":
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    f.submitLocal(tx)
    waitFor f.state.peerManager.broadcastTx(tx)
    f.askTx(invWtx, tx)
    f.expectServed(tx)
    check not f.unbroadcast(tx)
    f.teardownFixture()

  test "control: a BIP35 mempool reply lets P fetch what it listed":
    putEnv("NIMROD_PEER_BLOOM_FILTERS", "1")
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    f.submitLocal(tx)
    waitFor handleMessage(f.state, f.peer, P2PMessage(kind: mkMempool))
    f.askTx(invWtx, tx)
    f.expectServed(tx)
    delEnv("NIMROD_PEER_BLOOM_FILTERS")
    f.teardownFixture()

  test "control: a reorg re-add (bypassLimits) is servable without an inv":
    # Core gives a bypass_limits entry sequence 0 (validation.cpp:921-923).
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    var args = defaultAtmpArgs()
    args.bypassLimits = true
    check f.state.mempool.acceptTransaction(tx, f.state.crypto, args).isOk
    f.askTx(invWtx, tx)
    f.expectServed(tx)
    f.teardownFixture()

  test "control: a tx not in the mempool is notfound":
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    f.askTx(invWtx, tx)
    f.expectNotFound(invWtx)
    f.teardownFixture()

  test "getpeerinfo reports per-peer last_inv_sequence instead of hard-coding 0":
    var f = setupFixture(wtxidRelay = true)
    let rpc = newRpcServer(port = 0'u16, chainState = f.cs,
                           mempool = f.state.mempool,
                           peerManager = f.state.peerManager,
                           feeEstimator = newFeeEstimator(),
                           params = f.state.params)
    let seq0 = rpc.handleMethod("getpeerinfo", %*[])[0]["last_inv_sequence"].getInt()
    check seq0 == 1
    let tx = f.txFor(0)
    f.submitLocal(tx)
    waitFor f.state.peerManager.broadcastTx(tx)
    let seq1 = rpc.handleMethod("getpeerinfo", %*[])[0]["last_inv_sequence"].getInt()
    check seq1 > seq0
    f.teardownFixture()

suite "trickle rounds move the peer's inv sequence (Core SendMessages fSendTrickle)":
  # Core sets m_last_inv_sequence at the end of every trickle round, even one
  # that sends no inv (net_processing.cpp:6087), so a peer that connected
  # after a tx entered the pool can fetch it one round later.

  test "control: one trickle round lets a peer that connected after the tx entered fetch it":
    var f = setupFixture(wtxidRelay = true)
    let tx = f.txFor(0)
    f.submitLocal(tx)              # in the pool before P's first round
    when declared(trickleTxInvSequence):
      f.state.peerManager.trickleTxInvSequence(chronos.Moment.now())
    f.askTx(invWtx, tx)
    f.expectServed(tx)
    f.teardownFixture()

  test "a round that is not yet due leaves a newer tx unservable":
    var f = setupFixture(wtxidRelay = true)
    let first = f.txFor(0)
    let second = f.txFor(1)
    let t0 = chronos.Moment.now()
    f.submitLocal(first)
    when declared(trickleTxInvSequence):
      f.state.peerManager.trickleTxInvSequence(t0)   # due: stamps, schedules the next
    f.submitLocal(second)
    when declared(trickleTxInvSequence):
      f.state.peerManager.trickleTxInvSequence(t0)   # same instant: not due again
    f.askTx(invWtx, second)
    f.expectNotFound(invWtx)
    check f.unbroadcast(second)
    f.askTx(invWtx, first)
    f.expectServed(first)
    when declared(trickleTxInvSequence):
      # Ten minutes on, the next round is due: its exponential delay is at
      # most -ln(1e-10) * 5 s, about 115 s.
      f.state.peerManager.trickleTxInvSequence(t0 + chronos.minutes(10))
    f.askTx(invWtx, second)
    f.expectServed(second)
    f.teardownFixture()

# --- package RBF rollback -------------------------------------------------
# A failed package RBF re-adds the conflicts it removed under bypassLimits,
# which would give them sequence 0 (servable to every peer).  They must get
# back the sequence they had: a conflict no peer was told about stays
# unservable.  Scenario from tests/test_package_rbf.nim ("a member failing
# after the package RBF checks puts O and D back").

const
  RbfSeq = 0xFFFFFFFD'u32
  OutputSats = 1_000'i64
  Subsidy = 5_000_000_000'i64

proc build(inputs: seq[OutPoint], inValue, fee: int64, extra: int,
           scriptSig = @[byte(0x01), byte(OP_TRUE)]): Transaction =
  var ins: seq[TxIn]
  for p in inputs:
    ins.add TxIn(prevOut: p, scriptSig: scriptSig, sequence: RbfSeq)
  var outs = @[TxOut(value: Satoshi(inValue - fee - int64(extra) * OutputSats),
                     scriptPubKey: p2shTrue())]
  for _ in 0 ..< extra:
    outs.add TxOut(value: Satoshi(OutputSats), scriptPubKey: p2shTrue())
  Transaction(version: 2, inputs: ins, outputs: outs, witnesses: @[], lockTime: 0)

suite "getdata after a failed package RBF (rollback keeps the entry sequence)":

  test "a rolled-back conflict that was never announced is still notfound":
    var f = setupFixture(wtxidRelay = true)
    let coin = OutPoint(txid: f.coins[5], vout: 0)
    let o = build(@[coin], Subsidy, 20_000, 600)
    let d = build(@[OutPoint(txid: o.txid(), vout: 0)],
                  int64(o.outputs[0].value), 1_000, 0)
    f.submitLocal(o)
    f.submitLocal(d)
    let p = build(@[coin], Subsidy, 6_000, 0)
    # C pushes OP_2 as the redeem script: it fails only at the script checks,
    # after the package RBF removed O and D.
    let c = build(@[OutPoint(txid: p.txid(), vout: 0)],
                  int64(p.outputs[0].value), 200_000, 0,
                  scriptSig = @[byte(0x01), byte(0x52)])
    discard f.state.mempool.acceptPackage(@[p, c], f.state.crypto)
    # The scenario really took the rollback branch.
    check f.state.mempool.contains(o.txid())
    check f.state.mempool.contains(d.txid())
    check not f.state.mempool.contains(p.txid())
    f.askTx(invWtx, o)
    f.expectNotFound(invWtx)
    f.askTx(invWtx, d)
    f.expectNotFound(invWtx)
    f.teardownFixture()

  test "control: a rolled-back conflict that was announced is still served":
    var f = setupFixture(wtxidRelay = true)
    let coin = OutPoint(txid: f.coins[5], vout: 0)
    let o = build(@[coin], Subsidy, 20_000, 600)
    f.relayFromSource(o)           # inv to P
    let p = build(@[coin], Subsidy, 6_000, 0)
    let c = build(@[OutPoint(txid: p.txid(), vout: 0)],
                  int64(p.outputs[0].value), 200_000, 0,
                  scriptSig = @[byte(0x01), byte(0x52)])
    discard f.state.mempool.acceptPackage(@[p, c], f.state.crypto)
    check f.state.mempool.contains(o.txid())
    check not f.state.mempool.contains(p.txid())
    f.askTx(invWtx, o)
    f.expectServed(o)
    f.teardownFixture()
