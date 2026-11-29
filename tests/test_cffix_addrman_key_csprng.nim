## cffix-nimrod-addrman-key-csprng: addrman nKey must be drawn from the OS
## CSPRNG, not from the thread-local xoroshiro128+ stream (nodeRng).
##
## Finding (fingerprint nimrod-addrman-nkey-noncrypto-prng):
## newAddrManTable filled nkey[0..31] from consecutive nodeRng().rand(255)
## draws (src/network/addrman.nim:199-201).  nodeRng() is a thread-local
## std/random Rand (xoroshiro128+, GF(2)-linear and invertible), and the same
## per-thread stream emits peer-visible values on the wire (version nonces in
## peermanager.nim / peer.nim and BIP-324 handshake garbage in peer.nim /
## bip324.nim).
##
## Core (bitcoin-core/src/addrman.cpp:91):
##   nKey{deterministic ? uint256{1} : insecure_rand.rand256()}
##   where FastRandomContext is ChaCha20 seeded from OS entropy and never
##   exposes raw stream outputs on the wire.
##
## Run:
##   nim c -r tests/test_cffix_addrman_key_csprng.nim

import std/[os, options, tempfiles]
import unittest2

import ../src/util/rng
import ../src/network/addrman
import ../src/network/netgroup

proc ip4(a, b, c, d: byte): array[16, byte] =
  result[10] = 0xFF
  result[11] = 0xFF
  result[12] = a
  result[13] = b
  result[14] = c
  result[15] = d

suite "cffix-nimrod-addrman-key-csprng":

  test "newAddrManTable does not draw nkey from seeded nodeRng stream":
    seedNodeRngForTest(0x1234_5678_9abc_def0'i64)
    var seededStreamBytes: array[32, byte]
    for i in 0 ..< 32:
      seededStreamBytes[i] = byte(nodeRng().rand(255))

    seedNodeRngForTest(0x1234_5678_9abc_def0'i64)
    let t = newAddrManTable()
    var zeroKey: array[32, byte]
    check t.nkey != zeroKey
    check t.nkey != seededStreamBytes

  test "two tables created under identical nodeRng seeds get distinct nkeys and bucket placements":
    seedNodeRngForTest(42)
    let a = newAddrManTable()
    seedNodeRngForTest(42)
    let b = newAddrManTable()
    check a.nkey != b.nkey

    let ng = newNetGroupManager()
    let src = ip4(203, 0, 113, 7)
    var differing = 0
    for i in 1'u8 .. 8'u8:
      let addr16 = ip4(8, i, 4, i)
      check a.add(addr16, 8333, src, 1, 1_700_000_000, ng)
      check b.add(addr16, 8333, src, 1, 1_700_000_000, ng)
      if a.newSlotOf(addr16, 8333, ng) != b.newSlotOf(addr16, 8333, ng):
        inc differing
    check differing > 0

  test "newAddrManTable does not advance the thread-local nodeRng stream":
    seedNodeRngForTest(0x55aa_55aa_1234'i64)
    let expectedNext = nodeRng().rand(high(int))

    seedNodeRngForTest(0x55aa_55aa_1234'i64)
    let t = newAddrManTable()
    let actualNext = nodeRng().rand(high(int))
    var zeroKey: array[32, byte]
    check t.nkey != zeroKey
    check actualNext == expectedNext

  test "addrman.load cold-start on missing or corrupt peers.dat draws nkey from CSPRNG":
    let dir = createTempDir("nimrod-addrman-key-", "")
    defer: removeDir(dir)
    let ng = newNetGroupManager()
    var zeroKey: array[32, byte]

    seedNodeRngForTest(7777)
    let m1 = addrman.load(dir, ng)
    seedNodeRngForTest(7777)
    let m2 = addrman.load(dir, ng)
    check m1.nkey != zeroKey
    check m2.nkey != zeroKey
    check m1.nkey != m2.nkey

    writeFile(dir / PeersDatabaseFilename, "corrupt header\n")
    seedNodeRngForTest(8888)
    let c1 = addrman.load(dir, ng)
    seedNodeRngForTest(8888)
    let c2 = addrman.load(dir, ng)
    check c1.nkey != zeroKey
    check c2.nkey != zeroKey
    check c1.nkey != c2.nkey

  test "cryptoRandomBytes fills independent secrets without touching nodeRng":
    when declared(cryptoRandomBytes):
      seedNodeRngForTest(987654321'i64)
      let expectedNext = nodeRng().rand(high(int))

      seedNodeRngForTest(987654321'i64)
      var k1, k2, zeroKey: array[32, byte]
      cryptoRandomBytes(k1)
      cryptoRandomBytes(k2)
      let actualNext = nodeRng().rand(high(int))
      check k1 != zeroKey
      check k2 != zeroKey
      check k1 != k2
      check actualNext == expectedNext

      var empty: array[0, byte]
      cryptoRandomBytes(empty)
    else:
      checkpoint "cryptoRandomBytes is not declared in util/rng"
      fail()

  test "control: persisted peers.dat round-trips nkey and bucket placement verbatim":
    let dir = createTempDir("nimrod-addrman-persist-", "")
    defer: removeDir(dir)
    let ng = newNetGroupManager()
    let t1 = newAddrManTable()
    let addr16 = ip4(9, 9, 9, 9)
    let src = ip4(1, 1, 1, 1)
    check t1.add(addr16, 8333, src, 1, 1_700_000_000, ng)
    let slotBefore = t1.newSlotOf(addr16, 8333, ng)
    check slotBefore.isSome
    t1.save(dir)

    let t2 = addrman.load(dir, ng)
    check t2.nkey == t1.nkey
    check t2.newSlotOf(addr16, 8333, ng) == slotBefore
