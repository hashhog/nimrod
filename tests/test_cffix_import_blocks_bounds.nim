## cffix-nimrod-import-blocks-bounds: --import-blocks blk*.dat scanner and
## replay bounds checks (fingerprint nimrod-import-blocks-blkscan-overread).
##
## Core v31.1 ChainstateManager::LoadExternalBlockFile (validation.cpp:4956)
## reads through BufferedFile, rejects nSize < 80 || nSize > MAX_BLOCK_SERIALIZED_SIZE
## (validation.cpp:4991), sets blkdat.SetLimit(nBlockPos + nSize), and catches
## EOF exceptions when a record is truncated at the end of blk*.dat.
##
## nimrod's runBlockImport blk*.dat path checked only pos + 8 <= fileLen and
## 0 < size <= 4_000_000 before copyMem'ing 80 bytes at blockOffset during scan
## and copyMem'ing loc.size bytes at loc.offset during replay, causing:
##   1. IndexDefect when a trailing record ends right after its 8-byte framing;
##   2. Over-reading past fileData.len when a record is truncated mid-header or
##      truncated after its 80-byte block header;
##   3. Over-reading across records (or past fileData.len) when 0 < size < 80.
##
## Calls to the extracted procs added by the fix (scanBlkFile, readBlkRecord)
## are guarded with `when declared(...)` so unmodified master compiles cleanly
## and fails by name through the real runBlockImport seam.
##
## Command:
##   nim c -r tests/test_cffix_import_blocks_bounds.nim

import unittest2
import std/[os, posix, strutils, tables, tempfiles]
import ../src/nimrod {.all.}
import ../src/consensus/[params, validation]
import ../src/primitives/[types, serialize]
import ../src/crypto/hashing
import ../src/storage/chainstate

const
  ProtNone = cint(0x0)
  ProtRead = cint(0x1)
  ProtWrite = cint(0x2)
  MapPrivate = cint(0x02)
  MapAnonymous = cint(0x20)

proc c_mmap(addrHint: pointer, len: csize_t, prot: cint, flags: cint,
            fd: cint, offset: Off): pointer {.importc: "mmap", header: "<sys/mman.h>".}
proc c_munmap(addrPtr: pointer, len: csize_t): cint {.importc: "munmap", header: "<sys/mman.h>".}
proc c_mprotect(addrPtr: pointer, len: csize_t, prot: cint): cint {.importc: "mprotect", header: "<sys/mman.h>".}

template withGuardPage(payload: seq[byte], sliceVar, body: untyped) =
  ## Place `payload` flush against the end of an mmap'd readable region
  ## immediately followed by a PROT_NONE guard page, so reading even 1 byte
  ## past `sliceVar.len` traps at the MMU boundary.
  let pageSize = int(sysconf(SC_PAGESIZE))
  doAssert pageSize >= 4096
  let dataPages = max(1, (payload.len + pageSize - 1) div pageSize)
  let rwBytes = dataPages * pageSize
  let totalBytes = rwBytes + pageSize
  let basePtr = c_mmap(nil, csize_t(totalBytes), ProtRead or ProtWrite,
                       MapPrivate or MapAnonymous, cint(-1), Off(0))
  doAssert basePtr != cast[pointer](-1), "mmap failed"
  try:
    let guardPtr = cast[pointer](cast[uint](basePtr) + uint(rwBytes))
    doAssert c_mprotect(guardPtr, csize_t(pageSize), ProtNone) == 0, "mprotect failed"
    let startPtr = cast[ptr UncheckedArray[byte]](
      cast[uint](basePtr) + uint(rwBytes - payload.len))
    if payload.len > 0:
      copyMem(startPtr, unsafeAddr payload[0], payload.len)
    template sliceVar: openArray[byte] =
      toOpenArray(startPtr, 0, payload.len - 1)
    body
  finally:
    discard c_munmap(basePtr, csize_t(totalBytes))

proc putU32LE(dst: var seq[byte], v: uint32) =
  dst.add(byte(v and 0xff'u32))
  dst.add(byte((v shr 8) and 0xff'u32))
  dst.add(byte((v shr 16) and 0xff'u32))
  dst.add(byte((v shr 24) and 0xff'u32))

proc makeBlkRecord(magic: array[4, byte], declaredSize: uint32,
                   bodyBytes: openArray[byte]): seq[byte] =
  result = newSeqOfCap[byte](8 + bodyBytes.len)
  for b in magic:
    result.add(b)
  result.putU32LE(declaredSize)
  for b in bodyBytes:
    result.add(b)

proc applyXorAt(buf: var seq[byte], startOffset: int, key: array[8, byte]) =
  for i in startOffset ..< buf.len:
    buf[i] = buf[i] xor key[i mod 8]

proc makeCoinbase(height: int32): Transaction =
  let scriptSig = validation.encodeBip34Height(height) & @[byte(0x00)]
  Transaction(
    version: 1,
    inputs: @[TxIn(
      prevOut: OutPoint(txid: TxId(default(array[32, byte])),
                        vout: 0xFFFFFFFF'u32),
      scriptSig: scriptSig,
      sequence: 0xFFFFFFFF'u32)],
    outputs: @[TxOut(
      value: Satoshi(5_000_000_000),
      scriptPubKey: @[byte(0x51)])],
    witnesses: @[],
    lockTime: 0'u32)

proc mineRegtestBlock(prevHash: BlockHash, height: int32, ts: uint32): Block =
  let cb = makeCoinbase(height)
  var header = BlockHeader(
    version: 4,
    prevBlock: prevHash,
    merkleRoot: merkleRoot(@[array[32, byte](cb.txid())]),
    timestamp: ts,
    bits: 0x207fffff'u32,
    nonce: 0'u32)
  # Ensure high byte of nonce is 0x00 (nonce < 2^24; regtest mines in <10 tries).
  while not hashMeetsTarget(BlockHash(doubleSha256(serialize(header))), header.bits):
    inc header.nonce
  doAssert (header.nonce shr 24) == 0'u32
  Block(header: header, txs: @[cb])

proc blockHashOf(blk: Block): BlockHash =
  BlockHash(doubleSha256(serialize(blk.header)))

type
  ImportRunResult = object
    err: string
    output: string
    scannedBlocks: int
    tipHeight: int

proc parseScannedBlocks(output: string): int =
  result = -1
  for line in output.splitLines():
    const prefix = "Scanned blk00000.dat: "
    if line.startsWith(prefix):
      let rest = line[prefix.len .. ^1]
      let sp = rest.find(' ')
      if sp > 0:
        try:
          result = parseInt(rest[0 ..< sp])
        except ValueError:
          discard

proc parseTipHeight(output: string): int =
  result = -1
  for line in output.splitLines():
    const prefix = "Import finished. Tip at height "
    if line.startsWith(prefix):
      try:
        result = parseInt(line[prefix.len .. ^1].strip())
      except ValueError:
        discard

proc runImportWithCapturedOutput(dataDir, blocksDir: string,
                                 headerChain: openArray[(int32, BlockHash)],
                                 blk0Bytes: openArray[byte]): ImportRunResult =
  let p = regtestParams()
  let netDir = dataDir / "regtest"
  createDir(netDir)
  createDir(blocksDir)

  # Pre-populate genesis + active header-height index so runBlockImport walks
  # height 1 .. headerChain.len against blk00000.dat.
  block:
    var cs = newChainState(netDir / "chainstate", p)
    let genesis = buildGenesisBlock(p)
    let gr = cs.connectBlock(genesis, 0)
    doAssert gr.isOk, "genesis connect failed"
    for (h, bh) in headerChain:
      cs.db.putHeightIndex(h, bh)
    cs.close()

  let blkPath = blocksDir / "blk00000.dat"
  var rawStr = newString(blk0Bytes.len)
  if blk0Bytes.len > 0:
    copyMem(addr rawStr[0], unsafeAddr blk0Bytes[0], blk0Bytes.len)
  writeFile(blkPath, rawStr)

  var cfg = defaultConfig()
  cfg.network = "regtest"
  cfg.dataDir = dataDir
  cfg.importBlocks = blocksDir

  let capPath = dataDir / "import-stdout.log"
  let capFile = open(capPath, fmWrite)
  let savedStdout = posix.dup(1)
  doAssert savedStdout >= 0
  flushFile(stdout)
  discard posix.dup2(capFile.getFileHandle(), 1)
  try:
    try:
      runBlockImport(cfg)
    except CatchableError as e:
      result.err = $e.name & ": " & e.msg
    except Defect as e:
      result.err = $e.name & ": " & e.msg
  finally:
    flushFile(stdout)
    discard posix.dup2(savedStdout, 1)
    discard posix.close(savedStdout)
    capFile.close()

  result.output = readFile(capPath)
  result.scannedBlocks = parseScannedBlocks(result.output)
  result.tipHeight = parseTipHeight(result.output)

suite "cffix-nimrod-import-blocks-bounds: blk*.dat scanner and replay bounds":
  let p = regtestParams()
  let genesis = buildGenesisBlock(p)
  let genesisHash = blockHashOf(genesis)
  let blk1 = mineRegtestBlock(genesisHash, 1, genesis.header.timestamp + 600'u32)
  let blk1Hash = blockHashOf(blk1)
  let blk1Ser = serialize(blk1)
  let blk2 = mineRegtestBlock(blk1Hash, 2, genesis.header.timestamp + 1200'u32)
  let blk2Hash = blockHashOf(blk2)
  let blk2Ser = serialize(blk2)
  let blk2HdrSer = serialize(blk2.header)

  # Sanity: coinbase lockTime is 0 so final serialized block byte is 0x00,
  # and mined nonce < 2^24 so final serialized header byte is 0x00.
  doAssert blk2Ser[^1] == 0x00'u8
  doAssert blk2HdrSer.len == 80
  doAssert blk2HdrSer[^1] == 0x00'u8

  test "record truncated right after its 8-byte blk framing header is skipped without IndexDefect":
    var buf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
    buf.add(makeBlkRecord(p.networkMagic, uint32(blk2Ser.len), []))

    when declared(scanBlkFile):
      withGuardPage(buf, guarded):
        var idx = initTable[BlockHash, BlkRecordLoc]()
        let n = scanBlkFile(guarded, 0, p.networkMagic, default(array[8, byte]), idx)
        check n == 1
        check blk1Hash in idx
        check blk2Hash notin idx

    let tmp = createTempDir("nimrod_import_bounds_1_", "")
    defer: removeDir(tmp)
    let r = runImportWithCapturedOutput(
      tmp / "data", tmp / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], buf)
    checkpoint("err=" & r.err & " scanned=" & $r.scannedBlocks & " tip=" & $r.tipHeight)
    check r.err == ""
    check r.scannedBlocks == 1
    check r.tipHeight == 1

  test "record truncated 1 byte short of declared size after its 80-byte header is skipped and not over-read":
    # Missing the final byte of blk2 (lockTime MSB = 0x00). On master, scan
    # indexes blk2 without checking blockOffset + size <= fileLen, and replay
    # copyMem's 1 byte past cachedFileData.len (reading Nim's NUL string
    # terminator 0x00) and connects the truncated record at height 2.
    var buf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
    buf.add(makeBlkRecord(p.networkMagic, uint32(blk2Ser.len),
                          blk2Ser[0 ..< blk2Ser.len - 1]))

    when declared(scanBlkFile):
      withGuardPage(buf, guarded):
        var idx = initTable[BlockHash, BlkRecordLoc]()
        let n = scanBlkFile(guarded, 0, p.networkMagic, default(array[8, byte]), idx)
        check n == 1
        check blk1Hash in idx
        check blk2Hash notin idx

    let tmp = createTempDir("nimrod_import_bounds_2_", "")
    defer: removeDir(tmp)
    let r = runImportWithCapturedOutput(
      tmp / "data", tmp / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], buf)
    checkpoint("err=" & r.err & " scanned=" & $r.scannedBlocks & " tip=" & $r.tipHeight)
    check r.err == ""
    check r.scannedBlocks == 1
    check r.tipHeight == 1

  test "record truncated right after its 80-byte block header (0 tx bytes) is skipped":
    var buf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
    buf.add(makeBlkRecord(p.networkMagic, 81'u32, blk2HdrSer))

    when declared(scanBlkFile):
      withGuardPage(buf, guarded):
        var idx = initTable[BlockHash, BlkRecordLoc]()
        let n = scanBlkFile(guarded, 0, p.networkMagic, default(array[8, byte]), idx)
        check n == 1
        check blk1Hash in idx
        check blk2Hash notin idx

    let tmp = createTempDir("nimrod_import_bounds_3_", "")
    defer: removeDir(tmp)
    let r = runImportWithCapturedOutput(
      tmp / "data", tmp / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], buf)
    checkpoint("err=" & r.err & " scanned=" & $r.scannedBlocks & " tip=" & $r.tipHeight)
    check r.err == ""
    check r.scannedBlocks == 1
    check r.tipHeight == 1
    check "Block accept/connect failed" notin r.output

  test "record truncated mid-80-byte block header is skipped without reading past fileData.len":
    # 79 header bytes present while declared size is blk2Ser.len.
    var buf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
    buf.add(makeBlkRecord(p.networkMagic, uint32(blk2Ser.len),
                          blk2HdrSer[0 ..< 79]))

    when declared(scanBlkFile):
      withGuardPage(buf, guarded):
        var idx = initTable[BlockHash, BlkRecordLoc]()
        let n = scanBlkFile(guarded, 0, p.networkMagic, default(array[8, byte]), idx)
        check n == 1
        check blk1Hash in idx
        check blk2Hash notin idx

      # Also check a shorter partial header (32 bytes) against the PROT_NONE guard page.
      var shortHdrBuf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
      shortHdrBuf.add(makeBlkRecord(p.networkMagic, 200'u32, blk2HdrSer[0 ..< 32]))
      withGuardPage(shortHdrBuf, guardedShort):
        var idx2 = initTable[BlockHash, BlkRecordLoc]()
        let n2 = scanBlkFile(guardedShort, 0, p.networkMagic, default(array[8, byte]), idx2)
        check n2 == 1
        check blk2Hash notin idx2

    let tmp = createTempDir("nimrod_import_bounds_4_", "")
    defer: removeDir(tmp)
    # Only height 1 registered in header chain so master's replay stops at 1
    # after its scanner over-reads the 80th header byte and indexes blk2Hash.
    let r = runImportWithCapturedOutput(
      tmp / "data", tmp / "blocks",
      [(1'i32, blk1Hash)], buf)
    checkpoint("err=" & r.err & " scanned=" & $r.scannedBlocks & " tip=" & $r.tipHeight)
    check r.err == ""
    check r.scannedBlocks == 1
    check r.tipHeight == 1

  test "record with declared size < 80 is rejected before reading an 80-byte header":
    # Declared size 40 (< 80), followed in the buffer by 80 bytes so master's
    # 80-byte header copy stays in-buffer during scan and fails cleanly on
    # indexing/deserialization; head also verifies 40 bytes flush against PROT_NONE.
    var buf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
    buf.add(makeBlkRecord(p.networkMagic, 40'u32, blk2HdrSer))

    when declared(scanBlkFile):
      var tightSmall = makeBlkRecord(p.networkMagic, 40'u32, blk2HdrSer[0 ..< 40])
      withGuardPage(tightSmall, guardedSmall):
        var idxSmall = initTable[BlockHash, BlkRecordLoc]()
        let nSmall = scanBlkFile(guardedSmall, 0, p.networkMagic,
                                 default(array[8, byte]), idxSmall)
        check nSmall == 0
        check idxSmall.len == 0

    when declared(readBlkRecord):
      var exact1 = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
      withGuardPage(exact1, guardedReplay):
        var outBytes: seq[byte]
        # Truncated loc (offset + size > fileData.len)
        check not readBlkRecord(guardedReplay,
          (fileNum: 0, offset: 8'i64, size: blk1Ser.len + 1),
          default(array[8, byte]), outBytes)
        # Undersized loc (size < 80)
        check not readBlkRecord(guardedReplay,
          (fileNum: 0, offset: 8'i64, size: 79),
          default(array[8, byte]), outBytes)
        # Negative offset
        check not readBlkRecord(guardedReplay,
          (fileNum: 0, offset: -1'i64, size: 80),
          default(array[8, byte]), outBytes)
        # Valid exact-end loc succeeds
        check readBlkRecord(guardedReplay,
          (fileNum: 0, offset: 8'i64, size: blk1Ser.len),
          default(array[8, byte]), outBytes)
        check outBytes == blk1Ser

    let tmp = createTempDir("nimrod_import_bounds_5_", "")
    defer: removeDir(tmp)
    let r = runImportWithCapturedOutput(
      tmp / "data", tmp / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], buf)
    checkpoint("err=" & r.err & " scanned=" & $r.scannedBlocks & " tip=" & $r.tipHeight)
    check r.err == ""
    check r.scannedBlocks == 1
    check r.tipHeight == 1

  test "control: exact-fit records (blockOffset + size == fileLen) and zero-padded tails import cleanly":
    var exactBuf = makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser)
    exactBuf.add(makeBlkRecord(p.networkMagic, uint32(blk2Ser.len), blk2Ser))

    when declared(scanBlkFile):
      withGuardPage(exactBuf, guardedExact):
        var idx = initTable[BlockHash, BlkRecordLoc]()
        let n = scanBlkFile(guardedExact, 0, p.networkMagic, default(array[8, byte]), idx)
        check n == 2
        check blk1Hash in idx
        check blk2Hash in idx

    let tmp1 = createTempDir("nimrod_import_bounds_ctrl1_", "")
    defer: removeDir(tmp1)
    let r1 = runImportWithCapturedOutput(
      tmp1 / "data", tmp1 / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], exactBuf)
    checkpoint("exact err=" & r1.err & " scanned=" & $r1.scannedBlocks & " tip=" & $r1.tipHeight)
    check r1.err == ""
    check r1.scannedBlocks == 2
    check r1.tipHeight == 2

    var paddedBuf = exactBuf & newSeq[byte](64)
    let tmp2 = createTempDir("nimrod_import_bounds_ctrl2_", "")
    defer: removeDir(tmp2)
    let r2 = runImportWithCapturedOutput(
      tmp2 / "data", tmp2 / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], paddedBuf)
    checkpoint("padded err=" & r2.err & " scanned=" & $r2.scannedBlocks & " tip=" & $r2.tipHeight)
    check r2.err == ""
    check r2.scannedBlocks == 2
    check r2.tipHeight == 2

  test "XOR-obfuscated blk00000.dat imports complete records and skips a truncated tail record":
    let xorKey: array[8, byte] = [0xaa'u8, 0x55, 0x12, 0x34, 0xde, 0xad, 0xbe, 0xef]
    let genesisSer = serialize(genesis)
    var obfBuf = makeBlkRecord(p.networkMagic, uint32(genesisSer.len), genesisSer)
    obfBuf.add(makeBlkRecord(p.networkMagic, uint32(blk1Ser.len), blk1Ser))
    # Trailing truncated record (0 payload bytes after 8-byte header)
    obfBuf.add(makeBlkRecord(p.networkMagic, uint32(blk2Ser.len), []))
    applyXorAt(obfBuf, 0, xorKey)

    when declared(scanBlkFile):
      withGuardPage(obfBuf, guardedObf):
        var idx = initTable[BlockHash, BlkRecordLoc]()
        let n = scanBlkFile(guardedObf, 0, p.networkMagic, xorKey, idx)
        check n == 2
        check genesisHash in idx
        check blk1Hash in idx
        check blk2Hash notin idx

    let tmp = createTempDir("nimrod_import_bounds_xor_", "")
    defer: removeDir(tmp)
    let r = runImportWithCapturedOutput(
      tmp / "data", tmp / "blocks",
      [(1'i32, blk1Hash), (2'i32, blk2Hash)], obfBuf)
    checkpoint("xor err=" & r.err & " scanned=" & $r.scannedBlocks & " tip=" & $r.tipHeight)
    check r.err == ""
    check r.scannedBlocks == 2
    check r.tipHeight == 1
