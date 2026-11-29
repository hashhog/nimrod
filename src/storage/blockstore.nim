## Flat file block storage for Bitcoin blocks
## Stores blocks in blk{nnnnn}.dat files matching Bitcoin Core's format
##
## File format: Each block is prefixed with [4-byte magic][4-byte size LE]
## File size capped at 128 MiB (MaxBlockfileSize)
## Pre-allocation in 16 MiB chunks (BlockfileChunkSize)
##
## Pruning support:
## - Automatically delete old block/undo files when storage exceeds target
## - Keep at least 288 blocks of data from the tip for reorg safety
## - Mark pruned blocks in the index (status flags cleared)
##
## References:
## - Bitcoin Core: node/blockstorage.cpp (SaveBlockToDisk, ReadBlockFromDisk)
## - Bitcoin Core: node/blockstorage.cpp (PruneOneBlockFile, FindFilesToPrune)
## - Bitcoin Core: flatfile.cpp (FlatFileSeq, FlatFilePos)

import std/[os, options, streams, strformat, sets, algorithm, tables, locks, posix]
import ./db
import ../primitives/[types, serialize]
import ../crypto/hashing
import ../consensus/params

when defined(linux):
  const FALLOC_FL_KEEP_SIZE = 0x01.cint
  proc c_fallocate(fd: cint, mode: cint, offset: Off, len: Off): cint
    {.importc: "fallocate", header: "<fcntl.h>".}

type
  BlockStoreError* = object of CatchableError

  ## Position within a flat file
  BlockFilePos* = object
    fileNum*: int32       ## File number (blk00000.dat = 0)
    dataPos*: int32       ## Position of block data (after header)

  ## Metadata about a block file
  BlockFileInfo* = object
    nBlocks*: uint32      ## Number of blocks stored in this file
    nSize*: uint32        ## Used bytes in the block file
    nUndoSize*: uint32    ## Used bytes in the corresponding undo file
    nHeightFirst*: uint32 ## Lowest block height in this file
    nHeightLast*: uint32  ## Highest block height in this file
    nTimeFirst*: uint64   ## Earliest block timestamp
    nTimeLast*: uint64    ## Latest block timestamp

  ## Block index entry stored in RocksDB
  ## Maps block hash -> file location + metadata
  BlockIndexEntry* = object
    fileNum*: int32       ## File number
    dataPos*: int32       ## Position of block data in blk file
    undoPos*: int32       ## Position of undo data in rev file (-1 if none)
    height*: int32        ## Block height
    nTx*: uint32          ## Number of transactions
    status*: uint8        ## Block validation status

  ## Manages flat file block storage
  BlockFileManager* = ref object
    dataDir*: string
    currentFileNum*: int32
    currentFileSize*: int32
    fileInfos*: seq[BlockFileInfo]  ## Cached file metadata
    params*: ConsensusParams
    db*: Database         ## RocksDB for block index
    pruneTarget*: uint64  ## Prune target in bytes (0 = disabled)
    pruneMode*: bool      ## Whether pruning is enabled
    maxBlockfileSize*: int
    ioLock: Lock
    writeFile: File
    writeFileOpen: bool
    writeFileNum: int32
    stagedEntries: Table[BlockHash, BlockIndexEntry]
    dirtyFileInfos: Table[int32, BlockFileInfo]
    dirtyLastFileNum: bool

const
  BlockFilePrefix* = "blk"
  UndoFilePrefix* = "rev"
  BlockFileSuffix* = ".dat"
  StorageHeaderBytes* = 8           ## 4 bytes magic + 4 bytes size
  MaxBlockfileSize* = 128 * 1024 * 1024  ## 128 MiB per file
  BlockfileChunkSize* = 0x1000000   ## 16 MiB pre-allocation chunks
  UndofileChunkSize* = 0x1000000    ## 16 MiB pre-allocation chunks for undo
  MaxBlockSerializedSize* = 4_000_000  ## Max block size (4MB with witness)

  # Pruning constants (matching Bitcoin Core)
  MinDiskSpaceForBlockFiles* = uint64(550 * 1024 * 1024)  ## 550 MiB minimum prune target

  # MinBlocksToKeep (288, Core's MIN_BLOCKS_TO_KEEP) is NOT redefined here.
  # It used to be, shadowing the identical constant this module already gets
  # from `../consensus/params` (imported above) -- so the safety margin the
  # pruner enforces and the one the block store enforced were two separate
  # constants that merely happened to agree. pruner.nim had already worked
  # around the clash by qualifying its uses as `params.MinBlocksToKeep`.
  # Single source of truth now; the uses below resolve through the import.

  # Block status flags (matching Bitcoin Core)
  BlockHaveData* = 8'u8
  BlockHaveUndo* = 16'u8
  BlockValidated* = 32'u8
  BlockFailed* = 64'u8

# ============================================================================
# File name helpers
# ============================================================================

proc padFileNum(fileNum: int32): string {.inline, raises: [].} =
  let raw = $fileNum
  if raw.len >= 5:
    return raw
  result = newString(5)
  let pad = 5 - raw.len
  for i in 0 ..< pad:
    result[i] = '0'
  for i in 0 ..< raw.len:
    result[pad + i] = raw[i]

proc blockFileName*(fileNum: int32): string {.raises: [].} =
  ## Generate block file name: blk00000.dat, blk00001.dat, etc.
  BlockFilePrefix & padFileNum(fileNum) & BlockFileSuffix

proc undoFileName*(fileNum: int32): string {.raises: [].} =
  ## Generate undo file name: rev00000.dat, rev00001.dat, etc.
  UndoFilePrefix & padFileNum(fileNum) & BlockFileSuffix

proc blockFilePath*(bfm: BlockFileManager, fileNum: int32): string =
  bfm.dataDir / blockFileName(fileNum)

proc undoFilePath*(bfm: BlockFileManager, fileNum: int32): string =
  bfm.dataDir / undoFileName(fileNum)

# ============================================================================
# Position helpers
# ============================================================================

proc isNull*(pos: BlockFilePos): bool =
  pos.fileNum < 0 or pos.dataPos < 0

proc nullPos*(): BlockFilePos =
  BlockFilePos(fileNum: -1, dataPos: -1)

# ============================================================================
# BlockFileInfo serialization
# ============================================================================

proc serializeBlockFileInfo*(info: BlockFileInfo): seq[byte] =
  var w = BinaryWriter()
  w.writeUint32LE(info.nBlocks)
  w.writeUint32LE(info.nSize)
  w.writeUint32LE(info.nUndoSize)
  w.writeUint32LE(info.nHeightFirst)
  w.writeUint32LE(info.nHeightLast)
  w.writeUint64LE(info.nTimeFirst)
  w.writeUint64LE(info.nTimeLast)
  w.data

proc deserializeBlockFileInfo*(data: seq[byte]): BlockFileInfo =
  var r = BinaryReader(data: data, pos: 0)
  result.nBlocks = r.readUint32LE()
  result.nSize = r.readUint32LE()
  # Handle backward compatibility: old format has 24 bytes, new has 28
  # Old format: nBlocks(4) + nSize(4) + nHeightFirst(4) + nHeightLast(4) + nTimeFirst(8) = 24
  # New format: adds nUndoSize(4) after nSize for 28 bytes
  if data.len >= 28:
    result.nUndoSize = r.readUint32LE()
    result.nHeightFirst = r.readUint32LE()
    result.nHeightLast = r.readUint32LE()
    result.nTimeFirst = r.readUint64LE()
    result.nTimeLast = r.readUint64LE()
  else:
    # Old format - no nUndoSize field
    result.nUndoSize = 0
    result.nHeightFirst = r.readUint32LE()
    result.nHeightLast = r.readUint32LE()
    result.nTimeFirst = r.readUint64LE()
    result.nTimeLast = r.readUint64LE()

# ============================================================================
# BlockIndexEntry serialization
# ============================================================================

proc serializeBlockIndexEntry*(entry: BlockIndexEntry): seq[byte] =
  var w = BinaryWriter()
  w.writeInt32LE(entry.fileNum)
  w.writeInt32LE(entry.dataPos)
  w.writeInt32LE(entry.undoPos)
  w.writeInt32LE(entry.height)
  w.writeUint32LE(entry.nTx)
  w.writeUint8(entry.status)
  w.data

proc deserializeBlockIndexEntry*(data: seq[byte]): BlockIndexEntry =
  var r = BinaryReader(data: data, pos: 0)
  result.fileNum = r.readInt32LE()
  result.dataPos = r.readInt32LE()
  result.undoPos = r.readInt32LE()
  result.height = r.readInt32LE()
  result.nTx = r.readUint32LE()
  result.status = r.readUint8()

# ============================================================================
# Database key helpers
# ============================================================================

proc blockFileInfoKey*(fileNum: int32): seq[byte] =
  ## Key for block file info: 'f' prefix + 4-byte file number BE
  result = @[byte('f')]
  result.add(byte((fileNum shr 24) and 0xff))
  result.add(byte((fileNum shr 16) and 0xff))
  result.add(byte((fileNum shr 8) and 0xff))
  result.add(byte(fileNum and 0xff))

proc blockIndexKey*(hash: BlockHash): seq[byte] =
  ## Key for block index entry: 'b' prefix + block hash
  result = @[byte('b')]
  result.add(@(array[32, byte](hash)))

proc lastBlockFileKey*(): seq[byte] =
  ## Key for storing the current block file number
  @[byte('l')]

# ============================================================================
# File operations
# ============================================================================

proc openBlockFile*(bfm: BlockFileManager, fileNum: int32, forWrite: bool = false): FileStream =
  ## Open a block file for reading or writing
  let path = bfm.blockFilePath(fileNum)
  if forWrite:
    createDir(bfm.dataDir)
    if not fileExists(path):
      # Create new file
      result = newFileStream(path, fmWrite)
    else:
      # Open for read/write (append)
      result = newFileStream(path, fmReadWriteExisting)
  else:
    if fileExists(path):
      result = newFileStream(path, fmRead)
    else:
      result = nil

proc getFileSize*(bfm: BlockFileManager, fileNum: int32): int64 =
  ## Get size of a block file
  let path = bfm.blockFilePath(fileNum)
  if fileExists(path):
    getFileSize(path)
  else:
    0

proc closeWriteHandleLocked(bfm: BlockFileManager) =
  if bfm.writeFileOpen:
    try:
      flushFile(bfm.writeFile)
      close(bfm.writeFile)
    except IOError:
      discard
    bfm.writeFileOpen = false
    bfm.writeFileNum = -1

proc preallocateFile*(bfm: BlockFileManager, fileNum: int32, targetSize: int) =
  ## Pre-allocate file extents in 16 MiB chunks without advancing st_size
  ## (`FALLOC_FL_KEEP_SIZE`), so `getFileSize` always reflects exact written bytes.
  when defined(linux):
    let path = bfm.blockFilePath(fileNum)
    if not fileExists(path):
      return
    let currentSize = getFileSize(path).int
    if targetSize > currentSize:
      let currentChunks = (currentSize + BlockfileChunkSize - 1) div BlockfileChunkSize
      let targetChunks = (targetSize + BlockfileChunkSize - 1) div BlockfileChunkSize
      if targetChunks > currentChunks:
        let newSize = Off(targetChunks * BlockfileChunkSize)
        var f: File
        if open(f, path, fmReadWriteExisting):
          defer: close(f)
          discard c_fallocate(getFileHandle(f), FALLOC_FL_KEEP_SIZE, Off(0), newSize)
  else:
    discard

# ============================================================================
# BlockFileManager initialization
# ============================================================================

proc newBlockFileManager*(dataDir: string, params: ConsensusParams, db: Database = nil): BlockFileManager =
  ## Create a new block file manager
  result = BlockFileManager(
    dataDir: dataDir / "blocks",
    currentFileNum: 0,
    currentFileSize: 0,
    fileInfos: @[],
    params: params,
    db: db,
    maxBlockfileSize: MaxBlockfileSize,
    writeFileOpen: false,
    writeFileNum: -1,
    stagedEntries: initTable[BlockHash, BlockIndexEntry](),
    dirtyFileInfos: initTable[int32, BlockFileInfo](),
    dirtyLastFileNum: false
  )
  initLock(result.ioLock)
  createDir(result.dataDir)

  # Load last block file number from DB if available
  if db != nil:
    let lastFileData = db.get(cfMeta, lastBlockFileKey())
    if lastFileData.isSome and lastFileData.get().len >= 4:
      var r = BinaryReader(data: lastFileData.get(), pos: 0)
      result.currentFileNum = r.readInt32LE()
      result.currentFileSize = int32(result.getFileSize(result.currentFileNum))

proc syncActiveFile*(bfm: BlockFileManager) =
  ## Flush and fsync the active blk*.dat file descriptor so block bodies are
  ## durable on disk before a checkpoint/tip WriteBatch commits.
  if bfm == nil:
    return
  withLock bfm.ioLock:
    if bfm.writeFileOpen:
      try:
        flushFile(bfm.writeFile)
        discard posix.fsync(getFileHandle(bfm.writeFile))
      except IOError:
        discard

proc closeFileHandleForPrune*(bfm: BlockFileManager, fileNum: int32) =
  ## Close cached write handle if it points at `fileNum` prior to unlinking.
  if bfm == nil:
    return
  withLock bfm.ioLock:
    if bfm.writeFileOpen and bfm.writeFileNum == fileNum:
      closeWriteHandleLocked(bfm)

proc close*(bfm: BlockFileManager) =
  ## Close the block file manager (flush file handle and save state to DB)
  if bfm == nil:
    return
  withLock bfm.ioLock:
    closeWriteHandleLocked(bfm)
    if bfm.db != nil:
      var w = BinaryWriter()
      w.writeInt32LE(bfm.currentFileNum)
      bfm.db.put(cfMeta, lastBlockFileKey(), w.data)

# ============================================================================
# Block file info management
# ============================================================================

proc loadFileInfoLocked(bfm: BlockFileManager, fileNum: int32): Option[BlockFileInfo] =
  if fileNum in bfm.dirtyFileInfos:
    return some(bfm.dirtyFileInfos[fileNum])
  if bfm.db == nil:
    return none(BlockFileInfo)
  let data = bfm.db.get(cfMeta, blockFileInfoKey(fileNum))
  if data.isSome:
    return some(deserializeBlockFileInfo(data.get()))
  none(BlockFileInfo)

proc loadFileInfo*(bfm: BlockFileManager, fileNum: int32): Option[BlockFileInfo] =
  ## Load file info from staged overlay or database
  if bfm == nil:
    return none(BlockFileInfo)
  withLock bfm.ioLock:
    result = bfm.loadFileInfoLocked(fileNum)

proc saveFileInfo*(bfm: BlockFileManager, fileNum: int32, info: BlockFileInfo) =
  ## Save file info to database
  if bfm == nil:
    return
  withLock bfm.ioLock:
    bfm.dirtyFileInfos.del(fileNum)
    if bfm.db != nil:
      bfm.db.put(cfMeta, blockFileInfoKey(fileNum), serializeBlockFileInfo(info))

proc accumFileInfo(info: var BlockFileInfo, height: uint32, timestamp: uint64, blockSize: uint32) =
  inc info.nBlocks
  info.nSize += blockSize + uint32(StorageHeaderBytes)
  if height < info.nHeightFirst:
    info.nHeightFirst = height
  if height > info.nHeightLast:
    info.nHeightLast = height
  if timestamp < info.nTimeFirst:
    info.nTimeFirst = timestamp
  if timestamp > info.nTimeLast:
    info.nTimeLast = timestamp

proc updateFileInfo*(bfm: BlockFileManager, fileNum: int32, height: uint32, timestamp: uint64, blockSize: uint32) =
  ## Update file info after adding a block
  var info = bfm.loadFileInfo(fileNum).get(BlockFileInfo(
    nBlocks: 0,
    nSize: 0,
    nHeightFirst: high(uint32),
    nHeightLast: 0,
    nTimeFirst: high(uint64),
    nTimeLast: 0
  ))
  accumFileInfo(info, height, timestamp, blockSize)
  bfm.saveFileInfo(fileNum, info)

# ============================================================================
# Find position for new block
# ============================================================================

proc findNextBlockPosLocked(bfm: BlockFileManager, blockSize: int, staged: bool): BlockFilePos =
  let totalSize = blockSize + StorageHeaderBytes
  let maxSize = if bfm.maxBlockfileSize > 0: bfm.maxBlockfileSize else: MaxBlockfileSize
  let currentSize = bfm.getFileSize(bfm.currentFileNum).int

  if currentSize > 0 and currentSize + totalSize > maxSize:
    closeWriteHandleLocked(bfm)
    inc bfm.currentFileNum
    bfm.currentFileSize = 0
    if staged:
      bfm.dirtyLastFileNum = true
    elif bfm.db != nil:
      var w = BinaryWriter()
      w.writeInt32LE(bfm.currentFileNum)
      bfm.db.put(cfMeta, lastBlockFileKey(), w.data)

  let fileSize = bfm.getFileSize(bfm.currentFileNum).int
  let neededSize = fileSize + totalSize
  bfm.preallocateFile(bfm.currentFileNum, neededSize)

  result = BlockFilePos(
    fileNum: bfm.currentFileNum,
    dataPos: int32(fileSize + StorageHeaderBytes)
  )

proc findNextBlockPos*(bfm: BlockFileManager, blockSize: int): BlockFilePos =
  ## Find position for a new block, possibly opening a new file
  ## Returns position where block data will start (after header)
  withLock bfm.ioLock:
    result = bfm.findNextBlockPosLocked(blockSize, staged = false)

# ============================================================================
# Write block to disk
# ============================================================================

proc saveBlockToDiskImpl(bfm: BlockFileManager, blk: Block, height: int32,
                         staged: bool): tuple[pos: BlockFilePos, ok: bool] =
  let blockData = serialize(blk)
  let blockSize = blockData.len

  if blockSize > MaxBlockSerializedSize:
    return (nullPos(), false)

  withLock bfm.ioLock:
    let pos = bfm.findNextBlockPosLocked(blockSize, staged = staged)
    let path = bfm.blockFilePath(pos.fileNum)
    createDir(bfm.dataDir)

    if not bfm.writeFileOpen or bfm.writeFileNum != pos.fileNum:
      closeWriteHandleLocked(bfm)
      let mode = if fileExists(path): fmReadWriteExisting else: fmReadWrite
      if not open(bfm.writeFile, path, mode):
        return (nullPos(), false)
      bfm.writeFileOpen = true
      bfm.writeFileNum = pos.fileNum

    let headerPos = pos.dataPos - int32(StorageHeaderBytes)
    try:
      setFilePos(bfm.writeFile, int64(headerPos))
      var hdr: array[StorageHeaderBytes, byte]
      for i in 0 ..< 4:
        hdr[i] = bfm.params.networkMagic[i]
      let size = uint32(blockSize)
      hdr[4] = byte(size and 0xFF)
      hdr[5] = byte((size shr 8) and 0xFF)
      hdr[6] = byte((size shr 16) and 0xFF)
      hdr[7] = byte((size shr 24) and 0xFF)

      if writeBuffer(bfm.writeFile, addr hdr[0], StorageHeaderBytes) != StorageHeaderBytes:
        closeWriteHandleLocked(bfm)
        return (nullPos(), false)
      if blockSize > 0 and writeBuffer(bfm.writeFile, unsafeAddr blockData[0], blockSize) != blockSize:
        closeWriteHandleLocked(bfm)
        return (nullPos(), false)
      flushFile(bfm.writeFile)
    except IOError:
      closeWriteHandleLocked(bfm)
      return (nullPos(), false)

    var info = bfm.loadFileInfoLocked(pos.fileNum).get(BlockFileInfo(
      nBlocks: 0,
      nSize: 0,
      nHeightFirst: high(uint32),
      nHeightLast: 0,
      nTimeFirst: high(uint64),
      nTimeLast: 0
    ))
    accumFileInfo(info, uint32(max(0'i32, height)), blk.header.timestamp.uint64, uint32(blockSize))
    if staged:
      bfm.dirtyFileInfos[pos.fileNum] = info
      bfm.dirtyLastFileNum = true
    else:
      bfm.dirtyFileInfos.del(pos.fileNum)
      if bfm.db != nil:
        bfm.db.put(cfMeta, blockFileInfoKey(pos.fileNum), serializeBlockFileInfo(info))

    bfm.currentFileSize = headerPos + int32(StorageHeaderBytes + blockSize)
    return (pos, true)

proc saveBlockToDisk*(bfm: BlockFileManager, blk: Block, height: int32): tuple[pos: BlockFilePos, ok: bool] =
  ## Write a block to disk in flat file format
  ## Returns the file position for later retrieval
  ##
  ## File format per block:
  ##   [magic: 4 bytes] [size: 4 bytes LE] [block data: variable]
  bfm.saveBlockToDiskImpl(blk, height, staged = false)

# ============================================================================
# Read block from disk
# ============================================================================

proc readBlockFromDisk*(bfm: BlockFileManager, pos: BlockFilePos): tuple[blk: Block, ok: bool] =
  ## Read a block from disk at the given position
  ## Validates magic number and size before reading
  if bfm == nil or pos.isNull:
    return (Block(), false)

  let headerPos = pos.dataPos - int32(StorageHeaderBytes)
  if headerPos < 0:
    return (Block(), false)

  let path = bfm.blockFilePath(pos.fileNum)
  if not fileExists(path):
    return (Block(), false)

  var f: File
  if not open(f, path, fmRead):
    return (Block(), false)
  defer: close(f)

  var hdr: array[StorageHeaderBytes, byte]
  try:
    setFilePos(f, int64(headerPos))
    if readBuffer(f, addr hdr[0], StorageHeaderBytes) != StorageHeaderBytes:
      return (Block(), false)
  except IOError:
    return (Block(), false)

  var magic: array[4, byte]
  for i in 0 ..< 4:
    magic[i] = hdr[i]
  if magic != bfm.params.networkMagic:
    return (Block(), false)

  let size = uint32(hdr[4]) or
             (uint32(hdr[5]) shl 8) or
             (uint32(hdr[6]) shl 16) or
             (uint32(hdr[7]) shl 24)

  if size == 0 or size > uint32(MaxBlockSerializedSize):
    return (Block(), false)

  var blockData = newSeq[byte](int(size))
  try:
    if readBuffer(f, addr blockData[0], int(size)) != int(size):
      return (Block(), false)
  except IOError:
    return (Block(), false)

  try:
    let blk = deserializeBlock(blockData)
    result = (blk, true)
  except CatchableError:
    result = (Block(), false)
  except Exception:
    result = (Block(), false)

proc readBlockFromDisk*(bfm: BlockFileManager, pos: BlockFilePos, expectedHash: BlockHash): tuple[blk: Block, ok: bool] =
  ## Read a block from disk and verify its hash
  let (blk, ok) = bfm.readBlockFromDisk(pos)
  if not ok:
    return (Block(), false)

  # Verify block hash
  let headerBytes = serialize(blk.header)
  let hash = BlockHash(doubleSha256(headerBytes))

  if hash != expectedHash:
    return (Block(), false)

  result = (blk, true)

# ============================================================================
# Block index operations
# ============================================================================

proc putBlockIndex*(bfm: BlockFileManager, hash: BlockHash, entry: BlockIndexEntry) =
  ## Store block index entry in database
  if bfm == nil:
    return
  withLock bfm.ioLock:
    bfm.stagedEntries.del(hash)
  if bfm.db != nil:
    bfm.db.put(cfBlockIndex, blockIndexKey(hash), serializeBlockIndexEntry(entry))

proc getBlockIndex*(bfm: BlockFileManager, hash: BlockHash): Option[BlockIndexEntry] =
  ## Get block index entry from staged IBD overlay or database
  if bfm == nil:
    return none(BlockIndexEntry)
  withLock bfm.ioLock:
    if hash in bfm.stagedEntries:
      return some(bfm.stagedEntries[hash])
  if bfm.db == nil:
    return none(BlockIndexEntry)

  let data = bfm.db.get(cfBlockIndex, blockIndexKey(hash))
  if data.isSome:
    return some(deserializeBlockIndexEntry(data.get()))
  none(BlockIndexEntry)

proc hasValidBlockAtPos*(bfm: BlockFileManager, pos: BlockFilePos,
                         expectedHash: BlockHash): bool {.gcsafe, raises: [].} =
  ## Verify `blk<fileNum>.dat` holds a complete framed block at `pos.dataPos`
  ## whose 80-byte header hashes to `expectedHash`. Prevents foreign or
  ## truncated `FlatFilePos` coordinates from reporting `hasBlockBody == true`.
  if bfm == nil or pos.fileNum < 0 or pos.dataPos < int32(StorageHeaderBytes):
    return false
  let headerPos = int64(pos.dataPos) - int64(StorageHeaderBytes)
  {.cast(gcsafe).}:
    try:
      let path = bfm.blockFilePath(pos.fileNum)
      if not fileExists(path):
        return false
      var f: File
      if not open(f, path, fmRead):
        return false
      defer: close(f)
      let fsize = getFileSize(f)
      if fsize < int64(pos.dataPos) + 80:
        return false
      var buf: array[StorageHeaderBytes + 80, byte]
      setFilePos(f, headerPos)
      if readBuffer(f, addr buf[0], buf.len) != buf.len:
        return false
      var magic: array[4, byte]
      for i in 0 ..< 4:
        magic[i] = buf[i]
      if magic != bfm.params.networkMagic:
        return false
      let size = uint32(buf[4]) or
                 (uint32(buf[5]) shl 8) or
                 (uint32(buf[6]) shl 16) or
                 (uint32(buf[7]) shl 24)
      if size < 80 or size > uint32(MaxBlockSerializedSize):
        return false
      if int64(pos.dataPos) + int64(size) > fsize:
        return false
      let hdrHash = BlockHash(doubleSha256(buf[StorageHeaderBytes ..< StorageHeaderBytes + 80]))
      result = (hdrHash == expectedHash)
    except CatchableError:
      result = false
    except Exception:
      result = false

proc hasBlockOnDisk*(bfm: BlockFileManager, hash: BlockHash): bool {.gcsafe, raises: [].} =
  ## Check if block data exists on disk
  if bfm == nil:
    return false
  try:
    let entry = bfm.getBlockIndex(hash)
    if entry.isNone:
      return false
    let e = entry.get()
    if (e.status and BlockHaveData) == 0:
      return false
    if e.fileNum < 0 or e.dataPos < StorageHeaderBytes:
      return false
    bfm.hasValidBlockAtPos(BlockFilePos(fileNum: e.fileNum, dataPos: e.dataPos), hash)
  except CatchableError:
    false
  except Exception:
    false

proc clearBlockBodyIndex*(bfm: BlockFileManager, hash: BlockHash,
                          batch: WriteBatch = nil) =
  ## Clear `BlockHaveData` and file coordinates for `hash` (used by pruning
  ## and `deleteBlockBody` hole-injection tests).
  if bfm == nil:
    return
  let entryOpt = bfm.getBlockIndex(hash)
  withLock bfm.ioLock:
    bfm.stagedEntries.del(hash)
  if entryOpt.isSome:
    var entry = entryOpt.get()
    entry.status = entry.status and (not BlockHaveData)
    entry.status = entry.status and (not BlockHaveUndo)
    entry.fileNum = -1
    entry.dataPos = -1
    entry.undoPos = -1
    if batch != nil:
      batch.put(cfBlockIndex, blockIndexKey(hash), serializeBlockIndexEntry(entry))
    elif bfm.db != nil:
      bfm.db.put(cfBlockIndex, blockIndexKey(hash), serializeBlockIndexEntry(entry))

proc stageMetaToBatch*(bfm: BlockFileManager, batch: WriteBatch) =
  ## Ensure active `blk*.dat` bytes are fsynced on disk, then stage accumulated
  ## `BlockFileInfo` and `lastBlockFileKey` updates into `batch` so they commit
  ## atomically with `cfBlockIndex` and `cfMeta` tip pointers.
  if bfm == nil or batch == nil:
    return
  bfm.syncActiveFile()
  withLock bfm.ioLock:
    for fileNum, info in bfm.dirtyFileInfos:
      batch.put(cfMeta, blockFileInfoKey(fileNum), serializeBlockFileInfo(info))
    if bfm.dirtyLastFileNum or bfm.dirtyFileInfos.len > 0:
      var w = BinaryWriter()
      w.writeInt32LE(bfm.currentFileNum)
      batch.put(cfMeta, lastBlockFileKey(), w.data)

proc clearStagedAfterCommit*(bfm: BlockFileManager) =
  ## Clear in-memory staged index/fileInfo overlays once `batch` has committed.
  if bfm == nil:
    return
  withLock bfm.ioLock:
    bfm.stagedEntries.clear()
    bfm.dirtyFileInfos.clear()
    bfm.dirtyLastFileNum = false

proc discardStagedBlock*(bfm: BlockFileManager, hash: BlockHash) =
  ## Drop an uncommitted staged entry when a single-block batch fails to commit.
  if bfm == nil:
    return
  withLock bfm.ioLock:
    bfm.stagedEntries.del(hash)

# ============================================================================
# High-level block storage API
# ============================================================================

proc storeBlock*(bfm: BlockFileManager, blk: Block, height: int32,
                 batch: WriteBatch = nil): Option[BlockFilePos] =
  ## Store a block once in flat `blk*.dat` files and record its index entry.
  ## When `batch != nil`, index/metadata writes are staged into `batch` (and
  ## shadowed in memory so reads succeed before `batch` commits).
  if bfm == nil:
    return none(BlockFilePos)
  let headerBytes = serialize(blk.header)
  let hash = BlockHash(doubleSha256(headerBytes))

  # Check if already stored on disk
  let existing = bfm.getBlockIndex(hash)
  if existing.isSome and (existing.get().status and BlockHaveData) != 0 and
     existing.get().fileNum >= 0 and existing.get().dataPos >= StorageHeaderBytes and
     fileExists(bfm.blockFilePath(existing.get().fileNum)):
    return some(BlockFilePos(
      fileNum: existing.get().fileNum,
      dataPos: existing.get().dataPos
    ))

  # Save to disk
  let (pos, ok) = bfm.saveBlockToDiskImpl(blk, height, staged = (batch != nil))
  if not ok:
    return none(BlockFilePos)

  # Create index entry
  let entry = BlockIndexEntry(
    fileNum: pos.fileNum,
    dataPos: pos.dataPos,
    undoPos: -1,  # No undo data yet
    height: height,
    nTx: uint32(blk.txs.len),
    status: BlockHaveData
  )
  if batch != nil:
    withLock bfm.ioLock:
      bfm.stagedEntries[hash] = entry
    batch.put(cfBlockIndex, blockIndexKey(hash), serializeBlockIndexEntry(entry))
  else:
    bfm.putBlockIndex(hash, entry)

  some(pos)

proc loadBlock*(bfm: BlockFileManager, hash: BlockHash): Option[Block] =
  ## Load a block by hash from disk
  let entry = bfm.getBlockIndex(hash)
  if entry.isNone:
    return none(Block)

  if (entry.get().status and BlockHaveData) == 0:
    return none(Block)

  let pos = BlockFilePos(
    fileNum: entry.get().fileNum,
    dataPos: entry.get().dataPos
  )

  let (blk, ok) = bfm.readBlockFromDisk(pos, hash)
  if ok:
    some(blk)
  else:
    none(Block)

proc updateUndoPos*(bfm: BlockFileManager, hash: BlockHash, undoPos: int32) =
  ## Update block index entry with undo position
  let entryOpt = bfm.getBlockIndex(hash)
  if entryOpt.isSome:
    var entry = entryOpt.get()
    entry.undoPos = undoPos
    entry.status = entry.status or BlockHaveUndo
    bfm.putBlockIndex(hash, entry)

proc setBlockValidated*(bfm: BlockFileManager, hash: BlockHash) =
  ## Mark block as validated
  let entryOpt = bfm.getBlockIndex(hash)
  if entryOpt.isSome:
    var entry = entryOpt.get()
    entry.status = entry.status or BlockValidated
    bfm.putBlockIndex(hash, entry)

proc setBlockFailed*(bfm: BlockFileManager, hash: BlockHash) =
  ## Mark block as failed validation
  let entryOpt = bfm.getBlockIndex(hash)
  if entryOpt.isSome:
    var entry = entryOpt.get()
    entry.status = entry.status or BlockFailed
    bfm.putBlockIndex(hash, entry)

# ============================================================================
# Undo size tracking
# ============================================================================

proc updateFileUndoSize*(bfm: BlockFileManager, fileNum: int32, undoSize: uint32) =
  ## Update file info with undo data size
  var info = bfm.loadFileInfo(fileNum).get(BlockFileInfo(
    nBlocks: 0,
    nSize: 0,
    nUndoSize: 0,
    nHeightFirst: high(uint32),
    nHeightLast: 0,
    nTimeFirst: high(uint64),
    nTimeLast: 0
  ))

  info.nUndoSize += undoSize
  bfm.saveFileInfo(fileNum, info)

# ============================================================================
# Pruning support
# ============================================================================

proc isPruneMode*(bfm: BlockFileManager): bool =
  ## Check if pruning is enabled
  bfm.pruneMode

proc getPruneTarget*(bfm: BlockFileManager): uint64 =
  ## Get the pruning target in bytes
  bfm.pruneTarget

proc setPruneTarget*(bfm: BlockFileManager, target: uint64) =
  ## Set the pruning target in bytes
  ## Minimum is 550 MiB (MinDiskSpaceForBlockFiles)
  if target > 0:
    bfm.pruneTarget = max(target, MinDiskSpaceForBlockFiles)
    bfm.pruneMode = true
  else:
    bfm.pruneTarget = 0
    bfm.pruneMode = false

proc maxBlockfileNum*(bfm: BlockFileManager): int32 =
  ## Get the highest block file number (honouring DB state shared across instances)
  result = bfm.currentFileNum
  if bfm != nil and bfm.db != nil:
    let lastFileData = bfm.db.get(cfMeta, lastBlockFileKey())
    if lastFileData.isSome and lastFileData.get().len >= 4:
      var r = BinaryReader(data: lastFileData.get(), pos: 0)
      let persisted = r.readInt32LE()
      if persisted > result:
        result = persisted

proc calculateCurrentUsage*(bfm: BlockFileManager): uint64 =
  ## Calculate total disk usage for block and undo files
  ## Reference: Bitcoin Core BlockManager::CalculateCurrentUsage
  var total: uint64 = 0
  let maxFile = bfm.maxBlockfileNum()
  for fileNum in 0 .. maxFile:
    let infoOpt = bfm.loadFileInfo(fileNum)
    if infoOpt.isSome:
      let info = infoOpt.get()
      total += uint64(info.nSize) + uint64(info.nUndoSize)
  total

proc isBlockPruned*(bfm: BlockFileManager, hash: BlockHash): bool =
  ## Check if a block has been pruned (data no longer available)
  let entry = bfm.getBlockIndex(hash)
  if entry.isNone:
    return false  # Block doesn't exist
  # Block is pruned if we know about it but don't have data
  (entry.get().status and BlockHaveData) == 0

proc pruneOneBlockFile*(bfm: BlockFileManager, fileNum: int32,
                        blockHashes: seq[BlockHash]) =
  ## Mark all blocks in a file as pruned
  ## Clears BLOCK_HAVE_DATA and BLOCK_HAVE_UNDO flags, resets file positions
  ## Reference: Bitcoin Core BlockManager::PruneOneBlockFile
  ##
  ## blockHashes: list of block hashes that are in this file
  ##              (caller should iterate block index to find them)

  for hash in blockHashes:
    let entryOpt = bfm.getBlockIndex(hash)
    if entryOpt.isSome:
      var entry = entryOpt.get()
      if entry.fileNum == fileNum:
        # Clear data and undo flags
        entry.status = entry.status and (not BlockHaveData)
        entry.status = entry.status and (not BlockHaveUndo)
        # Reset file positions
        entry.fileNum = 0
        entry.dataPos = 0
        entry.undoPos = 0
        bfm.putBlockIndex(hash, entry)

  # Get current file info to preserve height info for getPruneHeight
  let existingInfo = bfm.loadFileInfo(fileNum).get(BlockFileInfo())

  # Clear the file info but preserve height info for pruning tracking
  let emptyInfo = BlockFileInfo(
    nBlocks: 0,
    nSize: 0,
    nUndoSize: 0,
    nHeightFirst: existingInfo.nHeightFirst,  # Preserve for tracking
    nHeightLast: existingInfo.nHeightLast,    # Preserve for tracking
    nTimeFirst: 0,
    nTimeLast: 0
  )
  bfm.saveFileInfo(fileNum, emptyInfo)

proc unlinkPrunedFiles*(bfm: BlockFileManager, filesToPrune: HashSet[int32]) =
  ## Delete pruned block and undo files from disk
  ## Reference: Bitcoin Core BlockManager::UnlinkPrunedFiles
  for fileNum in filesToPrune:
    let blkPath = bfm.blockFilePath(fileNum)
    let revPath = bfm.undoFilePath(fileNum)

    if fileExists(blkPath):
      try:
        removeFile(blkPath)
      except OSError:
        discard  # Ignore deletion errors

    if fileExists(revPath):
      try:
        removeFile(revPath)
      except OSError:
        discard  # Ignore deletion errors

proc findFilesToPruneManual*(
  bfm: BlockFileManager,
  targetHeight: int32,
  chainHeight: int32,
  getBlockHashesInFile: proc(fileNum: int32): seq[BlockHash]
): tuple[filesToPrune: HashSet[int32], prunedCount: int] =
  ## Find files that can be pruned up to a target height (manual pruning)
  ## Returns set of file numbers to prune
  ## Reference: Bitcoin Core BlockManager::FindFilesToPruneManual
  ##
  ## targetHeight: prune blocks up to this height
  ## chainHeight: current chain tip height
  ## getBlockHashesInFile: callback to get block hashes in a file (for pruneOneBlockFile)

  result.filesToPrune.init()
  result.prunedCount = 0

  if not bfm.pruneMode:
    return

  if chainHeight < 0:
    return

  # Calculate safe prune range
  # Never prune within MinBlocksToKeep of the tip
  let lastBlockCanPrune = min(targetHeight, chainHeight - MinBlocksToKeep)
  if lastBlockCanPrune < 0:
    return

  for fileNum in 0 .. bfm.currentFileNum:
    let infoOpt = bfm.loadFileInfo(fileNum)
    if infoOpt.isNone:
      continue

    let info = infoOpt.get()

    # Skip already pruned files
    if info.nSize == 0:
      continue

    # Skip if file contains blocks we need to keep
    if int32(info.nHeightLast) > lastBlockCanPrune:
      continue

    # Mark blocks in this file as pruned
    let hashes = getBlockHashesInFile(fileNum)
    bfm.pruneOneBlockFile(fileNum, hashes)

    result.filesToPrune.incl(fileNum)
    inc result.prunedCount

proc findFilesToPrune*(
  bfm: BlockFileManager,
  chainHeight: int32,
  getBlockHashesInFile: proc(fileNum: int32): seq[BlockHash]
): tuple[filesToPrune: HashSet[int32], prunedCount: int] =
  ## Find files that should be pruned to stay under the target size
  ## Returns set of file numbers to prune
  ## Reference: Bitcoin Core BlockManager::FindFilesToPrune
  ##
  ## chainHeight: current chain tip height
  ## getBlockHashesInFile: callback to get block hashes in a file

  result.filesToPrune.init()
  result.prunedCount = 0

  if not bfm.pruneMode or bfm.pruneTarget == 0:
    return

  if chainHeight < 0:
    return

  let target = bfm.pruneTarget
  var currentUsage = bfm.calculateCurrentUsage()

  # Buffer for upcoming allocations
  let buffer = uint64(BlockfileChunkSize + UndofileChunkSize)

  if currentUsage + buffer < target:
    return  # No pruning needed

  # Calculate safe prune range
  let lastBlockCanPrune = chainHeight - MinBlocksToKeep
  if lastBlockCanPrune < 0:
    return

  # Prune files in order (oldest first)
  for fileNum in 0 .. bfm.currentFileNum:
    # Check if we've pruned enough
    if currentUsage + buffer < target:
      break

    let infoOpt = bfm.loadFileInfo(fileNum)
    if infoOpt.isNone:
      continue

    let info = infoOpt.get()

    # Skip already pruned files
    if info.nSize == 0:
      continue

    # Skip if file contains blocks we need to keep
    if int32(info.nHeightLast) > lastBlockCanPrune:
      continue

    let bytesToPrune = uint64(info.nSize) + uint64(info.nUndoSize)

    # Mark blocks in this file as pruned
    let hashes = getBlockHashesInFile(fileNum)
    bfm.pruneOneBlockFile(fileNum, hashes)

    result.filesToPrune.incl(fileNum)
    inc result.prunedCount
    currentUsage -= bytesToPrune

proc getPruneHeight*(bfm: BlockFileManager): int32 =
  ## Get the lowest height of pruned blocks (first block we don't have data for)
  ## Returns -1 if nothing has been pruned
  ## This helps determine what data is available
  var lowestPrunedHeight: int32 = -1

  for fileNum in 0 .. bfm.currentFileNum:
    let infoOpt = bfm.loadFileInfo(fileNum)
    if infoOpt.isNone:
      continue

    let info = infoOpt.get()

    # If nSize is 0, this file was pruned
    # The highest height in a pruned file tells us how far we've pruned
    if info.nSize == 0 and info.nHeightLast > 0:
      if lowestPrunedHeight < 0 or int32(info.nHeightLast) > lowestPrunedHeight:
        lowestPrunedHeight = int32(info.nHeightLast)

  # Return the height after the last pruned block
  if lowestPrunedHeight >= 0:
    lowestPrunedHeight + 1
  else:
    -1
