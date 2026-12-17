/-
  Storage.lean
  Constant-RAM Storage Engine FFI bindings for LeanChain ($LEAN):
    - Fixed 16 MiB in-memory Bloom Filter (134M bits) for O(1) nullifier checks
    - Append-only disk archive streamer for encrypted notes & block headers (O(1) RAM even at 100+ GB!)
-/

namespace LeanChain.Storage

@[extern "lean_bloom_init"]
opaque bloomInit (sizeMB : UInt64) : IO UInt64

@[extern "lean_bloom_reset"]
opaque bloomReset : IO UInt64

@[extern "lean_bloom_may_contain"]
opaque bloomMayContainRaw (nf : @& ByteArray) : UInt8

@[inline] def bloomMayContain (nf : ByteArray) : Bool :=
  bloomMayContainRaw nf == 1

@[extern "lean_bloom_insert"]
opaque bloomInsert (nf : @& ByteArray) : IO Unit

@[extern "lean_bloom_count"]
opaque bloomCount : IO UInt64

@[extern "lean_archive_open"]
opaque archiveOpen (path : @& String) : IO UInt64

@[extern "lean_archive_append"]
opaque archiveAppendRaw (fd : UInt64) (data : @& ByteArray) : IO UInt8

@[inline] def archiveAppend (fd : UInt64) (data : ByteArray) : IO Bool := do
  return (← archiveAppendRaw fd data) == 1

@[extern "lean_archive_close"]
opaque archiveClose (fd : UInt64) : IO Unit

@[extern "lean_archive_bytes_written"]
opaque archiveBytesWritten : IO UInt64

def invalidFd : UInt64 := UInt64.ofNat (UInt64.size - 1)

end LeanChain.Storage
