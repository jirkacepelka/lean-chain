/-
  Storage.lean
  Exact Disk-Backed Nullifier Store + Dynamic Bloom Filter + Append-Only Archive FFI.
  Guarantees 0.0000% false rejections via Bloom fast-path + exact disk fallback.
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

@[extern "lean_nf_store_open"]
opaque nfStoreOpenRaw (path : @& String) : IO UInt8

@[inline] def nfStoreOpen (path : String) : IO Bool := do
  return (← nfStoreOpenRaw path) == 1

@[extern "lean_nf_store_contains_exact"]
opaque nfStoreContainsExactRaw (nf : @& ByteArray) : IO UInt8

@[inline] def nfStoreContainsExact (nf : ByteArray) : IO Bool := do
  return (← nfStoreContainsExactRaw nf) == 1

@[extern "lean_nf_store_insert"]
opaque nfStoreInsertRaw (nf : @& ByteArray) : IO UInt8

@[inline] def nfStoreInsert (nf : ByteArray) : IO Bool := do
  return (← nfStoreInsertRaw nf) == 1

@[extern "lean_fsync_file"]
opaque fsyncFileRaw (path : @& String) : IO UInt8

@[inline] def fsyncFile (path : String) : IO Bool := do
  return (← fsyncFileRaw path) == 1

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
