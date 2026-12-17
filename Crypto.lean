/-
  Crypto.lean
  Audited cryptography bindings via Lean 4 C FFI to `libsodium`.
  Provides:
    - BLAKE2b-256 (32-byte cryptographic hash)
    - Ed25519 (32-byte public key, 64-byte secret key, 64-byte signature)
    - X25519 + Sealed-Box encryption (Privacy-by-Default encrypted notes & Viewing Keys)
    - CSPRNG random bytes
-/

namespace LeanChain.Crypto

/-- Initialize libsodium (safe to call multiple times). -/
@[extern "lean_sodium_init"]
opaque sodiumInit : IO Unit

/-- Cryptographic BLAKE2b-256 hash (32 bytes). -/
@[extern "lean_blake2b_256"]
opaque blake2b256 (msg : @& ByteArray) : ByteArray

/-- Deterministic Ed25519 keypair from seed -> 96 bytes (`pk[32] || sk[64]`). -/
@[extern "lean_ed25519_keypair_from_seed"]
opaque ed25519KeypairFromSeedRaw (seed : @& ByteArray) : ByteArray

/-- Random Ed25519 keypair via CSPRNG -> 96 bytes (`pk[32] || sk[64]`). -/
@[extern "lean_ed25519_keypair_random"]
opaque ed25519KeypairRandomRaw : IO ByteArray

/-- Ed25519 detached signature (64 bytes). -/
@[extern "lean_ed25519_sign"]
opaque ed25519Sign (msg : @& ByteArray) (sk : @& ByteArray) : ByteArray

/-- Ed25519 detached signature verification (returns `1` if valid, `0` if invalid). -/
@[extern "lean_ed25519_verify"]
opaque ed25519VerifyRaw (sig : @& ByteArray) (msg : @& ByteArray) (pk : @& ByteArray) : UInt8

/-- Deterministic X25519 viewing/encryption keypair from seed -> 64 bytes (`pk[32] || sk[32]`). -/
@[extern "lean_x25519_keypair_from_seed"]
opaque x25519KeypairFromSeedRaw (seed : @& ByteArray) : ByteArray

/-- Anonymous sealed-box encryption (X25519 + XSalsa20-Poly1305) for private notes. -/
@[extern "lean_box_seal"]
opaque boxSeal (plaintext : @& ByteArray) (recipientPk : @& ByteArray) : IO ByteArray

/-- Sealed-box decryption using recipient's Viewing Key (`pk32`, `sk32`). Empty on failure. -/
@[extern "lean_box_seal_open"]
opaque boxSealOpen (ciphertext : @& ByteArray) (pk : @& ByteArray) (sk : @& ByteArray) : ByteArray

/-- Cryptographically secure random bytes. -/
@[extern "lean_random_bytes"]
opaque randomBytes (len : USize) : IO ByteArray

/-! ### High-Level Typed Wrappers -/

structure Ed25519Keypair where
  publicKey : ByteArray -- 32 bytes
  secretKey : ByteArray -- 64 bytes
  deriving Inhabited

structure ViewingKeypair where
  publicKey : ByteArray -- 32 bytes (shared to receive encrypted notes)
  secretKey : ByteArray -- 32 bytes (kept private or selectively disclosed for auditing)
  deriving Inhabited

def ed25519FromSeed (seed : ByteArray) : Ed25519Keypair :=
  let raw := ed25519KeypairFromSeedRaw seed
  { publicKey := raw.extract 0 32, secretKey := raw.extract 32 96 }

def ed25519Random : IO Ed25519Keypair := do
  let raw ← ed25519KeypairRandomRaw
  return { publicKey := raw.extract 0 32, secretKey := raw.extract 32 96 }

@[inline] def ed25519Verify (sig msg pk : ByteArray) : Bool :=
  ed25519VerifyRaw sig msg pk == 1

def viewingKeypairFromSeed (seed : ByteArray) : ViewingKeypair :=
  let raw := x25519KeypairFromSeedRaw seed
  { publicKey := raw.extract 0 32, secretKey := raw.extract 32 64 }

/-- Append a `UInt64` in little-endian (8 bytes) to a `ByteArray`. -/
@[inline] def pushUInt64LE (ba : ByteArray) (v : UInt64) : ByteArray :=
  let ba := ba.push (v &&& 0xff).toUInt8
  let ba := ba.push ((v >>> 8) &&& 0xff).toUInt8
  let ba := ba.push ((v >>> 16) &&& 0xff).toUInt8
  let ba := ba.push ((v >>> 24) &&& 0xff).toUInt8
  let ba := ba.push ((v >>> 32) &&& 0xff).toUInt8
  let ba := ba.push ((v >>> 40) &&& 0xff).toUInt8
  let ba := ba.push ((v >>> 48) &&& 0xff).toUInt8
  ba.push ((v >>> 56) &&& 0xff).toUInt8

/-- Read a `UInt64` in little-endian from a `ByteArray` at `offset`. -/
def readUInt64LE (ba : ByteArray) (offset : Nat) : UInt64 :=
  if offset + 8 > ba.size then 0
  else
    let b0 := (ba.get! (offset + 0)).toUInt64
    let b1 := (ba.get! (offset + 1)).toUInt64 <<< 8
    let b2 := (ba.get! (offset + 2)).toUInt64 <<< 16
    let b3 := (ba.get! (offset + 3)).toUInt64 <<< 24
    let b4 := (ba.get! (offset + 4)).toUInt64 <<< 32
    let b5 := (ba.get! (offset + 5)).toUInt64 <<< 40
    let b6 := (ba.get! (offset + 6)).toUInt64 <<< 48
    let b7 := (ba.get! (offset + 7)).toUInt64 <<< 56
    b0 ||| b1 ||| b2 ||| b3 ||| b4 ||| b5 ||| b6 ||| b7

/-- Format a `ByteArray` as a `0x`-prefixed lowercase hex string (optionally truncated to `maxBytes`). -/
def bytesToHex (ba : ByteArray) (maxBytes : Nat := 32) : String :=
  let digits := "0123456789abcdef".toList.toArray
  let limit := min ba.size maxBytes
  Id.run do
    let mut chars : Array Char := Array.mkEmpty (2 + limit * 2)
    chars := chars.push '0'
    chars := chars.push 'x'
    for i in [0:limit] do
      let b := ba.get! i
      chars := chars.push (digits.getD (b >>> 4).toNat '0')
      chars := chars.push (digits.getD (b &&& 0x0f).toNat '0')
    return String.ofList chars.toList

end LeanChain.Crypto
