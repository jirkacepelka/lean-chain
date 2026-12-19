import Lake
open Lake DSL

def sodiumIncludeDir : String := "vendor/libsodium/include"
def sodiumLibPath : String := "vendor/libsodium/lib/libsodium.a"

package LeanChain where
  moreLinkArgs :=
    if System.Platform.isWindows then
      #[sodiumLibPath, "-lws2_32"]
    else
      #["/usr/lib/x86_64-linux-gnu/libsodium.a"]

target crypto_ffi.o pkg : System.FilePath := do
  let oFile := pkg.buildDir / "c" / "crypto_ffi.o"
  let srcJob ← inputTextFile <| pkg.dir / "c" / "crypto_ffi.c"
  let weakArgs :=
    if System.Platform.isWindows then
      #["-I", (pkg.dir / sodiumIncludeDir).toString, "-DSODIUM_STATIC=1", "-O2"]
    else
      #["-O2"]
  buildLeanO oFile srcJob weakArgs #["-fPIC"]

target net_ffi.o pkg : System.FilePath := do
  let oFile := pkg.buildDir / "c" / "net_ffi.o"
  let srcJob ← inputTextFile <| pkg.dir / "c" / "net_ffi.c"
  buildLeanO oFile srcJob #["-O2"] #["-fPIC"]

target storage_ffi.o pkg : System.FilePath := do
  let oFile := pkg.buildDir / "c" / "storage_ffi.o"
  let srcJob ← inputTextFile <| pkg.dir / "c" / "storage_ffi.c"
  buildLeanO oFile srcJob #["-O2"] #["-fPIC"]

extern_lib libleanchain_ffi pkg := do
  let cryptoO ← crypto_ffi.o.fetch
  let netO ← net_ffi.o.fetch
  let storageO ← storage_ffi.o.fetch
  let name := nameToStaticLib "leanchain_ffi"
  buildStaticLib (pkg.staticLibDir / name) #[cryptoO, netO, storageO]

@[default_target]
lean_lib LeanChain where
  roots := #[`Crypto, `Network, `Storage, `Types, `State, `Consensus, `L3Proofs, `Covenants, `Proofs]

@[default_target]
lean_exe leanchain where
  root := `Main
