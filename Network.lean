/-
  Network.lean
  Cross-platform length-prefixed TCP framing bindings for LeanChain ($LEAN).
  Designed to run over WireGuard / VPN tunnels on both Windows and Linux servers.
-/

namespace LeanChain.Network

@[extern "lean_tcp_listen"]
opaque tcpListen (host : @& String) (port : UInt16) : IO UInt64

@[extern "lean_tcp_accept"]
opaque tcpAccept (listenFd : UInt64) : IO UInt64

@[extern "lean_tcp_connect"]
opaque tcpConnect (host : @& String) (port : UInt16) : IO UInt64

@[extern "lean_tcp_send_frame"]
opaque tcpSendFrameRaw (fd : UInt64) (data : @& ByteArray) : IO UInt8

@[extern "lean_tcp_recv_frame"]
opaque tcpRecvFrame (fd : UInt64) : IO ByteArray

@[extern "lean_tcp_close"]
opaque tcpClose (fd : UInt64) : IO Unit

def invalidSocket : UInt64 := UInt64.ofNat (UInt64.size - 1)

@[inline] def tcpSendFrame (fd : UInt64) (data : ByteArray) : IO Bool := do
  return (← tcpSendFrameRaw fd data) == 1

/-- Send a single request frame to `host:port` and wait for a single response frame. -/
def tcpRequest (host : String) (port : UInt16) (payload : ByteArray) : IO (Option ByteArray) := do
  let fd ← tcpConnect host port
  if fd == invalidSocket then
    return none
  let ok ← tcpSendFrame fd payload
  if !ok then
    tcpClose fd
    return none
  let resp ← tcpRecvFrame fd
  tcpClose fd
  if resp.size == 0 then return none
  return some resp

end LeanChain.Network
