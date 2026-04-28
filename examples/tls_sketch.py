"""
TLS + ML-KEM integration sketch
================================
Architecture for using ML-KEM as the key exchange in a TLS-like
handshake between two Python processes.

This file shows the INTENDED integration design, not a finished
implementation.  It uses:

  - Python's ssl module for the TLS transport layer (classical auth).
  - ML-KEM in the APPLICATION layer for the post-quantum shared secret.
  - A hybrid key derivation: K_hybrid = HKDF(K_classical ‖ K_pqc)
    so that security holds even if one primitive is broken.

Future full implementation checklist
--------------------------------------
  [ ] Replace application-layer PQC with a proper TLS 1.3 extension
      (RFC 8446 §4.2 key_share) once Python ssl / OpenSSL support it.
  [ ] Use oqs-provider + OpenSSL 3.x for native ML-KEM in TLS handshake.
  [ ] Add certificate / peer authentication (separate from key exchange).
  [ ] Key logging: write SSLKEYLOGFILE entries so Wireshark can decrypt.
  [ ] Scapy / tcpdump capture of ciphertext + printed K for lab use.

Run (two terminals):
  python examples/tls_sketch.py server
  python examples/tls_sketch.py client
"""

import sys, os, socket, threading, hashlib, hmac, struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mlkem import MLKEM768   # use Category-3 for TLS analogy

# ── Hybrid KDF ────────────────────────────────────────────────────────────────

def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """Minimal HKDF-Expand (RFC 5869) for hybrid key derivation."""
    okm = b""
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm += prev
        counter += 1
    return okm[:length]


def derive_hybrid_key(
    classical_secret: bytes,
    pqc_secret: bytes,
    label: bytes = b"mlkem-tls-hybrid-v1",
) -> bytes:
    """
    Combine a classical ECDH/RSA-derived secret with the ML-KEM shared secret.

    K_hybrid = HKDF-Expand(SHA256(K_classical ‖ K_pqc), label, 32)

    This hybrid approach guarantees security as long as at least ONE
    of the two primitives remains secure.
    """
    combined_ikm = hashlib.sha256(classical_secret + pqc_secret).digest()
    return hkdf_expand(combined_ikm, label)


# ── Protocol framing ──────────────────────────────────────────────────────────

def send_frame(sock: socket.socket, data: bytes) -> None:
    """Send length-prefixed frame."""
    sock.sendall(struct.pack(">I", len(data)) + data)

def recv_frame(sock: socket.socket) -> bytes:
    """Receive length-prefixed frame."""
    raw_len = _recv_exact(sock, 4)
    length = struct.unpack(">I", raw_len)[0]
    return _recv_exact(sock, length)

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed prematurely")
        buf += chunk
    return buf


# ── Application-layer PQC handshake ──────────────────────────────────────────

class MLKEMHandshake:
    """
    Performs a PQC key establishment ON TOP of an existing TCP / TLS socket.

    Roles
    -----
    Responder (server):
      1. Generate (ek, dk) with ML-KEM.
      2. Send ek → initiator.
      3. Receive ciphertext c ← initiator.
      4. Decapsulate c → K_pqc.

    Initiator (client):
      1. Receive ek ← responder.
      2. Encapsulate → (K_pqc, c).
      3. Send c → responder.
    """

    def __init__(self, kem=MLKEM768):
        self.kem = kem

    def server_handshake(
        self, sock: socket.socket, classical_secret: bytes = b"\x00" * 32
    ) -> bytes:
        """
        Server side of the handshake.
        Returns 32-byte hybrid shared key.
        """
        ek, dk = self.kem.keygen()
        print(f"  [Server] ML-KEM keygen complete")
        print(f"           ek = {ek[:8].hex()}...  ({len(ek)} bytes)")

        # Send public key
        send_frame(sock, ek)
        print(f"  [Server] Sent ek → client")

        # Receive ciphertext
        c = recv_frame(sock)
        print(f"  [Server] Received ciphertext  ({len(c)} bytes)")

        # Decapsulate
        K_pqc = self.kem.decapsulate(dk, c)
        print(f"  [Server] K_pqc = {K_pqc.hex()}")

        # Hybrid combination
        K_hybrid = derive_hybrid_key(classical_secret, K_pqc)
        print(f"  [Server] K_hybrid = {K_hybrid.hex()}")
        return K_hybrid

    def client_handshake(
        self, sock: socket.socket, classical_secret: bytes = b"\x00" * 32
    ) -> bytes:
        """
        Client side of the handshake.
        Returns 32-byte hybrid shared key.
        """
        # Receive server's public key
        ek = recv_frame(sock)
        print(f"  [Client] Received ek  ({len(ek)} bytes)")
        print(f"           ek = {ek[:8].hex()}...")

        # Encapsulate
        K_pqc, c = self.kem.encapsulate(ek)
        print(f"  [Client] K_pqc = {K_pqc.hex()}")
        print(f"  [Client] Sending ciphertext  ({len(c)} bytes)")

        # Send ciphertext
        send_frame(sock, c)

        # Hybrid combination
        K_hybrid = derive_hybrid_key(classical_secret, K_pqc)
        print(f"  [Client] K_hybrid = {K_hybrid.hex()}")
        return K_hybrid


# ── Loopback demo ─────────────────────────────────────────────────────────────

def _run_server(port: int, result: list) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    conn, _ = srv.accept()
    key = MLKEMHandshake().server_handshake(conn)
    result.append(key)
    conn.close()
    srv.close()


def _run_client(port: int, result: list) -> None:
    import time; time.sleep(0.05)   # wait for server to bind
    sock = socket.create_connection(("127.0.0.1", port))
    key = MLKEMHandshake().client_handshake(sock)
    result.append(key)
    sock.close()


def run_loopback_demo() -> None:
    PORT = 19876
    server_result: list = []
    client_result: list = []

    print(f"\n{'═'*60}")
    print(f"  ML-KEM + TLS sketch — loopback demo ({MLKEM768.name})")
    print(f"{'═'*60}\n")

    st = threading.Thread(target=_run_server, args=(PORT, server_result))
    ct = threading.Thread(target=_run_client, args=(PORT, client_result))

    st.start(); ct.start()
    st.join();  ct.join()

    print(f"\n{'─'*60}")
    K_server = server_result[0]
    K_client = client_result[0]
    print(f"  K_server  = {K_server.hex()}")
    print(f"  K_client  = {K_client.hex()}")
    print(f"  Keys match: {'✓ YES' if K_server == K_client else '✗ NO'}")
    print(f"{'─'*60}\n")

    print("  Next steps for full TLS integration:")
    print("  1. Wrap the raw socket with ssl.wrap_socket() for classical TLS.")
    print("  2. Run ML-KEM handshake on top for the PQC layer.")
    print("  3. Set SSLKEYLOGFILE env var so Wireshark can decrypt classical TLS.")
    print("  4. The ml-kem K_pqc and K_hybrid can be printed/logged for lab use.")
    print("  5. Use tcpdump / pyshark to capture the ciphertext in transit.\n")


if __name__ == "__main__":
    run_loopback_demo()
