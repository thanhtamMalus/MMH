"""Task C3: Length Extension Attack against SHA-256(k||m) and immunity of HMAC/SHA3/SHA512-256."""

from __future__ import annotations

import hashlib
import hmac
import secrets

import sha256_le


class SimulatedAuthServer:
    """Simulates a server verifying MACs with an unknown random key (16..32 bytes)."""

    def __init__(self) -> None:
        key_len = secrets.randbelow(17) + 16  # [16, 32]
        self._key = secrets.token_bytes(key_len)

    @property
    def secret_key_length(self) -> int:
        return len(self._key)

    def sign_sha256(self, msg: bytes) -> bytes:
        return hashlib.sha256(self._key + msg).digest()

    def verify_sha256(self, msg: bytes, mac: bytes) -> bool:
        return hmac.compare_digest(self.sign_sha256(msg), mac)

    def sign_hmac_sha256(self, msg: bytes) -> bytes:
        return hmac.new(self._key, msg, hashlib.sha256).digest()

    def verify_hmac_sha256(self, msg: bytes, mac: bytes) -> bool:
        return hmac.compare_digest(self.sign_hmac_sha256(msg), mac)

    def sign_sha3_256(self, msg: bytes) -> bytes:
        return hashlib.sha3_256(self._key + msg).digest()

    def verify_sha3_256(self, msg: bytes, mac: bytes) -> bool:
        return hmac.compare_digest(self.sign_sha3_256(msg), mac)

    def sign_sha512_256(self, msg: bytes) -> bytes:
        return hashlib.new("sha512_256", self._key + msg).digest()

    def verify_sha512_256(self, msg: bytes, mac: bytes) -> bool:
        return hmac.compare_digest(self.sign_sha512_256(msg), mac)


def main() -> None:
    server = SimulatedAuthServer()
    orig_msg = b"user=alice&role=user"
    append_data = b"&role=admin"

    print("=== Task C3: Length Extension Attack Demo ===")
    print(f"Original message : {orig_msg!r}")
    print(f"Appended payload : {append_data!r}")
    print("(Attacker does NOT know server key or key length; guessing 16..32 bytes)\n")

    # 1. Attack vulnerable SHA-256(key || m)
    leaked_mac = server.sign_sha256(orig_msg)
    print(f"[1] Vulnerable MAC = SHA-256(key || m): {leaked_mac.hex()}")

    forged_result = None
    for guessed_klen in range(16, 33):
        suffix, forged_mac = sha256_le.extend(
            leaked_mac,
            guessed_klen + len(orig_msg),
            append_data,
        )
        candidate_msg = orig_msg + suffix
        if server.verify_sha256(candidate_msg, forged_mac):
            forged_result = (guessed_klen, candidate_msg, forged_mac)
            break

    assert forged_result is not None, "Length extension attack unexpectedly failed!"
    found_klen, forged_msg, forged_mac = forged_result
    print(f"    [ATTACK SUCCEEDED] Recovered key length = {found_klen} bytes "
          f"(actual = {server.secret_key_length} bytes)")
    print(f"    Forged message : {forged_msg!r}")
    print(f"    Forged MAC     : {forged_mac.hex()}")

    # 2. Prove resistance of HMAC-SHA256(key, m)
    hmac_mac = server.sign_hmac_sha256(orig_msg)
    hmac_forged = False
    for guessed_klen in range(16, 33):
        suffix, candidate_mac = sha256_le.extend(
            hmac_mac,
            64 + 32,  # outer hash input is 64B (k^opad) || 32B inner hash
            append_data,
        )
        if server.verify_hmac_sha256(orig_msg + suffix, candidate_mac):
            hmac_forged = True
            break
    print(f"\n[2] HMAC-SHA256(key, m): {hmac_mac.hex()}")
    print(f"    Forgery accepted? {hmac_forged} (immune: nested outer hash H((k^opad)||H((k^ipad)||m)) "
          "prevents extending the inner message)")

    # 3. Prove resistance of SHA3-256(key || m)
    sha3_mac = server.sign_sha3_256(orig_msg)
    sha3_forged = False
    for guessed_klen in range(16, 33):
        suffix, candidate_mac = sha256_le.extend(sha3_mac, guessed_klen + len(orig_msg), append_data)
        if server.verify_sha3_256(orig_msg + suffix, candidate_mac):
            sha3_forged = True
            break
    print(f"\n[3] SHA3-256(key || m): {sha3_mac.hex()}")
    print(f"    Forgery accepted? {sha3_forged} (immune: Keccak sponge hides 512-bit capacity "
          "and uses pad10*1 domain separation)")

    # 4. Prove resistance of SHA-512/256(key || m)
    sha512_256_mac = server.sign_sha512_256(orig_msg)
    sha512_256_forged = False
    for guessed_klen in range(16, 33):
        suffix, candidate_mac = sha256_le.extend(
            sha512_256_mac, guessed_klen + len(orig_msg), append_data
        )
        if server.verify_sha512_256(orig_msg + suffix, candidate_mac):
            sha512_256_forged = True
            break
    print(f"\n[4] SHA-512/256(key || m): {sha512_256_mac.hex()}")
    print(f"    Forgery accepted? {sha512_256_forged} (immune: truncates 512-bit state to 256 bits, "
          "hiding 256 bits of internal chaining state)")


if __name__ == "__main__":
    main()
