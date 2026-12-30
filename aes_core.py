"""
aes_core.py - Cài đặt AES thuần Python (zero-dependency)

Hỗ trợ:
  * AES-128 / AES-192 / AES-256 block cipher (FIPS-197)
  * AES-CBC + PKCS#7 padding  -> dùng cho Lab 9 (Secure RPC Channel)
  * AES-GCM (GHASH)           -> dùng cho Lab 10 (Group Multicast)

Vì sao tự cài đặt?
  Môi trường thực hành không đảm bảo có `cryptography`/`pycryptodome`.
  Payload mô phỏng rất nhỏ nên tốc độ thuần Python là chấp nhận được.
  Toàn bộ thuật toán được kiểm chứng bằng vector thử chuẩn NIST trong test_lab9.py
  và test_lab10.py (AES-128/256 ECB, AES-CBC SP 800-38A, AES-GCM McGrew-Viega).
"""

from __future__ import annotations

import hmac as _hmac

# --------------------------------------------------------------------------- #
#  Trường hữu hạn GF(2^8) và các bảng S-box
# --------------------------------------------------------------------------- #


def _gmul(a: int, b: int) -> int:
    """Nhân trong GF(2^8) với đa thức bất khả quy x^8+x^4+x^3+x+1 (0x11B)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x = _gmul(x, 3)  # 3 là phần tử sinh của GF(2^8)*
    for i in range(255, 512):
        exp[i] = exp[i - 255]

    sbox = [0] * 256
    for a in range(256):
        inv = 0 if a == 0 else exp[255 - log[a]]
        sbox[a] = (
            inv
            ^ _rotl8(inv, 1)
            ^ _rotl8(inv, 2)
            ^ _rotl8(inv, 3)
            ^ _rotl8(inv, 4)
            ^ 0x63
        )
    inv_sbox = [0] * 256
    for i, s in enumerate(sbox):
        inv_sbox[s] = i
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sbox()
MUL2 = [_gmul(i, 2) for i in range(256)]
MUL3 = [_gmul(i, 3) for i in range(256)]
MUL9 = [_gmul(i, 9) for i in range(256)]
MUL11 = [_gmul(i, 11) for i in range(256)]
MUL13 = [_gmul(i, 13) for i in range(256)]
MUL14 = [_gmul(i, 14) for i in range(256)]


# --------------------------------------------------------------------------- #
#  Các phép biến đổi state (state lưu theo column-major: index = 4*col + row)
# --------------------------------------------------------------------------- #


def _sub_bytes(s):
    return [SBOX[b] for b in s]


def _inv_sub_bytes(s):
    return [INV_SBOX[b] for b in s]


def _shift_rows(s):
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c + r) % 4) + r]
    return out


def _inv_shift_rows(s):
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c - r) % 4) + r]
    return out


def _mix_columns(s):
    out = [0] * 16
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        out[i] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
        out[i + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
        out[i + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
        out[i + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]
    return out


def _inv_mix_columns(s):
    out = [0] * 16
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        out[i] = MUL14[a0] ^ MUL11[a1] ^ MUL13[a2] ^ MUL9[a3]
        out[i + 1] = MUL9[a0] ^ MUL14[a1] ^ MUL11[a2] ^ MUL13[a3]
        out[i + 2] = MUL13[a0] ^ MUL9[a1] ^ MUL14[a2] ^ MUL11[a3]
        out[i + 3] = MUL11[a0] ^ MUL13[a1] ^ MUL9[a2] ^ MUL14[a3]
    return out


# --------------------------------------------------------------------------- #
#  AES block cipher
# --------------------------------------------------------------------------- #


class AES:
    """AES-128/192/256 (FIPS-197). Key length 16/24/32 bytes."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key phải dài 16, 24 hoặc 32 byte")
        self.key = bytes(key)
        self.nk = len(key) // 4
        self.nr = self.nk + 6  # 10 / 12 / 14 vòng
        self._rk = self._expand_key()

    # -- key schedule ------------------------------------------------------ #
    def _expand_key(self):
        nk, nr = self.nk, self.nr
        w = [list(self.key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]                 # RotWord
                t = [SBOX[b] for b in t]          # SubWord
                t[0] ^= rcon                      # Rcon
                rcon = _xtime(rcon)
            elif nk > 6 and i % nk == 4:
                t = [SBOX[b] for b in t]          # SubWord (AES-256)
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])

        round_keys = []
        for rnd in range(nr + 1):
            rk = []
            for c in range(4):
                rk.extend(w[4 * rnd + c])
            round_keys.append(rk)
        return round_keys

    # -- block operations -------------------------------------------------- #
    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block phải dài 16 byte")
        s = [b ^ k for b, k in zip(block, self._rk[0])]
        for rnd in range(1, self.nr):
            s = _sub_bytes(s)
            s = _shift_rows(s)
            s = _mix_columns(s)
            s = [b ^ k for b, k in zip(s, self._rk[rnd])]
        s = _sub_bytes(s)
        s = _shift_rows(s)
        s = [b ^ k for b, k in zip(s, self._rk[self.nr])]
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block phải dài 16 byte")
        s = [b ^ k for b, k in zip(block, self._rk[self.nr])]
        for rnd in range(self.nr - 1, 0, -1):
            s = _inv_shift_rows(s)
            s = _inv_sub_bytes(s)
            s = [b ^ k for b, k in zip(s, self._rk[rnd])]
            s = _inv_mix_columns(s)
        s = _inv_shift_rows(s)
        s = _inv_sub_bytes(s)
        s = [b ^ k for b, k in zip(s, self._rk[0])]
        return bytes(s)


# --------------------------------------------------------------------------- #
#  AES-CBC + PKCS#7  (Lab 9)
# --------------------------------------------------------------------------- #


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size:
        raise ValueError("Độ dài ciphertext không hợp lệ")
    pad = data[-1]
    if pad < 1 or pad > block_size or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Padding PKCS#7 không hợp lệ")
    return data[:-pad]


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV phải dài 16 byte")
    aes = AES(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        block = bytes(a ^ b for a, b in zip(plaintext[i:i + 16], prev))
        prev = aes.encrypt_block(block)
        out += prev
    return bytes(out)


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16 or len(ciphertext) % 16:
        raise ValueError("IV/ciphertext không hợp lệ")
    aes = AES(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        out += bytes(a ^ b for a, b in zip(aes.decrypt_block(block), prev))
        prev = block
    return bytes(out)


# --------------------------------------------------------------------------- #
#  AES-GCM  (Lab 10) - NIST SP 800-38D
# --------------------------------------------------------------------------- #


def _gfmul(x: int, y: int) -> int:
    """Nhân 2 phần tử 128-bit trong GF(2^128) (bit order của GCM)."""
    r = 0xE1 << 120
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v >>= 1
    return z


def _iter_blocks(buf: bytes):
    for i in range(0, len(buf), 16):
        chunk = buf[i:i + 16]
        if len(chunk) < 16:
            chunk += b"\x00" * (16 - len(chunk))
        yield chunk


def _ghash(h: int, aad: bytes, data: bytes) -> int:
    y = 0
    for blk in _iter_blocks(aad):
        y = _gfmul(y ^ int.from_bytes(blk, "big"), h)
    for blk in _iter_blocks(data):
        y = _gfmul(y ^ int.from_bytes(blk, "big"), h)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(data) * 8).to_bytes(8, "big")
    y = _gfmul(y ^ int.from_bytes(lens, "big"), h)
    return y


def _inc32(block: bytes) -> bytes:
    counter = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
    return block[:12] + counter.to_bytes(4, "big")


def _gcm_setup(key: bytes, iv: bytes):
    aes = AES(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        j0 = _ghash(h, b"", iv).to_bytes(16, "big")
    return aes, h, j0


def _gcm_ctr(key: bytes, j0: bytes, data: bytes) -> bytes:
    aes = AES(key)
    counter = j0
    out = bytearray()
    for i in range(0, len(data), 16):
        counter = _inc32(counter)
        ks = aes.encrypt_block(counter)
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    return bytes(out)


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b""):
    """Trả về (ciphertext, tag 16 byte)."""
    aes, h, j0 = _gcm_setup(key, iv)
    ct = _gcm_ctr(key, j0, plaintext)
    s = _ghash(h, aad, ct)
    tag = (int.from_bytes(aes.encrypt_block(j0), "big") ^ s).to_bytes(16, "big")
    return ct, tag


def gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes,
                aad: bytes = b"") -> bytes:
    """Giải mã; ném ValueError nếu tag không hợp lệ (sai khóa hoặc bị sửa đổi)."""
    aes, h, j0 = _gcm_setup(key, iv)
    s = _ghash(h, aad, ciphertext)
    expected = (int.from_bytes(aes.encrypt_block(j0), "big") ^ s).to_bytes(16, "big")
    if not _hmac.compare_digest(expected, tag):
        raise ValueError("AES-GCM: xác thực tag thất bại (sai khóa hoặc dữ liệu bị sửa)")
    return _gcm_ctr(key, j0, ciphertext)


if __name__ == "__main__":  # kiểm tra nhanh bằng vector NIST
    k128 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    print("AES-128:", AES(k128).encrypt_block(pt).hex())
    k256 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    print("AES-256:", AES(k256).encrypt_block(pt).hex())
    ct, tag = gcm_encrypt(b"\x00" * 16, b"\x00" * 12, b"")
    print("GCM tag rỗng:", tag.hex())
