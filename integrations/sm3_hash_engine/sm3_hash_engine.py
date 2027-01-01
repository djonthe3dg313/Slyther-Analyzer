"""
Production-Grade SM3 Cryptographic Hash Engine (OSCCA GM/T 0004-2012)
Chinese Commercial Cryptography Standard.
"""

IV = [
    0x7380140F, 0x100030D8, 0xD7268A87, 0x10373FBF,
    0xB02D0160, 0x106A07E3, 0x30BC16C9, 0x64366A4F
]

def _left_rotate(x, n):
    return ((x << n) & 0xFFFFFFFF) | ((x & 0xFFFFFFFF) >> (32 - n))

def _p0(x):
    return x ^ _left_rotate(x, 9) ^ _left_rotate(x, 17)

def _p1(x):
    return x ^ _left_rotate(x, 15) ^ _left_rotate(x, 23)

def _ff(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    return (x & y) | (x & z) | (y & z)

def _gg(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    return (x & y) | ((~x & 0xFFFFFFFF) & z)

class SM3HashEngine:
    def __init__(self):
        self.buffer = bytearray()

    def update(self, data: bytes) -> None:
        self.buffer.extend(data)

    def _compress(self, msg: bytes) -> bytes:
        v = list(IV)
        length = len(msg) * 8
        msg_padded = bytearray(msg)
        msg_padded.append(0x80)
        while (len(msg_padded) + 8) % 64 != 0:
            msg_padded.append(0x00)
        msg_padded.extend(length.to_bytes(8, "big"))

        for idx in range(0, len(msg_padded), 64):
            block = msg_padded[idx:idx+64]
            w = [int.from_bytes(block[i:i+4], "big") for i in range(0, 64, 4)]
            for j in range(16, 68):
                w.append(_p1(w[j-16] ^ w[j-9] ^ _left_rotate(w[j-3], 15)) ^ _left_rotate(w[j-13], 7) ^ w[j-6])
            w_prime = [w[j] ^ w[j+4] for j in range(64)]

            a, b, c, d, e, f, g, h = v
            for j in range(64):
                tj = 0x79CC4519 if j < 16 else 0x7A879D8A
                ss1 = _left_rotate((_left_rotate(a, 12) + e + _left_rotate(tj, j % 32)) & 0xFFFFFFFF, 7)
                ss2 = ss1 ^ _left_rotate(a, 12)
                tt1 = (_ff(a, b, c, j) + d + ss2 + w_prime[j]) & 0xFFFFFFFF
                tt2 = (_gg(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
                d = c
                c = _left_rotate(b, 9)
                b = a
                a = tt1
                h = g
                g = _left_rotate(f, 19)
                f = e
                e = _p0(tt2)
            
            v = [v[0] ^ a, v[1] ^ b, v[2] ^ c, v[3] ^ d, v[4] ^ e, v[5] ^ f, v[6] ^ g, v[7] ^ h]
            
        return b"".join(x.to_bytes(4, "big") for x in v)

    def digest(self) -> bytes:
        return self._compress(self.buffer)

    def hexdigest(self) -> str:
        return self.digest().hex()

    @staticmethod
    def hmac_sm3(key: bytes, message: bytes) -> bytes:
        if len(key) > 64:
            key = SM3HashEngine()._compress(key)
        if len(key) < 64:
            key = key + b"\x00" * (64 - len(key))
            
        o_key_pad = bytes(b ^ 0x5c for b in key)
        i_key_pad = bytes(b ^ 0x36 for b in key)
        
        inner = SM3HashEngine()
        inner.update(i_key_pad + message)
        
        outer = SM3HashEngine()
        outer.update(o_key_pad + inner.digest())
        return outer.digest()
