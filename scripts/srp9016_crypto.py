#!/usr/bin/env python3
"""SecretStream XChaCha20-Poly1305 compatible con libsodium.

Implementación pura en Python de ``crypto_secretstream_xchacha20poly1305``
(TAG_MESSAGE=0, HEADERBYTES=24, ABYTES=17), usada por la app de AmpliFi para
las tramas binarias ``caps=1`` después de SRP.

No depende de librerías externas. Se puede validar contra libsodium con
``scripts/test_srp9016_caps1.py`` (vectores y ejecución local).

Formato de mensaje cifrado:
    encrypted_tag (1 B) || ciphertext (len(m) B) || MAC (16 B)
El caller antepone el byte de versión ``0x01`` y, solo en el primer frame de
cada dirección, el header de 24 bytes generado por ``init_push``.
"""
from __future__ import annotations

import hmac
import os
import struct

KEYBYTES = 32
HEADERBYTES = 24
ABYTES = 17  # 1 encrypted tag + 16 Poly1305 MAC

TAG_MESSAGE = 0x00
TAG_PUSH = 0x01
TAG_REKEY = 0x02
TAG_FINAL = 0x03

_PAD0 = b"\x00" * 16


class SecretStreamError(ValueError):
    """Error de autenticación o de formato en SecretStream."""


def _rotl32(value, shift):
    return ((value << shift) & 0xFFFFFFFF) | (value >> (32 - shift))


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha_rounds(x):
    for _ in range(10):
        _quarter_round(x, 0, 4, 8, 12)
        _quarter_round(x, 1, 5, 9, 13)
        _quarter_round(x, 2, 6, 10, 14)
        _quarter_round(x, 3, 7, 11, 15)
        _quarter_round(x, 0, 5, 10, 15)
        _quarter_round(x, 1, 6, 11, 12)
        _quarter_round(x, 2, 7, 8, 13)
        _quarter_round(x, 3, 4, 9, 14)


def hchacha20(key, input16):
    """HChaCha20(key[32], input[16]) -> subkey[32] (libsodium)."""
    if len(key) != 32 or len(input16) != 16:
        raise ValueError("HChaCha20 requiere key de 32 B e input de 16 B")
    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    x = constants + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", input16))
    _chacha_rounds(x)
    return struct.pack("<8I", *(x[0:4] + x[12:16]))


def chacha20_block(key, counter, nonce12):
    """Un bloque de 64 B de ChaCha20 IETF (nonce de 12 B, contador de 32 bits)."""
    if len(key) != 32 or len(nonce12) != 12:
        raise ValueError("ChaCha20 IETF requiere key de 32 B y nonce de 12 B")
    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state = (
        constants
        + list(struct.unpack("<8I", key))
        + [counter & 0xFFFFFFFF]
        + list(struct.unpack("<3I", nonce12))
    )
    x = state[:]
    _chacha_rounds(x)
    out = [(x[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(data, key, counter, nonce12):
    out = bytearray()
    off = 0
    ctr = counter & 0xFFFFFFFF
    while off < len(data):
        block = chacha20_block(key, ctr, nonce12)
        chunk = data[off:off + 64]
        out.extend(a ^ b for a, b in zip(chunk, block))
        off += 64
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)


def poly1305_mac(message, key32):
    """Poly1305 (RFC 8439) con clave de 32 bytes."""
    if len(key32) != 32:
        raise ValueError("Poly1305 requiere clave de 32 B")
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(message), 16):
        chunk = message[i:i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


class _SecretStreamState:
    def __init__(self, key, header):
        if len(key) != KEYBYTES:
            raise ValueError(f"SecretStream requiere key de {KEYBYTES} B")
        if len(header) != HEADERBYTES:
            raise ValueError(f"SecretStream requiere header de {HEADERBYTES} B")
        self.key = bytes(key)
        self.header = bytes(header)
        self._subkey = hchacha20(self.key, self.header[:16])
        self._counter = b"\x01\x00\x00\x00"  # libsodium counter_reset()
        self._inonce = bytearray(self.header[16:24])

    def _nonce(self):
        return self._counter + bytes(self._inonce)

    def _advance(self, mac, tag):
        for i in range(8):
            self._inonce[i] ^= mac[i]
        ctr = (int.from_bytes(self._counter, "little") + 1) & 0xFFFFFFFF
        self._counter = ctr.to_bytes(4, "little")
        if (tag & TAG_REKEY) or ctr == 0:
            self._rekey()

    def _rekey(self):
        material = self._subkey + bytes(self._inonce)
        stream = chacha20_xor(material, self._subkey, 0, self._nonce())
        self._subkey = stream[:32]
        self._inonce = bytearray(stream[32:40])
        self._counter = b"\x01\x00\x00\x00"

    def _poly_data(self, ad, tag_block, ciphertext, mlen):
        # Reproduce exactamente el padding de secretstream_xchacha20poly1305.c.
        data = bytearray()
        data += ad
        data += _PAD0[:(0x10 - len(ad)) & 0x0F]
        data += tag_block
        data += ciphertext
        data += _PAD0[:(0x10 - 64 + mlen) & 0x0F]
        data += len(ad).to_bytes(8, "little")
        data += (64 + mlen).to_bytes(8, "little")
        return bytes(data)


class SecretStreamPush(_SecretStreamState):
    """Estado de envío/cifrado SecretStream."""

    def __init__(self, key, header=None):
        if header is None:
            header = os.urandom(HEADERBYTES)
        super().__init__(key, header)

    def encrypt(self, message, ad=b"", tag=TAG_MESSAGE):
        message = bytes(message)
        nonce = self._nonce()
        poly_key = chacha20_block(self._subkey, 0, nonce)[:32]
        tag_block = bytearray(chacha20_block(self._subkey, 1, nonce))
        tag_block[0] ^= tag & 0xFF
        ciphertext = chacha20_xor(message, self._subkey, 2, nonce)
        mac = poly1305_mac(
            self._poly_data(ad, bytes(tag_block), ciphertext, len(message)),
            poly_key,
        )
        self._advance(mac, tag)
        return bytes(tag_block[:1]) + ciphertext + mac


class SecretStreamPull(_SecretStreamState):
    """Estado de recepción/descifrado SecretStream."""

    def __init__(self, key, header):
        super().__init__(key, header)

    def decrypt(self, payload, ad=b""):
        payload = bytes(payload)
        if len(payload) < ABYTES:
            raise SecretStreamError("Trama SecretStream demasiado corta")
        mlen = len(payload) - ABYTES
        enc_tag = payload[0]
        ciphertext = payload[1:1 + mlen]
        stored_mac = payload[1 + mlen:1 + mlen + 16]
        nonce = self._nonce()
        poly_key = chacha20_block(self._subkey, 0, nonce)[:32]
        ks1 = chacha20_block(self._subkey, 1, nonce)
        tag = enc_tag ^ ks1[0]
        tag_block = bytearray(ks1)
        tag_block[0] = enc_tag
        mac = poly1305_mac(
            self._poly_data(ad, bytes(tag_block), ciphertext, mlen),
            poly_key,
        )
        if not hmac.compare_digest(mac, stored_mac):
            raise SecretStreamError("MAC de SecretStream inválido")
        plaintext = chacha20_xor(ciphertext, self._subkey, 2, nonce)
        self._advance(mac, tag)
        return plaintext, tag


class SecretStreamChannel:
    """Canal bidireccional con un header independiente por dirección.

    Cada lado llama a ``encrypt`` con su propio estado push (que genera su
    header en el primer frame) y a ``decrypt`` con el estado pull inicializado
    con el header recibido en el primer frame del otro lado. El byte 0x01 de
    versión y el AD de cada frame se gestionan en ``encrypt_frame``/``decrypt_frame``.
    """

    VERSION = 0x01

    def __init__(self, key, *, push_header=None, pull_header=None):
        self.key = bytes(key)
        self._push = SecretStreamPush(self.key, push_header)
        self._send_header = None  # aún no enviado
        self._pull = None
        self._pull_header = None
        self._fixed_pull_header = pull_header
        if pull_header is not None:
            self._pull = SecretStreamPull(self.key, pull_header)

    def encrypt_frame(self, plaintext):
        first = self._send_header is None
        body = self._push.encrypt(plaintext, ad=b"\x01", tag=TAG_MESSAGE)
        if first:
            self._send_header = self._push.header
            return bytes([self.VERSION]) + self._send_header + body
        return bytes([self.VERSION]) + body

    def decrypt_frame(self, frame):
        if not frame:
            raise SecretStreamError("Trama binaria vacía")
        if frame[0] != self.VERSION:
            raise SecretStreamError(
                f"Versión de trama binaria no soportada: 0x{frame[0]:02x}"
            )
        rest = frame[1:]
        if self._pull is None:
            if self._fixed_pull_header is not None:
                header = self._fixed_pull_header
            else:
                if len(rest) < HEADERBYTES + ABYTES:
                    raise SecretStreamError(
                        "Primera trama binaria demasiado corta para header+cifrado"
                    )
                header = rest[:HEADERBYTES]
                rest = rest[HEADERBYTES:]
                self._pull_header = header
            self._pull = SecretStreamPull(self.key, header)
        plaintext, tag = self._pull.decrypt(rest, ad=b"\x01")
        if tag != TAG_MESSAGE:
            raise SecretStreamError(f"Tag SecretStream inesperado: {tag}")
        return plaintext
