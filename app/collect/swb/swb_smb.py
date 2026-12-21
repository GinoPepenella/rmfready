#!/usr/bin/env python3
"""swb_smb.py - what a scan needs of SMB to read a Windows host's registry, and nothing more.

Windows hosts are not reached over SSH. A scan reads their installed software the way a
credentialed ACAS/Nessus scan does: it logs in over SMB (TCP 445) with the account given
and asks the host's Remote Registry service, through the "winreg" named pipe, for the
registry keys that list the installed software. Everything here is that one conversation:

  SMB 2.0.2 / 2.1    negotiate, session setup, tree connect to IPC$, open the winreg pipe,
                     then requests on the pipe. Every request after the login is signed
                     (HMAC-SHA256) and every reply's signature is checked.
  SMB 3.0 - 3.1.1    only for a host that refuses SMB 2: the same conversation, signed
                     with AES-128-CMAC (3.1.1: with its pre-authentication integrity hash).
                     Not encrypted: a host that insists on SMB encryption cannot be read.
  NTLMv2             the login: one challenge, one response, with the message integrity
                     code. The password itself is never sent, and never leaves memory.
  DCE/RPC + winreg   OpenLocalMachine, OpenUsers, BaseRegOpenKey, BaseRegEnumKey,
                     BaseRegQueryValue, BaseRegCloseKey. Keys are opened with KEY_READ only.

Nothing in this file can write to a host: there is no code for creating files, writing
registry values, starting services or running commands. Nothing is copied to the endpoint.

The classes are "sans I/O": their methods are generators that yield the bytes to send and
are sent the host's next message, so the scan engine can drive many hosts from one loop
and still let only one login be in flight at a time (lockout protection). run_blocking()
drives one conversation on an ordinary socket, for the command line and tests.

NTLMv2 needs MD4 and HMAC-MD5. Neither is FIPS-approved, and the system's crypto library
turns them off in FIPS mode (MD4 everywhere on RHEL 9 and later), so this file carries its
own small MD4, MD5 and RC4, used only to compute the NTLMv2 response. SHA-256 and SHA-512,
for signing, come from the system library. Python's standard library has no AES, which
SMB 3 signs with: this file has its own AES-128 (encryption only), and uses the system's
OpenSSL for it instead when that is there and gives the same answers.
python3 swb_smb.py --self-test  checks all of it against the published test vectors.

Standard library only, Python 3.6+.
"""

import hashlib
import hmac
import math
import os
import socket
import struct
import sys
import time
import uuid

# --------------------------------------------------------------------------- constants
SMB_PORT = 445
DIALECTS = (0x0202, 0x0210)             # SMB 2.0.2 and 2.1: signing is HMAC-SHA256, in the standard library
DIALECTS_3 = (0x0300, 0x0302, 0x0311)   # offered only to a host that refuses those: signing is AES-128-CMAC
DIALECT_NAMES = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2", 0x0311: "SMB 3.1.1"}
MAX_MESSAGE = 1024 * 1024               # no reply to anything asked here is near this size
MAX_FRAGMENT = 4280                     # DCE/RPC fragment size, as Windows uses on a named pipe
MAX_VALUE = 1024 * 1024                 # largest registry value read
PIPE_READ = 65535

NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE = 0, 1, 2, 3, 4, 5, 6
READ, WRITE, IOCTL = 8, 9, 11
FLAG_RESPONSE, FLAG_ASYNC, FLAG_SIGNED = 0x1, 0x2, 0x8
FSCTL_PIPE_TRANSCEIVE = 0x0011C017

STATUS_OK = 0
STATUS_PENDING = 0x00000103
STATUS_BUFFER_OVERFLOW = 0x80000005
STATUS_MORE_PROCESSING = 0xC0000016
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_PIPE_NOT_AVAILABLE = 0xC00000AC
STATUS_PIPE_BUSY = 0xC00000AE
STATUS_BAD_NETWORK_NAME = 0xC00000CC
STATUS_NOT_SUPPORTED = 0xC00000BB

# NT status -> (name, what it means for a login, plain words). The middle field:
#   bad      the user name or password was not accepted: counted by the lockout protection
#   locked   the account is locked out now: nothing more is sent anywhere
#   expired  the password has expired (counted, as for SSH)
#   account  the account itself cannot log in anywhere (disabled, expired): the scan stops
#   refused  the password was not the problem: this host, or a rule, does not let the account in
#   ntlm     the host does not take an NTLM login
#   ""       not a login result
STATUS = {
    0xC000006D: ("LOGON_FAILURE", "bad", "the user name or password was not accepted"),
    0xC000006A: ("WRONG_PASSWORD", "bad", "the password was not accepted"),
    0xC0000064: ("NO_SUCH_USER", "bad", "the account is not known to this host"),
    0xC0000234: ("ACCOUNT_LOCKED_OUT", "locked", "the account is locked out"),
    0xC0000071: ("PASSWORD_EXPIRED", "expired", "the password has expired"),
    0xC0000224: ("PASSWORD_MUST_CHANGE", "expired", "the password must be changed before the account can log in"),
    0xC0000072: ("ACCOUNT_DISABLED", "account", "the account is disabled"),
    0xC0000193: ("ACCOUNT_EXPIRED", "account", "the account has expired"),
    0xC000006E: ("ACCOUNT_RESTRICTION", "refused", "an account restriction does not allow this login"),
    0xC000006F: ("INVALID_LOGON_HOURS", "refused", "the account may not log in at this time of day"),
    0xC0000070: ("INVALID_WORKSTATION", "refused", "the account may not log in from this controller"),
    0xC000015B: ("LOGON_TYPE_NOT_GRANTED", "refused", "the account is not allowed to log in to this host over the network"),
    0xC0000413: ("AUTHENTICATION_FIREWALL_FAILED", "refused", "the account is not allowed to authenticate to this host"),
    0xC000005E: ("NO_LOGON_SERVERS", "refused", "the host could not reach a domain controller to check the login"),
    0xC0000192: ("NETLOGON_NOT_STARTED", "refused", "the host's Netlogon service is not running, so it could not check the login"),
    0xC000018C: ("TRUSTED_DOMAIN_FAILURE", "refused", "the host's trust with the domain failed"),
    0xC000018D: ("TRUSTED_RELATIONSHIP_FAILURE", "refused", "the host has lost its trust with the domain"),
    0xC0000233: ("DOMAIN_CONTROLLER_NOT_FOUND", "refused", "the host could not find a domain controller"),
    0xC0000022: ("ACCESS_DENIED", "refused", "access denied"),
    0xC00000BB: ("NOT_SUPPORTED", "ntlm", "the host does not accept an NTLM login"),
    0xC0000418: ("NTLM_BLOCKED", "ntlm", "NTLM logins are blocked on this host"),
    0xC000A000: ("INVALID_SIGNATURE", "", "the host did not accept a message's signature"),
    0xC0000034: ("OBJECT_NAME_NOT_FOUND", "", "not found"),
    0xC00000AC: ("PIPE_NOT_AVAILABLE", "", "the service is not answering on its pipe"),
    0xC00000AE: ("PIPE_BUSY", "", "the service is busy"),
    0xC00000B0: ("PIPE_DISCONNECTED", "", "the service closed the pipe"),
    0xC000014B: ("PIPE_BROKEN", "", "the service closed the pipe"),
    0xC00000CC: ("BAD_NETWORK_NAME", "", "the share does not exist"),
    0xC0000203: ("USER_SESSION_DELETED", "", "the host ended the session"),
    0xC000035C: ("NETWORK_SESSION_EXPIRED", "", "the session expired"),
    0xC00000D0: ("REQUEST_NOT_ACCEPTED", "", "the host has no room for another session"),
    0xC000009A: ("INSUFFICIENT_RESOURCES", "", "the host is out of resources"),
    0xC000000D: ("INVALID_PARAMETER", "", "the host did not accept a request"),
    0xC0000010: ("INVALID_DEVICE_REQUEST", "", "the host did not accept a request"),
    0xC00000C3: ("INVALID_NETWORK_RESPONSE", "", "invalid network response"),
    0xC0000120: ("CANCELLED", "", "the request was cancelled"),
}

# Win32 error codes the registry calls return
ERROR_SUCCESS, ERROR_FILE_NOT_FOUND, ERROR_ACCESS_DENIED = 0, 2, 5
ERROR_BAD_PATHNAME, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS = 161, 234, 259
ERROR_KEY_DELETED = 1018
ERROR_TOO_MANY = -1                     # not Windows' but this file's: a key lists more subkeys than were asked for
WERROR = {2: "not found", 5: "access denied", 6: "invalid handle", 87: "invalid parameter", 234: "more data",
          259: "no more items", 1018: "the key was deleted while it was read", 1717: "unknown interface",
          1722: "the RPC server is unavailable", 1726: "the remote procedure call failed"}

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11
KEY_READ = 0x00020019                   # query values, enumerate subkeys, notify, read control: no write access
WINREG_UUID, WINREG_VERSION = "338cd001-2244-31f1-aaaa-900038001003", 1
NDR_UUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
OP_OPEN_HKLM, OP_OPEN_HKU, OP_CLOSE, OP_ENUM_KEY, OP_OPEN_KEY, OP_QUERY_VALUE = 2, 4, 5, 9, 15, 17

# NTLMSSP flags asked for: Unicode, the target's names, NTLM with extended session security, a session key
# (128-bit, exchanged) for signing. No sealing and no LM.
NTLM_FLAGS = 0xE2088215
NTLM_UNICODE, NTLM_KEY_EXCH = 0x00000001, 0x40000000
AV_EOL, AV_NB_COMPUTER, AV_NB_DOMAIN, AV_DNS_COMPUTER, AV_DNS_DOMAIN, AV_DNS_TREE = 0, 1, 2, 3, 4, 5
AV_FLAGS, AV_TIMESTAMP, AV_SINGLE_HOST, AV_TARGET_NAME, AV_CHANNEL_BINDINGS = 6, 7, 8, 9, 10


class SmbError(Exception):
    """The conversation could not go on. status: the host's NT status, when it gave one."""

    def __init__(self, text, status=None):
        Exception.__init__(self, text)
        self.status = status


class LoginRefused(SmbError):
    """The host did not let the account in. sent: the response made from the password had been sent.
    outcome: bad, locked, expired, account, refused, ntlm, guest or unknown (see STATUS)."""

    def __init__(self, text, status=None, sent=False, outcome="unknown"):
        SmbError.__init__(self, text, status)
        self.sent = sent
        self.outcome = outcome

    @property
    def counted(self):
        """Does the lockout protection count this as a failed login? Everything that is not known to be
        something else does, once the response has been sent."""
        return self.sent and self.outcome in ("bad", "expired", "guest", "unknown")


def status_text(status):
    """A status as the results show it: plain words, then the name and number for the log."""
    name, _kind, words = STATUS.get(status, ("", "", ""))
    if not name:
        return "the host answered with status 0x%08X" % status
    return "%s (%s)" % (words, name)


def werror_text(code):
    return "%s (error %d)" % (WERROR[code], code) if code in WERROR else "error %d" % code


# --------------------------------------------------------------------------- MD4, MD5, HMAC-MD5, RC4
_M32 = 0xFFFFFFFF


def _rol(value, bits):
    return ((value << bits) | (value >> (32 - bits))) & _M32


def _md_padded(data):
    return data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", (len(data) * 8) & 0xFFFFFFFFFFFFFFFF)


def md4(data):
    """RFC 1320. Only for the NT hash of the password, which NTLM is built on."""
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    msg = _md_padded(data)
    order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
    order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
    for at in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[at:at + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in range(16):
            a = _rol((a + ((b & c) | (~b & d)) + x[i]) & _M32, (3, 7, 11, 19)[i % 4])
            a, b, c, d = d, a, b, c
        for i in range(16):
            a = _rol((a + ((b & c) | (b & d) | (c & d)) + x[order2[i]] + 0x5A827999) & _M32, (3, 5, 9, 13)[i % 4])
            a, b, c, d = d, a, b, c
        for i in range(16):
            a = _rol((a + (b ^ c ^ d) + x[order3[i]] + 0x6ED9EBA1) & _M32, (3, 9, 11, 15)[i % 4])
            a, b, c, d = d, a, b, c
        a, b, c, d = (a + aa) & _M32, (b + bb) & _M32, (c + cc) & _M32, (d + dd) & _M32
    return struct.pack("<4I", a, b, c, d)


_MD5_SHIFT = (7, 12, 17, 22) * 4 + (5, 9, 14, 20) * 4 + (4, 11, 16, 23) * 4 + (6, 10, 15, 21) * 4
_MD5_SINE = tuple(int(abs(math.sin(i + 1)) * 4294967296) & _M32 for i in range(64))


def md5(data):
    """RFC 1321. Only inside HMAC-MD5 for the NTLMv2 response: hashlib's is switched off in FIPS mode."""
    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    msg = _md_padded(data)
    for at in range(0, len(msg), 64):
        m = struct.unpack("<16I", msg[at:at + 64])
        a, b, c, d = a0, b0, c0, d0
        for i in range(64):
            if i < 16:
                f, g = (b & c) | (~b & d), i
            elif i < 32:
                f, g = (d & b) | (~d & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | (~d & _M32)), (7 * i) % 16
            f = (f + a + _MD5_SINE[i] + m[g]) & _M32
            a, d, c = d, c, b
            b = (b + _rol(f, _MD5_SHIFT[i])) & _M32
        a0, b0, c0, d0 = (a0 + a) & _M32, (b0 + b) & _M32, (c0 + c) & _M32, (d0 + d) & _M32
    return struct.pack("<4I", a0, b0, c0, d0)


def hmac_md5(key, data):
    """RFC 2104 with MD5."""
    if len(key) > 64:
        key = md5(key)
    key = key + b"\x00" * (64 - len(key))
    return md5(bytes(k ^ 0x5C for k in key) + md5(bytes(k ^ 0x36 for k in key) + data))


def rc4(key, data):
    """Only to wrap the 16-byte session key in the NTLM response (its key exchange)."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


# --------------------------------------------------------------------------- AES-128-CMAC (SMB 3 signing)
def _aes_tables():
    """The S-box and the four round tables of AES, worked out rather than typed in (FIPS 197)."""
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
            b >>= 1
        return r
    inverse = [0] * 256
    for x in range(1, 256):
        if not inverse[x]:
            y = next(c for c in range(1, 256) if mul(x, c) == 1)
            inverse[x], inverse[y] = y, x
    sbox = []
    for x in range(256):
        b = inverse[x]
        r = b
        for shift in (1, 2, 3, 4):
            r ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
        sbox.append(r ^ 0x63)
    t0 = [(mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3) for s in sbox]
    rot = lambda w, n: ((w >> n) | (w << (32 - n))) & _M32
    return sbox, t0, [rot(w, 8) for w in t0], [rot(w, 16) for w in t0], [rot(w, 24) for w in t0]


_SBOX = _T0 = _T1 = _T2 = _T3 = None       # made when first needed: only a host that insists on SMB 3 needs AES
_FAST_CBC = False                           # the system's AES, once looked for: a function, or None


class Aes128(object):
    """AES with a 128-bit key, encryption of one block: all that CMAC needs."""

    def __init__(self, key):
        global _SBOX, _T0, _T1, _T2, _T3
        if len(key) != 16:
            raise ValueError("AES-128 takes a 16-byte key")
        if _SBOX is None:
            _SBOX, _T0, _T1, _T2, _T3 = _aes_tables()
        w = list(struct.unpack(">4I", key))
        rcon = 1
        for i in range(4, 44):
            t = w[i - 1]
            if i % 4 == 0:
                t = ((t << 8) | (t >> 24)) & _M32
                t = (_SBOX[t >> 24] << 24) | (_SBOX[(t >> 16) & 255] << 16) | (_SBOX[(t >> 8) & 255] << 8) | _SBOX[t & 255]
                t ^= rcon << 24
                rcon = ((rcon << 1) ^ 0x11B) if rcon & 0x80 else (rcon << 1)
            w.append(w[i - 4] ^ t)
        self.w = w

    def encrypt(self, block):
        w = self.w
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        s0, s1, s2, s3 = s0 ^ w[0], s1 ^ w[1], s2 ^ w[2], s3 ^ w[3]
        for k in range(4, 40, 4):
            s0, s1, s2, s3 = (
                _T0[s0 >> 24] ^ _T1[(s1 >> 16) & 255] ^ _T2[(s2 >> 8) & 255] ^ _T3[s3 & 255] ^ w[k],
                _T0[s1 >> 24] ^ _T1[(s2 >> 16) & 255] ^ _T2[(s3 >> 8) & 255] ^ _T3[s0 & 255] ^ w[k + 1],
                _T0[s2 >> 24] ^ _T1[(s3 >> 16) & 255] ^ _T2[(s0 >> 8) & 255] ^ _T3[s1 & 255] ^ w[k + 2],
                _T0[s3 >> 24] ^ _T1[(s0 >> 16) & 255] ^ _T2[(s1 >> 8) & 255] ^ _T3[s2 & 255] ^ w[k + 3])
        s = _SBOX
        return struct.pack(
            ">4I",
            ((s[s0 >> 24] << 24) | (s[(s1 >> 16) & 255] << 16) | (s[(s2 >> 8) & 255] << 8) | s[s3 & 255]) ^ w[40],
            ((s[s1 >> 24] << 24) | (s[(s2 >> 16) & 255] << 16) | (s[(s3 >> 8) & 255] << 8) | s[s0 & 255]) ^ w[41],
            ((s[s2 >> 24] << 24) | (s[(s3 >> 16) & 255] << 16) | (s[(s0 >> 8) & 255] << 8) | s[s1 & 255]) ^ w[42],
            ((s[s3 >> 24] << 24) | (s[(s0 >> 16) & 255] << 16) | (s[(s1 >> 8) & 255] << 8) | s[s2 & 255]) ^ w[43])

    def cbc_last(self, data):
        """The last block of data (whole blocks) encrypted in CBC mode from a zero start: a CBC-MAC."""
        x = b"\x00" * 16
        for at in range(0, len(data), 16):
            x = self.encrypt(bytes(a ^ b for a, b in zip(x, data[at:at + 16])))
        return x


def _openssl_cbc_last():
    """The same CBC-MAC from the system's OpenSSL (its AES is fast, and FIPS-validated where that matters), or None
    when it is not there. SWB_PURE_AES=1 in the environment leaves it unused."""
    if os.environ.get("SWB_PURE_AES"):
        return None
    try:
        import ctypes
        import ctypes.util
        lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so")
        c_void, c_bytes, c_int = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
        lib.EVP_aes_128_cbc.restype = c_void
        lib.EVP_aes_128_cbc.argtypes = []
        lib.EVP_CIPHER_CTX_new.restype = c_void
        lib.EVP_CIPHER_CTX_new.argtypes = []
        lib.EVP_CIPHER_CTX_free.restype = None
        lib.EVP_CIPHER_CTX_free.argtypes = [c_void]
        lib.EVP_EncryptInit_ex.restype = c_int
        lib.EVP_EncryptInit_ex.argtypes = [c_void, c_void, c_void, c_bytes, c_bytes]
        lib.EVP_CIPHER_CTX_set_padding.restype = c_int
        lib.EVP_CIPHER_CTX_set_padding.argtypes = [c_void, c_int]
        lib.EVP_EncryptUpdate.restype = c_int
        lib.EVP_EncryptUpdate.argtypes = [c_void, c_bytes, ctypes.POINTER(c_int), c_bytes, c_int]
        cipher = lib.EVP_aes_128_cbc()
        if not cipher:
            return None

        def cbc_last(key, data):
            ctx = lib.EVP_CIPHER_CTX_new()
            if not ctx:
                raise OSError("OpenSSL gave no cipher context")
            try:
                out = ctypes.create_string_buffer(len(data) + 32)
                done = c_int(0)
                if lib.EVP_EncryptInit_ex(ctx, cipher, None, key, b"\x00" * 16) != 1 or \
                        lib.EVP_CIPHER_CTX_set_padding(ctx, 0) != 1 or \
                        lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(done), data, len(data)) != 1 or done.value != len(data):
                    raise OSError("OpenSSL did not encrypt")
                return out.raw[len(data) - 16:len(data)]
            finally:
                lib.EVP_CIPHER_CTX_free(ctx)

        key, data = bytes(range(16)), bytes(range(48))
        return cbc_last if cbc_last(key, data) == Aes128(key).cbc_last(data) else None
    except Exception:                       # no OpenSSL to be found, or not one this fits: the code above does it
        return None


def fast_cbc():
    """The system's AES if it is there and agrees with this file's, looked for once."""
    global _FAST_CBC
    if _FAST_CBC is False:
        _FAST_CBC = _openssl_cbc_last()
    return _FAST_CBC


def _double(block):
    """Doubling in GF(2^128), for CMAC's two subkeys (RFC 4493)."""
    n = int.from_bytes(block, "big") << 1
    if n >> 128:
        n = (n ^ 0x87) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")


def aes_cmac(key, data, pure=False):
    """RFC 4493: AES-128-CMAC of data. pure: with this file's own AES, whatever else is there."""
    aes = Aes128(key)
    k1 = _double(aes.encrypt(b"\x00" * 16))
    whole = len(data) > 0 and len(data) % 16 == 0
    if whole:
        last = bytes(a ^ b for a, b in zip(data[-16:], k1))
        head = data[:-16]
    else:
        tail = data[len(data) - len(data) % 16:] + b"\x80"
        last = bytes(a ^ b for a, b in zip(tail + b"\x00" * (16 - len(tail)), _double(k1)))
        head = data[:len(data) - len(data) % 16]
    fast = None if pure else fast_cbc()
    if fast is not None:
        return fast(key, bytes(head) + last)
    return aes.cbc_last(bytes(head) + last)


def smb3_key(session_key, label, context):
    """[MS-SMB2] 3.1.4.2: the key derivation of SMB 3 (SP 800-108, counter mode, HMAC-SHA256), 16 bytes."""
    return hmac.new(session_key, b"\x00\x00\x00\x01" + label + b"\x00" + context + b"\x00\x00\x00\x80",
                    hashlib.sha256).digest()[:16]


# --------------------------------------------------------------------------- NTLMv2
def split_account(account, default_domain=""):
    """The stored account name -> (user, domain) as NTLM wants them.
         DOMAIN\\user     -> ("user", "DOMAIN")
         user@dns.domain -> ("user@dns.domain", "")     a UPN: the domain goes empty
         user            -> ("user", default_domain)    blank lets each host look the name up
    """
    account = (account or "").strip()
    if "\\" in account:
        domain, _sep, user = account.partition("\\")
        return user, domain
    if "/" in account and "@" not in account:
        domain, _sep, user = account.partition("/")
        return user, domain
    if "@" in account:
        return account, ""
    return account, (default_domain or "").strip()


def ntowfv2(user, password, domain):
    """[MS-NLMP] 3.3.2: HMAC-MD5 keyed with the NT hash, over the upper-cased user name and the domain."""
    return hmac_md5(md4(password.encode("utf-16-le")), (user.upper() + domain).encode("utf-16-le"))


def ntlm_negotiate():
    """NEGOTIATE_MESSAGE: no names in it."""
    return b"NTLMSSP\x00" + struct.pack("<II", 1, NTLM_FLAGS) + struct.pack("<HHI", 0, 0, 40) * 2 + _NTLM_VERSION


_NTLM_VERSION = struct.pack("<BBH3sB", 6, 1, 0, b"\x00\x00\x00", 15)


def _av_pairs(blob):
    """An AV_PAIR list -> [(id, value)], without its end marker."""
    pairs, at = [], 0
    while at + 4 <= len(blob):
        kind, size = struct.unpack_from("<HH", blob, at)
        if kind == AV_EOL:
            break
        pairs.append((kind, bytes(blob[at + 4:at + 4 + size])))
        at += 4 + size
    return pairs


def ntlm_challenge(token):
    """The CHALLENGE_MESSAGE inside a security buffer (bare, or wrapped by the host) -> dict with
    message (its exact bytes), flags, challenge, pairs, and the names the host gives for itself."""
    at = bytes(token).find(b"NTLMSSP\x00")
    if at < 0 or len(token) < at + 48:
        raise SmbError("the host's login reply holds no NTLM challenge")
    msg = bytes(token[at:])
    if struct.unpack_from("<I", msg, 8)[0] != 2:
        raise SmbError("the host's login reply is not an NTLM challenge")
    name_len, _mx, name_at = struct.unpack_from("<HHI", msg, 12)
    flags = struct.unpack_from("<I", msg, 20)[0]
    info_len, _mx, info_at = struct.unpack_from("<HHI", msg, 40)
    end = max(48, name_at + name_len if name_len else 0, info_at + info_len if info_len else 0)
    if flags & 0x02000000:
        end = max(end, 56)
    if end > len(msg):
        raise SmbError("the host's NTLM challenge is cut short")
    if at:
        msg = msg[:end]                                 # wrapped by the host: what follows belongs to the wrapper
    pairs = _av_pairs(msg[info_at:info_at + info_len]) if info_len else []
    text = dict((kind, value.decode("utf-16-le", "replace")) for kind, value in pairs
                if kind in (AV_NB_COMPUTER, AV_NB_DOMAIN, AV_DNS_COMPUTER, AV_DNS_DOMAIN, AV_DNS_TREE))
    return {"message": msg, "flags": flags, "challenge": msg[24:32], "pairs": pairs,
            "names": {"computer": text.get(AV_NB_COMPUTER, ""), "domain": text.get(AV_NB_DOMAIN, ""),
                      "dns_computer": text.get(AV_DNS_COMPUTER, ""), "dns_domain": text.get(AV_DNS_DOMAIN, ""),
                      "dns_forest": text.get(AV_DNS_TREE, "")}}


def ntlm_authenticate(negotiate, challenge, user, domain, password, workstation, spn="", client_challenge=None,
                      session_key=None, timestamp=None, channel_bindings=None):
    """AUTHENTICATE_MESSAGE for a challenge from ntlm_challenge(). Returns (message, session key).

    NTLMv2 only: the response is an HMAC-MD5, keyed with a hash of the password, over the host's
    challenge, a challenge of ours, the time and the names the host gave. spn (cifs/<host>): the host
    this login is meant for, which a host that checks it can compare with its own name. The three
    arguments after it are for the published test vectors. channel_bindings: 16 bytes that tie the login
    to the TLS connection it is sent over (lib/swb_ivanti.py, a login over HTTPS); an SMB login has none."""
    flags = challenge["flags"] & (NTLM_FLAGS | 0x00800000) | NTLM_UNICODE
    pairs = [(k, v) for k, v in challenge["pairs"] if k not in (AV_FLAGS, AV_CHANNEL_BINDINGS, AV_TARGET_NAME)]
    theirs = dict(challenge["pairs"])
    with_mic = AV_TIMESTAMP in theirs
    if with_mic:
        stamp = theirs[AV_TIMESTAMP]
        old = struct.unpack("<I", theirs[AV_FLAGS][:4])[0] if len(theirs.get(AV_FLAGS, b"")) >= 4 else 0
        pairs.append((AV_FLAGS, struct.pack("<I", old | 0x2)))          # a message integrity code follows
        pairs.append((AV_CHANNEL_BINDINGS, channel_bindings or b"\x00" * 16))
        if spn:
            pairs.append((AV_TARGET_NAME, spn.encode("utf-16-le")))
    else:
        now = time.time() if timestamp is None else timestamp
        stamp = struct.pack("<Q", int((now + 11644473600) * 10000000))
    info = b"".join(struct.pack("<HH", k, len(v)) + v for k, v in pairs) + struct.pack("<HH", AV_EOL, 0)
    nonce = os.urandom(8) if client_challenge is None else client_challenge
    key_nt = ntowfv2(user, password, domain)
    temp = b"\x01\x01" + b"\x00" * 6 + stamp + nonce + b"\x00" * 4 + info + b"\x00" * 4
    proof = hmac_md5(key_nt, challenge["challenge"] + temp)
    nt_response = proof + temp
    # With the host's timestamp in the challenge, no LM response is sent ([MS-NLMP] 3.1.5.1.2).
    lm_response = b"\x00" * 24 if with_mic else hmac_md5(key_nt, challenge["challenge"] + nonce) + nonce
    base_key = hmac_md5(key_nt, proof)
    if flags & NTLM_KEY_EXCH:
        exported = os.urandom(16) if session_key is None else session_key
        wrapped = rc4(base_key, exported)
    else:
        exported, wrapped = base_key, b""
    fields, payload, at = [], b"", 88
    for part in (lm_response, nt_response, domain.encode("utf-16-le"), user.encode("utf-16-le"),
                 workstation.encode("utf-16-le"), wrapped):
        fields.append(struct.pack("<HHI", len(part), len(part), at))
        payload += part
        at += len(part)
    head = b"NTLMSSP\x00" + struct.pack("<I", 3) + b"".join(fields) + struct.pack("<I", flags) + _NTLM_VERSION
    mic = b"\x00" * 16
    if with_mic:
        mic = hmac_md5(exported, negotiate + challenge["message"] + head + mic + payload)
    return head + mic + payload, exported


# --------------------------------------------------------------------------- NDR for the registry calls
def _pad4(data):
    return data + b"\x00" * (-len(data) % 4)


def _rrp_name(text):
    """RRP_UNICODE_STRING holding a name with its terminating null: lengths in bytes, then the characters."""
    data = (text + u"\x00").encode("utf-16-le")
    count = len(data) // 2
    return _pad4(struct.pack("<HHIIII", count * 2, count * 2, 0x00020000, count, 0, count) + data)


def _rrp_buffer(size):
    """RRP_UNICODE_STRING that is an empty buffer of size bytes, for the host to fill."""
    return struct.pack("<HHIIII", 0, size, 0x00020004, size // 2, 0, 0)


class _Reader(object):
    """Reads NDR from a reply. Running off its end is the host's mistake, reported as one."""

    def __init__(self, data):
        self.data = data
        self.at = 0

    def raw(self, count):
        if count < 0 or self.at + count > len(self.data):
            raise SmbError("a registry reply is cut short")
        out = self.data[self.at:self.at + count]
        self.at += count
        return out

    def u16(self):
        self.at += self.at % 2
        return struct.unpack("<H", self.raw(2))[0]

    def u32(self):
        self.at += -self.at % 4
        return struct.unpack("<I", self.raw(4))[0]

    def chars(self, limit=4096):
        """A conformant varying array of UTF-16 characters."""
        _most, _first, count = self.u32(), self.u32(), self.u32()
        if count > limit:
            raise SmbError("a registry reply holds a name of %d characters" % count)
        return self.raw(count * 2).decode("utf-16-le", "replace").split(u"\x00")[0]


def filetime_epoch(filetime):
    """Windows time (100 ns since 1601) -> Unix seconds, or 0 when it is not a usable date."""
    seconds = filetime // 10000000 - 11644473600
    return seconds if 0 < seconds < 32503680000 else 0


def reg_text(kind, data):
    """A registry value as text: strings without their null, numbers in decimal. '' for anything else."""
    if kind in (REG_SZ, REG_EXPAND_SZ):
        return data[:len(data) - len(data) % 2].decode("utf-16-le", "replace").split(u"\x00")[0]
    if kind == REG_MULTI_SZ:
        parts = data[:len(data) - len(data) % 2].decode("utf-16-le", "replace").split(u"\x00")
        return u" ".join(p for p in parts if p)
    if kind == REG_DWORD and len(data) >= 4:
        return u"%d" % struct.unpack("<I", data[:4])[0]
    if kind == REG_QWORD and len(data) >= 8:
        return u"%d" % struct.unpack("<Q", data[:8])[0]
    return u""


# --------------------------------------------------------------------------- the conversation
class Client(object):
    """One host's conversation. Sans I/O: every method that talks is a generator. It yields

        bytes          one framed message to send; the host's next message is sent back in
        None           nothing to send; the host's next message is sent back in
        a tuple        an event for whoever drives it, answered with None:
                         ("turn",)      about to log in: resume when it is this host's turn
                         ("sent",)      the response made from the password is about to go out
                         ("login",)     the host accepted the login
                         ("wait", s)    resume after s seconds (a service that is starting)
                         ("reconnect",) close the connection and open a new one to the same host
                         ("log", text)  a line for the scan log

    and returns its result. A refused login raises LoginRefused; anything else that stops the
    conversation raises SmbError."""

    def __init__(self, server, user, domain, password, workstation="", spn_host=""):
        self.server = server                # as addressed: goes into the tree connect path
        self.user = user
        self.domain = domain
        self._password = password           # a callable: asked for only at the moment of the login
        self.workstation = (workstation or socket.gethostname().split(".")[0]).upper()[:15]
        self.spn_host = spn_host
        self.dialect = 0
        self.sign_required = False
        self.server_time = 0
        self.session_id = 0
        self.tree_id = 0
        self.message_id = 0
        self.credits = 1
        self.key = None                     # signing key, once logged in
        self.offered = DIALECTS
        self.preauth = b"\x00" * 64         # SMB 3.1.1: the hash of everything said before the login was accepted
        self.names = {}                     # what the host calls itself (from its NTLM challenge)
        self.requests = 0
        self.call_id = 0

    # ------------------------------------------------------------ SMB2 messages
    def _signature(self, message):
        blank = bytes(message[:48]) + b"\x00" * 16 + bytes(message[64:])
        if self.dialect >= 0x0300:
            return aes_cmac(self.key, blank)
        return hmac.new(self.key, blank, hashlib.sha256).digest()[:16]

    def _call(self, command, body, check=True):
        """One request and its reply -> (status, reply). The reply is the whole message; its body starts
        at byte 64. check=False: the caller looks at the status itself."""
        if self.credits < 1:
            raise SmbError("the host gave no credit to send another request")
        flags = FLAG_SIGNED if self.key else 0
        charge = 1 if self.dialect >= 0x0210 else 0
        mine = self.message_id
        header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, charge, 0, command, 32, flags, 0, mine, 0xFEFF,
                             self.tree_id, self.session_id, b"\x00" * 16)
        message = header + body
        if self.key:
            message = message[:48] + self._signature(message) + message[64:]
        self.message_id += 1
        self.credits -= 1
        self.requests += 1
        hashed = command in (NEGOTIATE, SESSION_SETUP) and 0x0311 in self.offered and not self.key
        if hashed:
            self.preauth = hashlib.sha512(self.preauth + message).digest()
        reply = yield struct.pack(">I", len(message)) + message
        while True:
            if len(reply) < 64 or reply[:4] != b"\xfeSMB":
                if reply[:4] == b"\xffSMB":
                    raise SmbError("the host speaks only SMB 1, which this tool does not use")
                raise SmbError("the host's reply is not an SMB 2 message")
            status, _cmd, granted, rflags, _next, theirs = struct.unpack_from("<IHHIIQ", reply, 8)
            if theirs != mine:
                reply = yield None          # not the reply to this request: nothing here asks for such
                continue
            self.credits += granted
            if status == STATUS_PENDING and rflags & FLAG_ASYNC:
                reply = yield None          # the host is working on it: the real reply follows
                continue
            break
        if hashed and (command == NEGOTIATE or status == STATUS_MORE_PROCESSING):
            self.preauth = hashlib.sha512(self.preauth + bytes(reply)).digest()
        if self.key:
            signed = bool(rflags & FLAG_SIGNED) and hmac.compare_digest(self._signature(reply), bytes(reply[48:64]))
            if not signed:
                raise SmbError("a reply from the host was not signed with the session's key; nothing in it is used",
                               status)
        if check and status != STATUS_OK:
            raise SmbError(status_text(status), status)
        return status, reply

    def connect(self):
        """Negotiates SMB 2, and SMB 3 on a new connection only if the host refuses that. Nothing about the
        account is sent."""
        try:
            dialect = yield from self.negotiate(DIALECTS)
            return dialect
        except SmbError as exc:
            if exc.status != STATUS_NOT_SUPPORTED:
                raise
        yield ("log", "the host refuses SMB 2.0.2 and 2.1: connecting again to offer SMB 3")
        yield ("reconnect",)
        self.message_id, self.credits, self.session_id, self.tree_id = 0, 1, 0, 0
        dialect = yield from self.negotiate(DIALECTS_3)
        return dialect

    def negotiate(self, dialects=DIALECTS):
        """SMB2 NEGOTIATE: nothing about the account is sent."""
        self.offered, self.preauth = tuple(dialects), b"\x00" * 64
        codes = b"".join(struct.pack("<H", d) for d in dialects)
        if 0x0311 in dialects:
            # SMB 3.1.1 wants to be told how the conversation up to the login is hashed: SHA-512, with a salt.
            at = 64 + 36 + len(codes)
            at += -at % 8
            context = struct.pack("<HHIHHH", 1, 38, 0, 1, 32, 1) + os.urandom(32)
            body = struct.pack("<HHHHI16sIHH", 36, len(dialects), 1, 0, 0, os.urandom(16), at, 1, 0) + codes
            body += b"\x00" * (at - 64 - len(body)) + context
        else:
            body = struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0, os.urandom(16), 0) + codes
        status, reply = yield from self._call(NEGOTIATE, body, check=False)
        if status != STATUS_OK:
            if status == STATUS_NOT_SUPPORTED:
                raise SmbError("the host accepts none of %s" % ", ".join(DIALECT_NAMES[d] for d in dialects), status)
            raise SmbError("the host refused to negotiate SMB: %s" % status_text(status), status)
        if len(reply) < 64 + 64:
            raise SmbError("the host's negotiate reply is cut short")
        mode, dialect = struct.unpack_from("<HH", reply, 66)
        if dialect not in dialects:
            raise SmbError("the host chose SMB dialect 0x%04X, which was not offered" % dialect)
        self.dialect = dialect
        self.sign_required = bool(mode & 0x2)
        self.server_time = filetime_epoch(struct.unpack_from("<Q", reply, 64 + 40)[0])
        return dialect

    def _session_setup(self, token):
        body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0) + token
        status, reply = yield from self._call(SESSION_SETUP, body, check=False)
        return status, reply

    @staticmethod
    def _security_buffer(reply):
        if len(reply) < 72:
            return b""
        at, size = struct.unpack_from("<HH", reply, 68)
        return bytes(reply[at:at + size])

    def login(self):
        """SESSION_SETUP with NTLMv2: two round trips. Raises LoginRefused."""
        negotiate = ntlm_negotiate()
        status, reply = yield from self._session_setup(negotiate)
        if status != STATUS_MORE_PROCESSING:
            name, kind, _words = STATUS.get(status, ("", "", ""))
            raise LoginRefused("the host did not start an NTLM login: %s" % status_text(status), status, False,
                               kind or "unknown")
        self.session_id = struct.unpack_from("<Q", reply, 40)[0]
        challenge = ntlm_challenge(self._security_buffer(reply))
        self.names = challenge["names"]
        spn = "cifs/%s" % self.spn_host if self.spn_host else ""
        message, key = ntlm_authenticate(negotiate, challenge, self.user, self.domain, self._password(),
                                         self.workstation, spn)
        yield ("sent",)
        status, reply = yield from self._session_setup(message)
        if status != STATUS_OK:
            name, kind, _words = STATUS.get(status, ("", "", ""))
            hint = ""
            if status == STATUS_ACCESS_DENIED and self.dialect >= 0x0300:
                hint = ": the host may require SMB encryption, which this tool does not do"
            raise LoginRefused(status_text(status) + hint, status, True, kind or "unknown")
        session_flags = struct.unpack_from("<H", reply, 66)[0] if len(reply) >= 68 else 0
        if session_flags & 0x3:
            # Let in as a guest or anonymously: the host did not check the account at all.
            raise LoginRefused("the host let the login in only as a guest: it did not accept the account", None,
                               True, "guest")
        if self.dialect >= 0x0311:
            self.key = smb3_key(key[:16], b"SMBSigningKey\x00", self.preauth)
        elif self.dialect >= 0x0300:
            self.key = smb3_key(key[:16], b"SMB2AESCMAC\x00", b"SmbSign\x00")
        else:
            self.key = key[:16]
        flags = struct.unpack_from("<I", reply, 16)[0]
        if not (flags & FLAG_SIGNED and hmac.compare_digest(self._signature(reply), bytes(reply[48:64]))):
            self.key = None
            raise SmbError("the host accepted the login but did not prove it knows the session key (its reply "
                           "is not signed correctly); nothing more is asked of it")
        yield ("login",)
        if session_flags & 0x4:
            raise SmbError("the host requires SMB encryption, which this tool does not do")

    def tree_connect(self, share="IPC$"):
        path = (u"\\\\%s\\%s" % (self.server, share)).encode("utf-16-le")
        status, reply = yield from self._call(TREE_CONNECT, struct.pack("<HHHH", 9, 0, 72, len(path)) + path, False)
        if status != STATUS_OK:
            if status == STATUS_ACCESS_DENIED and self.dialect >= 0x0300:
                raise SmbError("could not connect to %s: access denied (the host may require SMB encryption, which "
                               "this tool does not do)" % share, status)
            raise SmbError("could not connect to %s: %s" % (share, status_text(status)), status)
        self.tree_id = struct.unpack_from("<I", reply, 36)[0]
        if len(reply) >= 72 and struct.unpack_from("<I", reply, 68)[0] & 0x8000:
            raise SmbError("the host requires SMB encryption for %s, which this tool does not do" % share)

    def open_pipe(self, name):
        """-> the pipe's file id. check=False callers get (status, None) through pipe_status()."""
        status, fid = yield from self.pipe_status(name)
        if status != STATUS_OK:
            raise SmbError("could not open the %s pipe: %s" % (name, status_text(status)), status)
        return fid

    def pipe_status(self, name):
        raw = name.encode("utf-16-le")
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x0012019F, 0, 3, 1, 0, 120, len(raw), 0, 0) + raw
        status, reply = yield from self._call(CREATE, body, check=False)
        if status != STATUS_OK:
            return status, None
        if len(reply) < 64 + 80:
            raise SmbError("the host's reply to opening the %s pipe is cut short" % name)
        return status, bytes(reply[128:144])

    def close(self, fid):
        yield from self._call(CLOSE, struct.pack("<HHI16s", 24, 0, 0, fid), check=False)

    def logoff(self):
        """Ends the session on the host: closing the connection would too, a moment later."""
        if self.tree_id:
            yield from self._call(TREE_DISCONNECT, struct.pack("<HH", 4, 0), check=False)
            self.tree_id = 0
        if self.session_id and self.key:
            yield from self._call(LOGOFF, struct.pack("<HH", 4, 0), check=False)
            self.session_id, self.key = 0, None

    # ------------------------------------------------------------ the pipe
    def _write(self, fid, data):
        body = struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), 0, fid, 0, 0, 0, 0, 0) + data
        yield from self._call(WRITE, body)

    def _read(self, fid, size=PIPE_READ):
        body = struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, size, 0, fid, 0, 0, 0, 0, 0) + b"\x00"
        status, reply = yield from self._call(READ, body, check=False)
        if status not in (STATUS_OK, STATUS_BUFFER_OVERFLOW):
            raise SmbError("could not read the service's answer: %s" % status_text(status), status)
        at, size = reply[66], struct.unpack_from("<I", reply, 68)[0]
        return bytes(reply[at:at + size])

    def _transceive(self, fid, data):
        body = struct.pack("<HHI16sIIIIIIII", 57, 0, FSCTL_PIPE_TRANSCEIVE, fid, 120, len(data), 0, 0, 0, PIPE_READ,
                           1, 0) + data
        status, reply = yield from self._call(IOCTL, body, check=False)
        if status not in (STATUS_OK, STATUS_BUFFER_OVERFLOW):
            raise SmbError("the service did not take the request: %s" % status_text(status), status)
        at, size = struct.unpack_from("<II", reply, 64 + 32)
        return bytes(reply[at:at + size])

    def _fragment(self, fid, start=b""):
        """One whole DCE/RPC fragment from the pipe, reading on while it is not complete."""
        data = start
        while len(data) < 16 or len(data) < struct.unpack_from("<H", data, 8)[0]:
            more = yield from self._read(fid)
            if not more:
                raise SmbError("the service's answer stopped part way")
            data += more
            if len(data) > MAX_MESSAGE:
                raise SmbError("the service's answer is too large")
        if data[0] != 5 or data[4] != 0x10:
            raise SmbError("the service's answer is not DCE/RPC in the expected byte order")
        return data[:struct.unpack_from("<H", data, 8)[0]]

    def bind(self, fid, interface, version):
        """DCE/RPC bind, with a write and a read as Windows does. No RPC-level login: the SMB session is the login."""
        self.call_id += 1
        body = struct.pack("<HHIBBH", MAX_FRAGMENT, MAX_FRAGMENT, 0, 1, 0, 0)
        body += struct.pack("<HBB", 0, 1, 0) + uuid.UUID(interface).bytes_le + struct.pack("<HH", version, 0)
        body += uuid.UUID(NDR_UUID).bytes_le + struct.pack("<I", 2)
        pdu = struct.pack("<BBBB4sHHI", 5, 0, 11, 3, b"\x10\x00\x00\x00", 16 + len(body), 0, self.call_id) + body
        yield from self._write(fid, pdu)
        ack = yield from self._fragment(fid)
        if ack[2] == 13:
            raise SmbError("the service refused the connection (bind rejected)")
        if ack[2] != 12 or len(ack) < 28:
            raise SmbError("the service gave an unexpected answer to the bind")
        at = 26 + struct.unpack_from("<H", ack, 24)[0]
        at += -at % 4
        if len(ack) < at + 8 or ack[at] < 1 or struct.unpack_from("<H", ack, at + 4)[0] != 0:
            raise SmbError("the service does not offer the registry interface")

    def call(self, fid, opnum, stub):
        """One remote procedure call -> the reply's stub data."""
        self.call_id += 1
        pdu = struct.pack("<BBBB4sHHIIHH", 5, 0, 0, 3, b"\x10\x00\x00\x00", 24 + len(stub), 0, self.call_id,
                          len(stub), 0, opnum) + stub
        first = yield from self._transceive(fid, pdu)
        out = b""
        fragment = yield from self._fragment(fid, first)
        while True:
            kind, flags = fragment[2], fragment[3]
            size, auth = struct.unpack_from("<HH", fragment, 8)
            if kind == 3:
                code = struct.unpack_from("<I", fragment, 24)[0] if len(fragment) >= 28 else 0
                if code == ERROR_ACCESS_DENIED:
                    raise SmbError("the service refused the request: access denied (fault 0x%08X)" % code, STATUS_ACCESS_DENIED)
                raise SmbError("the service could not carry out the request (RPC fault 0x%08X)" % code)
            if kind != 2 or size < 24:
                raise SmbError("the service gave an unexpected answer (packet type %d)" % kind)
            out += fragment[24:size - (auth + 8 if auth else 0)]
            if len(out) > MAX_VALUE + 4096:
                raise SmbError("the service's answer is too large")
            if flags & 0x02:
                return out
            fragment = yield from self._fragment(fid)


class Registry(object):
    """The registry of the host at the other end of a winreg pipe. Read only: keys are opened with KEY_READ and
    there is no call here that could change one."""

    def __init__(self, client, fid):
        self.c = client
        self.fid = fid
        self.calls = 0

    def _op(self, opnum, stub):
        self.calls += 1
        out = yield from self.c.call(self.fid, opnum, stub)
        if len(out) < 4:
            raise SmbError("a registry reply is cut short")
        return out, struct.unpack_from("<I", out, len(out) - 4)[0]

    def open_hive(self, hive="HKLM"):
        """-> a handle to HKEY_LOCAL_MACHINE or HKEY_USERS. Raises SmbError when the account may not."""
        out, error = yield from self._op(OP_OPEN_HKU if hive == "HKU" else OP_OPEN_HKLM, struct.pack("<II", 0, KEY_READ))
        if error != ERROR_SUCCESS or len(out) < 24:
            if error == ERROR_ACCESS_DENIED:
                raise SmbError("the account may not read the registry on this host: access denied (it must be an "
                               "administrator there, as for ACAS)", STATUS_ACCESS_DENIED)
            raise SmbError("could not open %s: %s" % (hive, werror_text(error)))
        return out[:20]

    def open_key(self, parent, path):
        """-> (handle, 0), or (None, error code): 2 = no such key, 5 = access denied."""
        out, error = yield from self._op(OP_OPEN_KEY, parent + _rrp_name(path) + struct.pack("<II", 0, KEY_READ))
        if error != ERROR_SUCCESS or len(out) < 24:
            return None, error or ERROR_FILE_NOT_FOUND
        return out[:20], 0

    def close_key(self, handle):
        yield from self._op(OP_CLOSE, handle)

    def subkeys(self, handle, most=20000):
        """The names of a key's subkeys with their last-write times: [(name, epoch)]. Raises SmbError for a key
        the host will not list to its end, or that lists more than most."""
        found, error = yield from self.subkeys_partial(handle, most)
        if error == ERROR_TOO_MANY:
            raise SmbError("a registry key lists more than %d subkeys" % most)
        if error:
            raise SmbError("could not list a registry key's subkeys: %s" % werror_text(error))
        return found

    def subkeys_partial(self, handle, most=20000):
        """The same, as far as the host lists the key: ([(name, epoch)], why it stopped short). The second is 0
        when the key was listed to its end, else the error the host answered with, or ERROR_TOO_MANY for a key
        that lists more than most (the first most are returned)."""
        found = []
        for index in range(most + 1):
            stub = handle + struct.pack("<I", index) + _rrp_buffer(1024) + struct.pack("<I", 0x00020008) + \
                _rrp_buffer(1024) + struct.pack("<IQ", 0x0002000C, 0)
            out, error = yield from self._op(OP_ENUM_KEY, stub)
            if error == ERROR_NO_MORE_ITEMS:
                return found, 0
            if error != ERROR_SUCCESS:
                return found, error
            r = _Reader(out)
            r.u16(), r.u16()
            name = r.chars() if r.u32() else u""
            if r.u32():                                 # the key's class: not used
                r.u16(), r.u16()
                if r.u32():
                    r.chars()
            written = 0
            if r.u32():
                r.at += -r.at % 4
                written = filetime_epoch(struct.unpack("<Q", r.raw(8))[0])
            found.append((name, written))
        return found[:most], ERROR_TOO_MANY

    def value(self, handle, name, room=2048):
        """A value of an open key -> (type, data), or None when the key has no such value."""
        for _attempt in range(2):
            stub = handle + _rrp_name(name) + struct.pack("<II", 0x00020010, 0) + \
                struct.pack("<IIII", 0x00020014, room, 0, 0) + struct.pack("<II", 0x00020018, room) + \
                struct.pack("<II", 0x0002001C, 0)
            out, error = yield from self._op(OP_QUERY_VALUE, stub)
            if error in (ERROR_FILE_NOT_FOUND, ERROR_ACCESS_DENIED, ERROR_KEY_DELETED):
                return None
            if error not in (ERROR_SUCCESS, ERROR_MORE_DATA):
                raise SmbError("could not read the registry value %s: %s" % (name, werror_text(error)))
            r = _Reader(out)
            kind = r.u32() if r.u32() else 0
            data = b""
            if r.u32():
                _most, _first, count = r.u32(), r.u32(), r.u32()
                if count > MAX_VALUE:
                    raise SmbError("a registry value of %d bytes is larger than anything read here" % count)
                data = r.raw(count)
            needed = r.u32() if r.u32() else 0
            if error == ERROR_SUCCESS:
                return kind, data
            if not room < needed <= MAX_VALUE:          # larger than anything read here: treated as not there
                return None
            room = needed
        return None

    def text(self, handle, name):
        """A value as text, '' when it is not there."""
        found = yield from self.value(handle, name)
        return reg_text(*found).strip() if found else u""


# --------------------------------------------------------------------------- driving a conversation
def frames(buffer):
    """Takes the complete messages off the front of a bytearray of received bytes."""
    out = []
    while len(buffer) >= 4:
        if buffer[0] != 0:
            raise SmbError("the host sent something that is not SMB")
        size = struct.unpack(">I", bytes(buffer[:4]))[0]
        if size > MAX_MESSAGE:
            raise SmbError("the host sent a message of %d bytes, larger than anything asked for" % size)
        if len(buffer) < 4 + size:
            break
        out.append(bytes(buffer[4:4 + size]))
        del buffer[:4 + size]
    return out


def run_blocking(conversation, sock, on_event=None, reconnect=None):
    """Drives a conversation (a generator from a Client) on a connected socket. Returns its result.
    reconnect(): a new connection to the same host, for a host that has to be offered SMB 3."""
    buffer = bytearray()
    waiting = []
    try:
        step = next(conversation)
        while True:
            if isinstance(step, tuple):
                if step[0] == "wait":
                    time.sleep(step[1])
                elif step[0] == "reconnect":
                    if reconnect is None:
                        raise SmbError("the host has to be connected to again, and this caller cannot")
                    sock.close()
                    sock = reconnect()
                    del buffer[:]
                    waiting = []
                elif on_event:
                    on_event(step)
                step = conversation.send(None)
                continue
            if step is not None:
                sock.sendall(step)
            while not waiting:
                data = sock.recv(65536)
                if not data:
                    raise SmbError("the host closed the connection")
                buffer.extend(data)
                waiting = frames(buffer)
            step = conversation.send(waiting.pop(0))
    except StopIteration as done:
        return done.value
    finally:
        conversation.close()


# --------------------------------------------------------------------------- self-test
def self_test():
    """The published test vectors for everything computed here. Returns the list of failures."""
    bad = []

    def check(what, got, want):
        if got != bytes.fromhex(want):
            bad.append(what)

    check("MD4 of the empty string", md4(b""), "31d6cfe0d16ae931b73c59d7e0c089c0")
    check("MD4 of abc", md4(b"abc"), "a448017aaf21d8525fc10ae87aa6729d")
    check("MD4 of 80 digits", md4(b"1234567890" * 8), "e33b4ddc9c38f2199c3e7b164fcc0536")
    check("MD5 of the empty string", md5(b""), "d41d8cd98f00b204e9800998ecf8427e")
    check("MD5 of abc", md5(b"abc"), "900150983cd24fb0d6963f7d28e17f72")
    check("MD5 of 80 digits", md5(b"1234567890" * 8), "57edf4a22be3c955ac49da2e2107b67a")
    check("HMAC-MD5 (RFC 2202, 1)", hmac_md5(b"\x0b" * 16, b"Hi There"), "9294727a3638bb1c13f48ef8158bfc9d")
    check("HMAC-MD5 (RFC 2202, 2)", hmac_md5(b"Jefe", b"what do ya want for nothing?"), "750c783e6ab0b503eaa86e310a5db738")
    check("HMAC-MD5 (RFC 2202, 6)", hmac_md5(b"\xaa" * 80, b"Test Using Larger Than Block-Size Key - Hash Key First"),
          "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd")
    check("RC4 (RFC 6229, 40-bit key)", rc4(bytes.fromhex("0102030405"), b"\x00" * 16), "b2396305f03dc027ccc3524a0a1118a8")
    check("RC4 (Key / Plaintext)", rc4(b"Key", b"Plaintext"), "bbf316e8d940af0ad3")
    # [MS-NLMP] 4.2.4: NTLMv2 with user "User", domain "Domain", password "Password"
    check("NT hash", md4(u"Password".encode("utf-16-le")), "a4f49c406510bdcab6824ee7c30fd852")
    check("NTOWFv2", ntowfv2(u"User", u"Password", u"Domain"), "0c868a403bfd7a93a3001ef22ef02e3f")
    challenge = {"flags": 0xE28A8233, "challenge": bytes.fromhex("0123456789abcdef"), "message": b"",
                 "pairs": [(AV_NB_DOMAIN, u"Domain".encode("utf-16-le")), (AV_NB_COMPUTER, u"Server".encode("utf-16-le"))]}
    message, key = ntlm_authenticate(b"", challenge, u"User", u"Domain", u"Password", u"COMPUTER",
                                     client_challenge=b"\xaa" * 8, session_key=b"\x55" * 16, timestamp=-11644473600)
    nt_len, _mx, nt_at = struct.unpack_from("<HHI", message, 20)
    lm_len, _mx, lm_at = struct.unpack_from("<HHI", message, 12)
    key_len, _mx, key_at = struct.unpack_from("<HHI", message, 52)
    check("NTLMv2 response", message[nt_at:nt_at + 16], "68cd0ab851e51c96aabc927bebef6a1c")
    check("LMv2 response", message[lm_at:lm_at + lm_len], "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa")
    check("NTLMv2 encrypted session key", message[key_at:key_at + key_len], "c5dad2544fc9799094ce1ce90bc9d03e")
    # FIPS 197 appendix C.1, then RFC 4493 section 4, with this file's own AES and with the system's when it is used
    check("AES-128 block", Aes128(bytes(range(16))).encrypt(bytes.fromhex("00112233445566778899aabbccddeeff")),
          "69c4e0d86a7b0430d8cdb78070b4c55a")
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    text = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52ef"
                         "f69f2445df4f9b17ad2b417be66c3710")
    for size, want in ((0, "bb1d6929e95937287fa37d129b756746"), (16, "070a16b46b4d4144f79bdd9dd04a287c"),
                       (40, "dfa66747de9ae63030ca32611497c827"), (64, "51f0bebf7e3b9d92fc49741779363cfe")):
        check("AES-CMAC of %d bytes" % size, aes_cmac(key, text[:size], pure=True), want)
        check("AES-CMAC of %d bytes (system AES)" % size, aes_cmac(key, text[:size]), want)
    try:                                    # where the system still has MD5, the two must agree
        for sample in (b"", b"a" * 55, b"b" * 56, b"c" * 64, os.urandom(1000)):
            if hashlib.md5(sample, usedforsecurity=False).digest() != md5(sample):     # (a test of our own MD5, which NTLM needs)
                bad.append("MD5 against the system's")
    except ValueError:
        pass
    return bad


def main(argv):
    if "--self-test" in argv:
        bad = self_test()
        if bad:
            sys.stdout.write("FAILED: %s\n" % ", ".join(bad))
            return 1
        sys.stdout.write("ok: MD4, MD5, HMAC-MD5, RC4, NTLMv2 and AES-CMAC match their published test vectors (AES for SMB 3: "
                         "%s)\n" % ("the system's OpenSSL" if fast_cbc() else "this file's own"))
        return 0
    sys.stdout.write(__doc__.strip() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
