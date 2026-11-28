"""End-to-end encryption of emergency messages with AES-256-GCM.

The message header (id, source, destination, priority) is bound to the
ciphertext as associated data, so any tampering with the payload or the
header - e.g. a relay escalating a message's priority - is detected.
"""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class SecureChannel:
    def __init__(self, key=None):
        self.key = key or AESGCM.generate_key(bit_length=256)
        self._aes = AESGCM(self.key)

    @property
    def fingerprint(self):
        return hashlib.sha256(self.key).hexdigest()[:16]

    def encrypt(self, plaintext, header):
        nonce = os.urandom(12)
        ct = self._aes.encrypt(nonce, plaintext.encode("utf-8"), header.encode("utf-8"))
        return base64.b64encode(nonce + ct).decode("ascii")

    def decrypt(self, token, header):
        """Returns the plaintext, or None if authentication fails."""
        raw = base64.b64decode(token)
        try:
            return self._aes.decrypt(raw[:12], raw[12:], header.encode("utf-8")).decode("utf-8")
        except InvalidTag:
            return None
