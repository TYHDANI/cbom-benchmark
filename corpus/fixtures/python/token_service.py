"""Token issuance and session key establishment.

Deliberately mixes a current post-quantum path with a classical one, because
a real migration is never finished on the day the inventory is taken.
"""

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def new_token_signing_key():
    """Signing key for issued access tokens."""
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def new_session_keypair():
    """Ephemeral key agreement for the session channel."""
    return ec.generate_private_key(ec.SECP256R1())


def wrap_session_key(session_key: bytes, kek: bytes) -> bytes:
    """Wraps the session key for storage."""
    nonce = os.urandom(12)
    aead = AESGCM(kek)
    return nonce + aead.encrypt(nonce, session_key, None)


def derive_kek(password: bytes, salt: bytes) -> bytes:
    """Derives the key-encryption key from the operator passphrase."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password)
