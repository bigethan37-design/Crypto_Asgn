import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive_aes_key(shared_secret, salt):
    # Convert the shared secret into bytes
    shared_secret_bytes = shared_secret.to_bytes(
        (shared_secret.bit_length() + 7) // 8, "big"
    )

    # Use HKDF with SHA-256
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"AES-256 encryption"
    )

    # Derive the AES key
    aes_key = hkdf.derive(shared_secret_bytes)

    return aes_key


def encrypt_message(message, aes_key):
    # Convert the message into bytes
    plaintext = message.encode("utf-8")

    # Generate a random 12-byte nonce
    nonce = secrets.token_bytes(12)

    # Create the AES-256-GCM encryption object
    aesgcm = AESGCM(aes_key)

    # Encrypt the message
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    return ciphertext, nonce


def decrypt_message(ciphertext, nonce, aes_key):
    # Create the AES-256-GCM decryption object
    aesgcm = AESGCM(aes_key)

    # Decrypt and authenticate the ciphertext
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    # Convert the decrypted bytes back into a string
    message = plaintext.decode("utf-8")

    return message