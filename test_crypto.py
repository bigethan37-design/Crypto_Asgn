import unittest

from cryptography.exceptions import InvalidTag

from diffie_hellman import (
    miller_rabin,
    generate_safe_prime,
    generate_g,
    diffie_hellman
)

from encryption import (
    derive_aes_key,
    encrypt_message,
    decrypt_message
)


class TestCryptography(unittest.TestCase):

    # Test Miller-Rabin with known prime numbers
    def test_prime_numbers(self):
        for n in [2, 3, 7, 23, 113]:
            with self.subTest(n=n):
                self.assertTrue(miller_rabin(n))

    # Test Miller-Rabin with known composite numbers
    def test_composite_numbers(self):
        for n in [4, 9, 15, 25, 100]:
            with self.subTest(n=n):
                self.assertFalse(miller_rabin(n))

    # Test invalid prime candidates
    def test_invalid_prime_candidates(self):
        self.assertFalse(miller_rabin(0))
        self.assertFalse(miller_rabin(1))
        self.assertFalse(miller_rabin(-5))

    # Test safe prime generation
    def test_safe_prime(self):
        p, q = generate_safe_prime(16)

        self.assertEqual(p, 2 * q + 1)
        self.assertEqual(p.bit_length(), 16)
        self.assertTrue(miller_rabin(p))
        self.assertTrue(miller_rabin(q))

    # Test that g generates a subgroup of order q
    def test_generator(self):
        p = 23
        q = 11

        g = generate_g(p, q)

        self.assertNotEqual(g, 1)
        self.assertEqual(pow(g, q, p), 1)

    # Test that Alice and Bob calculate the same secret
    def test_diffie_hellman(self):
        p = 23
        g = 2

        K_Alice, K_Bob = diffie_hellman(p, g)

        self.assertEqual(K_Alice, K_Bob)

    # Test that identical inputs produce identical AES keys
    def test_key_derivation(self):
        shared_secret = 18
        salt = b"test-salt"

        AES_Alice = derive_aes_key(shared_secret, salt)
        AES_Bob = derive_aes_key(shared_secret, salt)

        self.assertEqual(AES_Alice, AES_Bob)
        self.assertEqual(len(AES_Alice), 32)

    # Test that different salts produce different AES keys
    def test_different_salts(self):
        key1 = derive_aes_key(18, b"salt-one")
        key2 = derive_aes_key(18, b"salt-two")

        self.assertNotEqual(key1, key2)

    # Test successful encryption and decryption
    def test_encryption_decryption(self):
        aes_key = derive_aes_key(18, b"test-salt")
        message = "Hello Bob!"

        ciphertext, nonce = encrypt_message(message, aes_key)

        decrypted = decrypt_message(ciphertext, nonce, aes_key)

        self.assertEqual(message, decrypted)
        self.assertEqual(len(nonce), 12)

    # Test decryption with an incorrect AES key
    def test_wrong_key(self):
        correct_key = derive_aes_key(18, b"test-salt")
        wrong_key = derive_aes_key(19, b"test-salt")

        ciphertext, nonce = encrypt_message(
            "Hello Bob!", correct_key
        )

        with self.assertRaises(InvalidTag):
            decrypt_message(ciphertext, nonce, wrong_key)

    # Test whether AES-GCM detects a modified ciphertext
    def test_modified_ciphertext(self):
        aes_key = derive_aes_key(18, b"test-salt")

        ciphertext, nonce = encrypt_message(
            "Hello Bob!", aes_key
        )

        # Modify the first byte of the ciphertext
        modified = bytearray(ciphertext)
        modified[0] ^= 1

        with self.assertRaises(InvalidTag):
            decrypt_message(bytes(modified), nonce, aes_key)


if __name__ == "__main__":
    unittest.main()