import secrets

from diffie_hellman import generate_safe_prime, generate_g, diffie_hellman
from encryption import derive_aes_key, encrypt_message, decrypt_message


def main():

    # Step 1: Generate a safe prime and generator
    p, q = generate_safe_prime(32)
    g = generate_g(p, q)

    print("Safe prime and generator(g) generated.")

    # Step 2: Perform Diffie-Hellman key exchange
    K_Alice, K_Bob = diffie_hellman(p, g)

    # Step 3: Generate a salt for HKDF
    salt = secrets.token_bytes(16)

    # Step 4: Alice and Bob independently derive AES keys
    AES_Alice = derive_aes_key(K_Alice, salt)
    AES_Bob = derive_aes_key(K_Bob, salt)

    print("AES keys match:", AES_Alice == AES_Bob)

    # Step 5: Alice encrypts her message
    message = "Hello Bob, how are you?"

    ciphertext, nonce = encrypt_message(message, AES_Alice)

    print("Original message:", message)
    print("Encrypted message:", ciphertext.hex())

    # Step 6: Bob decrypts Alice's message
    decrypted_message = decrypt_message(ciphertext, nonce, AES_Bob)

    print("Decrypted message:", decrypted_message)
    print("Messages match:", message == decrypted_message)


if __name__ == "__main__":
    main()