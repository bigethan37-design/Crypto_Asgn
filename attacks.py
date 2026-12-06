# Eve's cryptographic attack demonstrations

# TODO: Implement brute-force discrete logarithm attack

import secrets
import time

from diffie_hellman import generate_safe_prime, generate_g
from encryption import derive_aes_key, encrypt_message, decrypt_message


def brute_force_attack(message="Hello Bob!", bits=16):

    print("\n===== EVE'S BRUTE-FORCE ATTACK =====")

    # Generate public parameters
    p, q = generate_safe_prime(bits)
    g = generate_g(p, q)

    # Alice and Bob generate private integers
    a = secrets.randbelow(q - 1) + 1
    b = secrets.randbelow(q - 1) + 1

    # Calculate public values
    A = pow(g, a, p)
    B = pow(g, b, p)

    # Alice calculates the shared secret
    K_Alice = pow(B, a, p)

    # Alice derives her AES key and encrypts the message
    salt = secrets.token_bytes(16)
    AES_Alice = derive_aes_key(K_Alice, salt)
    ciphertext, nonce = encrypt_message(message, AES_Alice)

    print("Public prime:", p)
    print("Public generator:", g)
    print("Alice's public value:", A)
    print("Bob's public value:", B)
    print("Ciphertext:", ciphertext.hex())

    # Eve begins her brute-force attack
    print("\nEve is attempting to recover Alice's private integer...")

    start_time = time.perf_counter()
    recovered_a = None

    # Limit the number of guesses
    max_attempts = min(q - 1, 1000000)

    for guess in range(1, max_attempts + 1):

        # Check whether the guess produces Alice's public value
        if pow(g, guess, p) == A:
            recovered_a = guess
            break

    elapsed_time = time.perf_counter() - start_time

    # Check whether Eve was successful
    if recovered_a is None:
        print("Eve failed within the attempt limit.")
        print("Attempts:", max_attempts)
        print("Time elapsed:", elapsed_time, "seconds")
        return

    print("Eve recovered private exponent:", recovered_a)
    print("Attempts:", guess)
    print("Time elapsed:", elapsed_time, "seconds")

    # Eve calculates the shared secret
    K_Eve = pow(B, recovered_a, p)

    # Eve derives the same AES key
    AES_Eve = derive_aes_key(K_Eve, salt)

    # Eve decrypts the intercepted message
    intercepted_message = decrypt_message(
        ciphertext, nonce, AES_Eve
    )

    print("\nEve's recovered shared secret:", K_Eve)
    print("Eve's decrypted message:", intercepted_message)
    print("Attack successful:", intercepted_message == message)

# TODO: Implement man-in-the-middle attack

def man_in_the_middle_attack(message="Hello Bob!", bits=32):

    print("\n===== EVE'S MAN-IN-THE-MIDDLE ATTACK =====")

    # Generate public parameters
    p, q = generate_safe_prime(bits)
    g = generate_g(p, q)

    # Alice and Bob generate private integers
    a = secrets.randbelow(q - 1) + 1
    b = secrets.randbelow(q - 1) + 1

    # Eve generates her own private integer
    e = secrets.randbelow(q - 1) + 1

    # Calculate public values
    A = pow(g, a, p)
    B = pow(g, b, p)
    E = pow(g, e, p)

    print("Alice's public value:", A)
    print("Bob's public value:", B)
    print("Eve's public value:", E)

    # Eve intercepts and replaces both public values
    print("\nEve intercepts Alice's public value.")
    print("Eve sends her public value to Bob instead.")

    print("Eve intercepts Bob's public value.")
    print("Eve sends her public value to Alice instead.")

    # Alice unknowingly establishes a secret with Eve
    K_Alice = pow(E, a, p)

    # Bob unknowingly establishes a secret with Eve
    K_Bob = pow(E, b, p)

    # Eve independently calculates both shared secrets
    K_Eve_Alice = pow(A, e, p)
    K_Eve_Bob = pow(B, e, p)

    print("\nAlice's shared secret:", K_Alice)
    print("Bob's shared secret:", K_Bob)

    print("Eve's secret with Alice:", K_Eve_Alice)
    print("Eve's secret with Bob:", K_Eve_Bob)

    # Generate public HKDF salt
    salt = secrets.token_bytes(16)

    # Alice and Bob derive their AES keys
    AES_Alice = derive_aes_key(K_Alice, salt)
    AES_Bob = derive_aes_key(K_Bob, salt)

    # Eve derives both AES keys
    AES_Eve_Alice = derive_aes_key(K_Eve_Alice, salt)
    AES_Eve_Bob = derive_aes_key(K_Eve_Bob, salt)

    # Alice encrypts her message
    ciphertext, nonce = encrypt_message(message, AES_Alice)

    print("\nAlice's original message:", message)
    print("Alice's ciphertext:", ciphertext.hex())

    # Eve intercepts and decrypts Alice's message
    intercepted_message = decrypt_message(
        ciphertext, nonce, AES_Eve_Alice
    )

    print("\nEve intercepted:", intercepted_message)

    # Eve replaces Alice's message with her own fraudulent message
    modified_message = "Bob, send me your password."

    print("Eve modified the message:", modified_message)

    # Eve re-encrypts the message using Bob's key
    modified_ciphertext, new_nonce = encrypt_message(
        modified_message, AES_Eve_Bob
    )

    # Bob decrypts the message sent by Eve
    received_message = decrypt_message(
        modified_ciphertext, new_nonce, AES_Bob
    )

    print("\nBob received:", received_message)
    print("Original message matches:", message == received_message)
    print("Attack successful:", received_message == modified_message)
