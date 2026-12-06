import secrets

from diffie_hellman import miller_rabin, diffie_hellman

from encryption import (
    derive_aes_key,
    encrypt_message,
    decrypt_message
)

# Prevent non-integer inputs from crashing the program
def get_integer(prompt):
    while True:
        try:
            return int(input(prompt))
        except ValueError:
            print("Please enter a valid integer.")


# Allow the user to enter their own cryptographic parameters
def manual_demonstration():

    print("\n===== MANUAL DEMONSTRATION =====")

    # Enter and validate the safe prime
    while True:
        p = get_integer("Enter safe prime (p): ")
        q = (p - 1) // 2

        if p >= 5 and p == 2 * q + 1:
            if miller_rabin(p) and miller_rabin(q):
                break

        print("Invalid safe prime. Try again.")

    print("Subgroup order (q):", q)

    # Enter and validate the generator
    while True:
        g = get_integer("Enter generator (g): ")

        if 1 < g < p and pow(g, q, p) == 1:
            break

        print("Invalid subgroup generator. Try again.")

    # Enter Alice's private integer
    while True:
        a = get_integer("Enter Alice's private integer: ")

        if 1 <= a < q:
            break

        print("Private integer must be between 1 and", q - 1)

    # Enter Bob's private integer
    while True:
        b = get_integer("Enter Bob's private integer: ")

        if 1 <= b < q:
            break

        print("Private integer must be between 1 and", q - 1)

    # Enter the message
    message = input("Enter Alice's message: ")

    print("\n===== NORMAL COMMUNICATION =====")

    # Calculate public values
    A = pow(g, a, p)
    B = pow(g, b, p)

    print("Alice's public value:", A)
    print("Bob's public value:", B)

    # Perform Diffie-Hellman using the entered values
    K_Alice, K_Bob = diffie_hellman(p, g, a, b)

    print("Alice's shared secret:", K_Alice)
    print("Bob's shared secret:", K_Bob)

    # Generate salt
    salt = secrets.token_bytes(16)

    # Derive AES keys
    AES_Alice = derive_aes_key(K_Alice, salt)
    AES_Bob = derive_aes_key(K_Bob, salt)

    print("AES keys match:", AES_Alice == AES_Bob)

    # Encrypt the message
    ciphertext, nonce = encrypt_message(message, AES_Alice)

    print("Original message:", message)
    print("Encrypted message:", ciphertext.hex())

    # Decrypt the message
    decrypted_message = decrypt_message(
        ciphertext, nonce, AES_Bob
    )

    print("Decrypted message:", decrypted_message)
    print("Messages match:", message == decrypted_message)

if __name__ == "__main__":
    manual_demonstration()