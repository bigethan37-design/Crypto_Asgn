import secrests
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM



def miller_rabin(n, rounds=20):
    #
    if n < 2: 
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    #Write n - 1 as d * 2
    d = n - 1
    s = 0

    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.ranbelow(n - 3) + 2
        x = pow(a, d, n)

        passed = False
        if x == 1 or x == n - 1:
            passed = True
        else:
            for _ in range(s - 1):
                x = pow(x, 2, n)

                if x == n - 1:
                    passed = True
        if passed == False:
            return False
        
    return True
    

def generate_safe_prime(bits=2048):
    while True:
        # Generate a random odd candidate q
        q = secrets.randbits(bits - 1)

        # Ensure q has the correct bit length and is odd
        q = q | (1 << (bits - 2)) | 1

        # Test whether q is probably prime
        q_is_prime = miller_rabin(q)

        if q_is_prime == True:
            # Calculate p = 2q + 1
            p = 2 * q + 1

            #Test whether p is probably prime
            p_is_prime = miller_rabin(p)

            if p_is_prime == True:
                return p, q


def generate_g(p, q):
    # Generate a random integer h
    h = secrets.randbelow(p - 3) + 2

    # Calculate g = h^2 mod p
    g = pow(h, 2, p)

    # Make sure g is not equal to 1
    if g == 1:
        return generate_g(p, q)

    return g


def diffie_hellman(p, g):
    #ALice chooses a private integer
    a = secrets.randbelow(p - 3) + 2

    # Bob chooses a private integer
    b = secrets.randbelow(p - 3) + 2

    # Alice calculates her public value
    A = pow(g, a, p)

    #Bob calculates his public value
    B = pow(g, b, p)

    # Alice calculates the shared secret
    K_Alice = pow(B, a, p)

    #Check that both shared secrets match
    if K_ALice == K_Bob:
        print("Alice and Bob have the same shared secret!")
    else:
        print("Shared secrets do not match!")
    return K_Alice, K_Bob


def derive_aes_key(shared_secret, salt):
    #Convert the shared secret into bytes
    shared_secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, "bit")

    #Use HKDF with SHA-256
    hkdf = HKDF(
       algorithm=hashes.SHA256(),
       length=32,
       salt=salt,
       info=b"AES-256 encryption"  
    )

    #Derive the AES key
    aes_key = hkdf.derive(shared_secret_bytes)

    return aes_key

def encrypt_message(message, aes_key):
    # Convert the message into bytes
    plaintext = message.encode("utf-8")

    #Generate a unique 12-byte noce
    nonce = secrets.token_bytes(12)

    #Create the AES-256-GCM encryption object
    aesgcm = AESGCM(aes_key)

    #Encrypt the message
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    return ciphertext, nonce

def decrypt_message(ciphertext, nonce, aes_key):
    # Create the AES-256-GCM decryption object
    aesgcm = AESGCM(aes_key)

    # Decrypt the ciphertext
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    # Convert the decrypted bytes back into a string
    message = plaintext.decode("utf-8")

    return message


def main():

    # Step 1: Generate a safe prime and generator 
    p, q = generate_safe_prime(32)
    g = generate_g(p, q)

    print("Safe prime and generator(g) generated.")

    # Step 2: Perform Diffie-Hellman key exchange
    K_Alice, K_Bob = diffie_hellman(p, g)

    # Step 3: Generate a salt for HKDF
    salt = secrets.token_bytes(16)

    # Step 4: Alice and BOb independently derive AES keys
    AES_ALice = derive_aes_key(K_Alice, salt)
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

