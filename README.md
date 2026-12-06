
# Crypto Assignment

## Project Overview

This project demonstrates secure communication between Alice
and Bob using Diffie-Hellman key exchange, HKDF with SHA-256,
and AES-256-GCM encryption.

## Prerequisites

- Python 3.12
- Git

## Directions for Running

### 1. Clone the Repository

Open a command prompt and run:

```cmd
git clone https://github.com/bigethan37-design/Crypto_Asgn.git
cd Crypto_Asgn
```

### 2. Install Required Dependencies

```cmd
py -3.12 -m pip install -r requirements.txt
```

### 3. Running Automated Tests

To verify the functionality of the cryptographic components, run:

```cmd
py -3.12 -m unittest test_crypto -v
```

### 4. Run the Program Automatically

```cmd
py -3.12 main.py
```
## 5. Run the Program Manually (Enter your own values)

```cmd
py -3.12 manual_demo.py
```

### Brute-Force Attack

Eve uses publicly available information to attempt to recover
Alice's private integer by solving the discrete logarithm
problem through brute force.

Eve calculates the shared secret, derives the
AES key, and decrypts Alice's intercepted message.

### Man-in-the-Middle Attack

Eve intercepts Alice's and Bob's public values and replaces
them with her own public value.

Eve then establishes separate shared secrets with
Alice and Bob without their knowledge.

Eve then intercepts Alice's encrypted message, decrypts it,
replaces it with her own message, and encrypts the replacement
message before sending it to Bob.

## Project Structure

| File | Description |
|---|---|
| main.py | Main program and automatic demonstrations |
| manual_demo.py | User-entered cryptographic parameters |
| diffie_hellman.py | Primality testing, safe prime generation, and key exchange |
| encryption.py | HKDF key derivation and AES-GCM encryption and decryption |
| attacks.py | Eve's brute-force and man-in-the-middle demonstrations |
| test_crypto.py | Automated cryptographic tests |
| requirements.txt | Required Python dependencies |
| README.md | Project documentation |