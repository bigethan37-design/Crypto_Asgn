import secrets


def miller_rabin(n, rounds=20):
    # Handle small numbers and even composites
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n - 1 as d * 2^s
    d = n - 1
    s = 0

    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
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

            # Test whether p is probably prime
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


def diffie_hellman(p, g, a=None, b=None):
    # Alice chooses a private integer
    if a is None:
        a = secrets.randbelow(p - 3) + 2

    # Bob chooses a private integer
    if b is None:
        b = secrets.randbelow(p - 3) + 2

    # Alice calculates her public value
    A = pow(g, a, p)

    # Bob calculates his public value
    B = pow(g, b, p)

    # Alice calculates the shared secret
    K_Alice = pow(B, a, p)

    # Bob calculates the shared secret
    K_Bob = pow(A, b, p)

    # Check that both shared secrets match
    if K_Alice == K_Bob:
        print("Alice and Bob have the same shared secret!")
    else:
        print("Shared secrets do not match!")

    return K_Alice, K_Bob