import random
import secrets


def generate_reset_token():
    return str(random.randint(100000, 999999))  # expect-finding: py.insecure-random covers: random


def make_session_id():
    return "".join(random.choice("abcdef") for _ in range(32))  # expect-finding: py.insecure-random


# Hardened: secrets for security; random for everything else.
def generate_reset_token_safe():
    return secrets.token_hex(16)


def shuffle_deck(deck):
    return random.choice(deck)


# Depth phase 4: numpy.random in a security context.
def generate_api_key_np():
    import numpy as np
    return "".join(np.random.choice(list("abcdef0123456789"), 32))  # expect-finding: py.insecure-random covers: numpy.random


def make_otp_np():
    import numpy
    return int(numpy.random.randint(100000, 999999))  # expect-finding: py.insecure-random covers: numpy.random


def make_secret_bytes_np():
    import numpy as np
    return np.random.bytes(32)  # expect-finding: py.insecure-random covers: numpy.random


# Hardened / non-security: secrets for the token; numpy.random for sampling data.
def generate_api_key_np_safe():
    return secrets.token_hex(16)


def sample_rows_np(rows):
    import numpy as np
    return np.random.choice(rows, 10)


# Issuing tokens (plural) is still a security context.
def generate_refresh_tokens():
    return str(random.getrandbits(64))  # expect-finding: py.insecure-random


# Not a security token: NLP token lists / tokenizers.
def sample_tokens(tokens, k):
    import numpy as np
    return np.random.choice(len(tokens), k)


def tokenize_and_shuffle(texts):
    import numpy as np
    return np.random.permutation(len(texts))
