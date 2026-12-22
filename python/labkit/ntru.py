"""Polynomials of the toy NTRU key, written again in Python for the take-home kit.

For this classroom game only. A polynomial is a list of N whole numbers, the coefficient of
x^0 first, and every product is taken modulo x^N - 1: the coefficient of x^k in a * b is the sum
of a[i] * b[(k - i) % N]. Inverses are found by solving a linear system (the circulant matrix of
the polynomial), which is a different method from the page's, and give the same answer.

Real work needs a maintained library, not this file.
"""

import secrets


def multiply(a, b, modulus):
    """a * b modulo x^N - 1, every coefficient reduced modulo `modulus` (0 to modulus - 1)."""
    n = len(a)
    return [sum(a[i] * b[(k - i) % n] for i in range(n)) % modulus for k in range(n)]


def center(a, modulus):
    """Each coefficient moved into the window around 0, as the page does: above modulus / 2 means negative."""
    return [v - modulus if v > modulus / 2 else v for v in (value % modulus for value in a)]


def inverse_mod_prime(a, prime):
    """The inverse of a modulo a prime, or None. Solves C x = (1, 0, ..., 0) with C[i][j] = a[(i - j) % N]."""
    n = len(a)
    rows = [[a[(i - j) % n] % prime for j in range(n)] + [1 if i == 0 else 0] for i in range(n)]
    for column in range(n):
        pivot = next((r for r in range(column, n) if rows[r][column]), None)
        if pivot is None:
            return None
        rows[column], rows[pivot] = rows[pivot], rows[column]
        scale = pow(rows[column][column], -1, prime)
        rows[column] = [value * scale % prime for value in rows[column]]
        for r in range(n):
            if r != column and rows[r][column]:
                factor = rows[r][column]
                rows[r] = [(value - factor * top) % prime for value, top in zip(rows[r], rows[column])]
    return [row[n] for row in rows]


def inverse_mod_power_of_two(a, modulus):
    """The inverse of a modulo a power of two, or None: an inverse modulo 2, then Newton steps F = F (2 - a F)."""
    inverse = inverse_mod_prime(a, 2)
    if inverse is None:
        return None
    reached = 2
    while reached < modulus:
        reached = min(reached * reached, modulus)
        correction = [(-v) % reached for v in multiply(a, inverse, reached)]
        correction[0] = (correction[0] + 2) % reached
        inverse = multiply(inverse, correction, reached)
    return inverse


def random_ternary(n, plus, minus, below=secrets.randbelow):
    """n coefficients: `plus` of them +1, `minus` of them -1 and the rest 0, in random places."""
    places = list(range(n))
    for i in range(n - 1, 0, -1):
        j = below(i + 1)
        places[i], places[j] = places[j], places[i]
    out = [0] * n
    for k in range(plus):
        out[places[k]] = 1
    for k in range(plus, plus + minus):
        out[places[k]] = -1
    return out
