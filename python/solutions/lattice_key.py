def length2(row: list[int]) -> int:
    """The squared length of a row: the sum of its numbers squared."""
    return sum(x * x for x in row)


def ntru_basis(h: list[int], q: int) -> list[list[int]]:
    """A basis of this game's lattice. A row (u ‖ v) is in the lattice when u = v·h mod q.
    Row i, for i from 0 to n - 1: q in place i, and 0 everywhere else.
    Row n + i: the coefficients of x^i·h, then a 1 in place n + i."""
    n = len(h)
    rows = []
    for i in range(n):
        rows.append([q if k == i else 0 for k in range(2 * n)])
    for i in range(n):
        rotated = [h[(k - i) % n] for k in range(n)]  # the coefficients of x^i·h
        rows.append(rotated + [1 if k == i else 0 for k in range(n)])
    return rows


def recover(oracle) -> list[int]:
    info = oracle.info()
    n, p, q, h = info["n"], info["p"], info["q"], info["h"]

    # f·h = p·g mod q, so (p·g ‖ f) is in the lattice. It is very short: its numbers are
    # only -3, 0, 3 and -1, 0, 1. Most rows we start with are longer than 2,000.
    rows = oracle.reduce(ntru_basis(h, q))

    # LLL makes the rows short. The shortest one is usually (0, ..., 0 ‖ 1, ..., 1). It is
    # in the lattice because the coefficients of g add up to 0, but it is not a key: a key
    # needs an inverse modulo p. With n = 9 and p = 3, f has one exactly when its
    # coefficients do not add up to a multiple of 3. The first short row that passes this
    # test decrypts. It can be f, a rotation of f, -f, or f times a small polynomial.
    for row in sorted(rows, key=length2):
        f = row[n:]
        if sum(f) % p != 0:
            return f
    return [1] + [0] * (n - 1)  # no row was a key
