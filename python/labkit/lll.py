"""This lab's LLL reduction, written again in Python for the take-home kit.

For this classroom game only. It follows the textbook LLL of the page (lllReduce in
src/ntru-lattice.ts) step by step: size-reduce row k against rows k-1 down to 0, then the
Lovasz test with delta = 0.75, then a swap or the next row, and at most 10,000 rounds. Like the
page, it computes the Gram-Schmidt values with floating-point numbers and rounds as
JavaScript's Math.round does (halves go up), so it returns the same rows as the page. The page
recomputes every Gram-Schmidt vector after each change; this file recomputes only the vectors
that changed, which gives the same numbers in less time.

Real work needs a maintained library, not this file.
"""

import math

DELTA = 0.75
MAX_ROUNDS = 10_000


def _dot(a, b):
    total = 0
    for x, y in zip(a, b):
        total += x * y
    return total


def _round(x):
    """JavaScript's Math.round: the nearest whole number, halves rounded up."""
    low = math.floor(x)
    return low + 1 if x - low >= 0.5 else low


def reduce(basis, delta=DELTA):
    """LLL-reduce a list of integer rows. Returns new rows of Python ints."""
    rows = [list(row) for row in basis]
    count = len(rows)
    if count == 0:
        return []
    star = [list(row) for row in rows]
    size = [0.0] * count
    last = [0.0]

    def orthogonalize(i):
        """The Gram-Schmidt vector of row i against the vectors of rows 0 to i-1."""
        vector = list(rows[i])
        mu = 0.0
        for j in range(i):
            mu = 0 if size[j] == 0 else _dot(rows[i], star[j]) / size[j]
            earlier = star[j]
            vector = [v - mu * e for v, e in zip(vector, earlier)]
        star[i] = vector
        size[i] = _dot(vector, vector)
        last[0] = mu

    orthogonalize(0)
    k, rounds = 1, 0
    while k < count and rounds < MAX_ROUNDS:
        rounds += 1
        for j in range(k - 1, -1, -1):
            mu = 0 if size[j] == 0 else _dot(rows[k], star[j]) / size[j]
            r = _round(mu)
            if r != 0:
                rows[k] = [a - r * b for a, b in zip(rows[k], rows[j])]
        orthogonalize(k)
        if size[k] >= (delta - last[0] * last[0]) * size[k - 1]:
            k += 1
        else:
            rows[k], rows[k - 1] = rows[k - 1], rows[k]
            k = max(k - 1, 1)
            orthogonalize(k - 1)
    return [[int(value) for value in row] for row in rows]


def determinant(matrix):
    """Exact determinant of a square integer matrix (fraction-free elimination)."""
    work = [list(row) for row in matrix]
    n, sign, previous = len(work), 1, 1
    for k in range(n - 1):
        pivot = next((row for row in range(k, n) if work[row][k] != 0), None)
        if pivot is None:
            return 0
        if pivot != k:
            work[k], work[pivot] = work[pivot], work[k]
            sign = -sign
        for i in range(k + 1, n):
            for j in range(k + 1, n):
                work[i][j] = (work[i][j] * work[k][k] - work[i][k] * work[k][j]) // previous
        previous = work[k][k]
    return sign * work[n - 1][n - 1]
