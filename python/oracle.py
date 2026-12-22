"""The NTRU Classic game: recover a private key f from the public key h alone, with the
lattice of Exhibit 3, Part B and the lab's LLL.

Every game makes a new toy NTRU key with N = 9, p = 3 and q = 2048. Your program gets the
public key h. It may hand a basis to oracle.reduce, which runs the LLL reduction of this lab.
You win when one of your oracle.reduce calls received a basis of this game's lattice and your f
decrypts three fresh ciphertexts.

This file is a separate Python version of the game on the page. It uses only the Python
standard library, labkit/ntru.py for the polynomials and labkit/lll.py, the kit's copy of the
page's LLL.
"""

import secrets
from collections import namedtuple

from labkit import lll, ntru

EXERCISES = ("lattice-key",)
N, P, Q = 9, 3, 2048
DF = DG = DR = 3
INFO_LIMIT = 8
REDUCE_LIMIT = 2
MAX_ROWS = 2 * N
MAX_ENTRY = 65_536
MAX_COEFFICIENT = Q // 2
TEST_MESSAGES = 3
SHORT_PUBLIC_KEY = 64
LATTICE_DETERMINANT = Q**N

Key = namedtuple("Key", "f g h")
Test = namedtuple("Test", "m r")
Reduction = namedtuple("Reduction", "basis determinant")
Evaluation = namedtuple("Evaluation", "reduced invertible decrypted decrypts won first_wrong relation")
Result = namedtuple("Result", "won title detail")

SHAPE = f"f as a list of {N} whole numbers, the coefficient of x^0 first, for example [1, 0, -1, 0, 1, 1, 0, -1, 0]"
BASIS_EXAMPLE = "for example [[2048, 0], [1234, 1]]"


def public_key_is_short(h):
    """True when every centered coefficient of h is smaller than 64: then h = 3k and f = 1 decrypts."""
    return all(abs(v) < SHORT_PUBLIC_KEY for v in ntru.center(h, Q))


def public_key(f, g):
    """h = p * F_q * g mod q, or None when f has no inverse modulo p or modulo q."""
    if ntru.inverse_mod_prime(f, P) is None:
        return None
    inverse = ntru.inverse_mod_power_of_two(f, Q)
    if inverse is None:
        return None
    return [P * v % Q for v in ntru.multiply(inverse, g, Q)]


def generate_key(below=secrets.randbelow):
    """A new key: f in L(3, 2), g in L(3, 3), drawn again until h exists and is not short."""
    while True:
        f = ntru.random_ternary(N, DF, DF - 1, below)
        g = ntru.random_ternary(N, DG, DG, below)
        h = public_key(f, g)
        if h is not None and not public_key_is_short(h):
            return Key(f, g, h)


def draw_test(below=secrets.randbelow):
    """A fresh message with coefficients -1, 0 and 1, and a fresh blinding polynomial r in L(3, 3)."""
    return Test([below(P) - 1 for _ in range(N)], ntru.random_ternary(N, DR, DR, below))


def encrypt(h, test):
    """e = r * h + m mod q."""
    return [(a + b) % Q for a, b in zip(ntru.multiply(test.r, h, Q), test.m)]


def decrypt(f, e):
    """a = f * e mod q, centered; then F_p * (a mod p) mod p, written with -1, 0 and 1. None without F_p."""
    inverse = ntru.inverse_mod_prime(f, P)
    if inverse is None:
        return None
    a = ntru.center(ntru.multiply(f, e, Q), Q)
    return ntru.center(ntru.multiply(inverse, [v % P for v in a], P), P)


def lattice_problem(reduction, h):
    """Why a basis is not a basis of L(h) = {(u || v) : u = v * h mod q}, or None when it is one."""
    basis = reduction.basis
    if len(basis) != MAX_ROWS:
        return ("size", len(basis))
    for row, values in enumerate(basis):
        vh = ntru.multiply(values[N:], h, Q)
        for coefficient, value in enumerate(values[:N]):
            if value % Q != vh[coefficient]:
                return ("row", row, coefficient)
    size = abs(reduction.determinant)
    if size != LATTICE_DETERMINANT:
        return ("span", size // LATTICE_DETERMINANT)
    return None


def relation_to(f, secret):
    """("same",), ("rotated", places, negated) or ("other",)."""
    for negated in (False, True):
        sign = -1 if negated else 1
        for places in range(N):
            if all(value == sign * secret[(index - places) % N] for index, value in enumerate(f)):
                return ("same",) if places == 0 and not negated else ("rotated", places, negated)
    return ("other",)


def evaluate(f, key, reductions, tests):
    """Each win condition on its own."""
    reduced = any(lattice_problem(reduction, key.h) is None for reduction in reductions)
    invertible = ntru.inverse_mod_prime(f, P) is not None
    decrypted, first_wrong = 0, None
    for index, test in enumerate(tests):
        back = decrypt(f, encrypt(key.h, test))
        differences = N if back is None else sum((a - b) % P != 0 for a, b in zip(test.m, back))
        if differences == 0:
            decrypted += 1
        elif first_wrong is None:
            first_wrong = (index + 1, differences)
    decrypts = invertible and len(tests) > 0 and decrypted == len(tests)
    return Evaluation(reduced, invertible, decrypted, decrypts, reduced and decrypts, first_wrong, relation_to(f, key.f))


def describe_problem(problem):
    if problem[0] == "size":
        return (
            f"Your first basis has {problem[1]} rows, but this game's lattice has {MAX_ROWS} dimensions, "
            f"so a basis of it has {MAX_ROWS} rows of {MAX_ROWS} numbers each."
        )
    if problem[0] == "row":
        return (
            f"In your first basis, the row at index {problem[1]} is not in this game's lattice. A row (u ‖ v) is in it when "
            f"u = v·h mod {Q}, with v·h multiplied as polynomials. In this row, the number at index {problem[2]} does not match."
        )
    return (
        "Every row of your first basis is in this game's lattice, but together they reach only a part of it. "
        f"Without its sign, the determinant of your basis is {problem[1]} times {Q}^{N}. "
        f"For a basis of the whole lattice it is {Q}^{N}."
    )


def describe_relation(relation):
    if relation[0] == "same":
        return "It is the f that this game made."
    if relation[0] == "other":
        return "It is not the f that this game made, but another short polynomial that decrypts just as well."
    _, places, negated = relation
    in_places = "1 place" if places == 1 else f"{places} places"
    if not negated:
        return f"It is the f that this game made, rotated by {in_places}: x^{places}·f."
    if places == 0:
        return "It is -f, the f that this game made with every sign changed."
    return f"It is -x^{places}·f: the f that this game made, rotated by {in_places} and with every sign changed."


def explain(result, f, reductions, h):
    """The title and the detail, naming the first thing that went wrong."""
    if not result.reduced:
        if not reductions:
            detail = (
                f"Your program did not call oracle.reduce. Build a basis of this game's lattice from h ({MAX_ROWS} rows of "
                f"{MAX_ROWS} numbers) and reduce it. A key counts only when oracle.reduce also received a basis of this game's "
                "lattice, because this game measures the lattice attack."
            )
        else:
            detail = (
                "No call to oracle.reduce used a basis of this game's lattice. "
                f"{describe_problem(lattice_problem(reductions[0], h))}"
            )
        return Result(False, "This game's lattice was never reduced", detail)
    if not result.invertible:
        note = ""
        if f[0] != 0 and all(value == f[0] for value in f):
            note = (
                " The row (0, …, 0 ‖ 1, …, 1) is in the lattice of every game, because the coefficients of g add up to 0. "
                "It is short, but it is not a key."
            )
        return Result(
            False,
            "This f cannot decrypt",
            f"Decryption multiplies by the inverse of f modulo {P}, and your f has none: its coefficients add up to "
            f"{sum(f)}, a multiple of {P}. With N = {N}, f has no inverse exactly when this happens.{note}",
        )
    if not result.decrypts:
        ciphertext, differences = result.first_wrong
        return Result(
            False,
            "This f does not decrypt",
            f"Ciphertext {ciphertext} of {TEST_MESSAGES} came back as a different message: {differences} of its {N} "
            "coefficients are wrong. A key must give back every message exactly.",
        )
    return Result(
        True,
        "Private key recovered from h alone",
        f"Your f decrypted all {TEST_MESSAGES} fresh ciphertexts. {describe_relation(result.relation)}",
    )


def _number(value):
    """A whole number as the page sees it (2.0 arrives as 2), or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not value.is_integer():
        return None
    return int(value)


def read_key(raw):
    """Check the shape of the answer. A wrong shape ends the game as an error, never as a loss."""
    if isinstance(raw, str):
        raise TypeError(f"recover(oracle) must return {SHAPE}, not text.")
    if not isinstance(raw, (list, tuple)):
        raise TypeError(f"recover(oracle) must return {SHAPE}.")
    if len(raw) != N:
        raise ValueError(f"recover(oracle) must return {SHAPE}. Your list has {len(raw)} items.")
    f = []
    for index, value in enumerate(raw):
        number = _number(value)
        if number is None or abs(number) > MAX_COEFFICIENT:
            raise ValueError(
                f"recover(oracle) must return {SHAPE}. The item at index {index} is not a whole number from "
                f"-{MAX_COEFFICIENT} to {MAX_COEFFICIENT}."
            )
        f.append(number)
    return f


def read_basis(raw):
    """Check a basis for oracle.reduce. Every refusal ends the game as an error."""
    if not isinstance(raw, (list, tuple)) or not all(isinstance(row, (list, tuple)) for row in raw):
        raise TypeError(f"oracle.reduce(basis) needs a basis: a list of rows, each a list of whole numbers, {BASIS_EXAMPLE}.")
    if not 2 <= len(raw) <= MAX_ROWS:
        raise ValueError(f"oracle.reduce takes from 2 to {MAX_ROWS} rows, but your basis has {len(raw)}.")
    for r, row in enumerate(raw):
        if len(row) != len(raw):
            raise ValueError(
                f"The basis must be square: {len(raw)} rows of {len(raw)} numbers each. The row at index {r} has {len(row)}."
            )
        for c, value in enumerate(row):
            number = _number(value)
            if number is None:
                raise TypeError(f"basis[{r}][{c}] is not a whole number.")
            if abs(number) > MAX_ENTRY:
                raise ValueError(
                    f"basis[{r}][{c}] is too large or too small. "
                    f"oracle.reduce takes whole numbers from -{MAX_ENTRY} to {MAX_ENTRY}."
                )
    basis = [[_number(value) for value in row] for row in raw]
    size = lll.determinant(basis)
    if size == 0:
        raise ValueError(
            "oracle.reduce: the rows of your basis are not linearly independent. One row is a sum of multiples "
            "of the others, so they do not form a basis."
        )
    return Reduction(basis, size)


def _sent(arguments):
    """What the page receives: no argument is an empty list, one is itself, several are a list."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="lattice-key", key=None, tests=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._key = key or generate_key()
        self._tests = tests
        self._info_calls = 0
        self._reduce_calls = 0
        self._reductions = []

    def info(self, *arguments):
        """The public facts: {"n": 9, "p": 3, "q": 2048, "h": [9 numbers from 0 to 2047]}."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to oracle.info().")
        argument = _sent(arguments)
        if not isinstance(argument, (list, tuple)) or len(argument) != 0:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"n": N, "p": P, "q": Q, "h": list(self._key.h)}

    def reduce(self, *arguments):
        """This lab's LLL (delta 0.75) on a square basis of 2 to 18 rows. At most 2 calls per game."""
        self._reduce_calls += 1
        if self._reduce_calls > REDUCE_LIMIT:
            raise RuntimeError(f"This game allows at most {REDUCE_LIMIT} calls to oracle.reduce.")
        reduction = read_basis(_sent(arguments))
        reduced = lll.reduce(reduction.basis)
        self._reductions.append(reduction)
        return [list(row) for row in reduced]

    def finish(self, answer):
        f = read_key(answer)
        tests = self._tests if self._tests is not None else [draw_test() for _ in range(TEST_MESSAGES)]
        result = evaluate(f, self._key, self._reductions, tests)
        return explain(result, f, self._reductions, self._key.h)


def create_game(exercise):
    return Game(exercise)
