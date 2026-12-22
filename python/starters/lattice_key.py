def length2(row: list[int]) -> int:
    """The squared length of a row: the sum of its numbers squared."""
    return sum(x * x for x in row)


def show(rows: list[list[int]]) -> None:
    """Print a basis, one row per line, shortest row first."""
    for row in sorted(rows, key=length2):
        print(length2(row), row)


def recover(oracle) -> list[int]:
    info = oracle.info()
    n, p, q, h = info["n"], info["p"], info["q"], info["h"]
    print(f"n = {n}, p = {p}, q = {q}")
    print("public key h:", h)

    # oracle.reduce(basis) runs this lab's LLL on a square list of rows and returns the
    # reduced rows. For example: show(oracle.reduce([[2048, 0], [1234, 1]]))
    # You may call it at most twice in one game.

    # TODO: build the basis of this game's lattice from h (2n rows of 2n numbers), reduce
    # it, and read a private key f out of a short row (p·g ‖ f). f needs an inverse modulo p.
    # Return f as a list of n whole numbers, the coefficient of x^0 first.
    # For now this returns f = 1, which is not a key of this game.
    return [1] + [0] * (n - 1)
