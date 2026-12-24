# NTRU Classic Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ntru-classic/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/lattice_key.py` and read it. It prints the public key and returns f = 1.
2. Run it. It does not reduce the lattice, so it wins no games yet.

   ```sh
   python3 run_game.py starters/lattice_key.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The game

Every game makes a new toy NTRU key with N = 9, p = 3 and q = 2048. The private key is f, with
three coefficients +1, two coefficients -1 and four 0. g has three coefficients +1 and three -1.
The public key is h = p · F_q · g mod q, where F_q is the inverse of f modulo q. Polynomials are
lists of 9 whole numbers, the coefficient of x^0 first, and every product is taken modulo
x^9 - 1. So x^i · h is h with every coefficient moved i places, and those that pass the end start
again at place 0. A message m has 9 coefficients from -1, 0 and 1, and its ciphertext is
e = r · h + m mod q, with a fresh r that has three coefficients +1 and three -1.

Your program is `def recover(oracle) -> list[int]:`. It gets:

| Call | What it returns |
| --- | --- |
| `oracle.info()` | `{"n": 9, "p": 3, "q": 2048, "h": [...]}`, with h as 9 numbers from 0 to 2047. At most 8 calls. |
| `oracle.reduce(basis)` | the rows that the lab's LLL (delta 0.75) makes from a square list of 2 to 18 rows of whole numbers from -65536 to 65536. The rows must be linearly independent. At most 2 calls. |

It returns f: a list of 9 whole numbers from -1024 to 1024, the coefficient of x^0 first.

A row (u ‖ v) is the 9 coefficients of u, then the 9 coefficients of v. The lattice of this game
holds every row with u = v · h mod 2048. Because f · h = p · g mod q, the short row (p · g ‖ f) is
in it. The basis is built as in Exhibit 3, Part B on the page, but here it has 18 rows. For i from
0 to 8, row i has 2048 in place i and 0 everywhere else, and row 9 + i has the coefficients of
x^i · h, then a 1 in place 9 + i. Places count from 0. LLL replaces the rows of a basis by shorter
rows of the same lattice.

You win a game when both of these are true:

1. At least one call to `oracle.reduce` received a basis of this game's lattice: 18 rows, every
   row in the lattice, and determinant 2048^9 or -2048^9. The order of the rows does not matter.
2. Your f decrypts three fresh ciphertexts: the game multiplies each ciphertext by f modulo q,
   moves every coefficient into the window from -1023 to 1024, reduces modulo 3 and multiplies
   by the inverse of f modulo 3. All three messages must come back exactly.

The game never compares your f with its own f. A rotation of f (x^i · f), -f and some other short
polynomials decrypt too. With N = 9, f has an inverse modulo 3 exactly when its coefficients do
not add up to a multiple of 3. When h itself is short, f = 1 would decrypt without any lattice, so
the game draws such keys again.

Only 990 values of f are possible here, so a program could also try them all. The game cannot see
how you found your f. It counts a key only when `oracle.reduce` also received a basis of this
game's lattice, because the exercise is the lattice attack.

An exception, a wrong return type, too many calls or a timeout stops the run as an error and is
never counted as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the key, the encryption, the decryption and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the polynomials, the kit's copy of the page's LLL and small helper functions. You do
  not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This toy key has 18 lattice dimensions, and the lab's N = 443 profile has 886. The game says
nothing about how hard the larger lattice is, and nothing about deployed lattice schemes.
