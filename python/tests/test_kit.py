"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import lll, ntru  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "lattice-key.json").read_text(encoding="utf-8"))
KEY = oracle.Key(FIXTURE["f"], FIXTURE["g"], FIXTURE["h"])
TESTS = [oracle.Test(t["m"], t["r"]) for t in FIXTURE["tests"]]
ONE = [1] + [0] * 8
SOLUTION = (ROOT / "solutions" / "lattice_key.py").read_text(encoding="utf-8")
CONTROL = SOLUTION.replace("rows = oracle.reduce(ntru_basis(h, q))", "rows = ntru_basis(h, q)")


def length2(row):
    return sum(v * v for v in row)


def exhibit_basis(h):
    rows = [[oracle.Q if k == i else 0 for k in range(18)] for i in range(9)]
    return rows + [[h[(k - i) % 9] for k in range(9)] + [1 if k == i else 0 for k in range(9)] for i in range(9)]


def program(source):
    """A program text as run_game.py starts it: a fresh namespace for every game."""
    def start():
        namespace = {"__name__": "__student__"}
        exec(compile(source, "<program>", "exec"), namespace)
        return namespace["recover"]
    return start


class FixtureTests(unittest.TestCase):
    def test_sympy_key_ciphertexts_and_reduction_are_reproduced(self):
        f, g, h = FIXTURE["f"], FIXTURE["g"], FIXTURE["h"]
        self.assertEqual(ntru.inverse_mod_prime(f, 3), FIXTURE["f_inverse_mod_3"])
        self.assertEqual(ntru.inverse_mod_power_of_two(f, 2048), FIXTURE["f_inverse_mod_2048"])
        self.assertEqual(oracle.public_key(f, g), h)
        for test in FIXTURE["tests"]:
            self.assertEqual(oracle.encrypt(h, oracle.Test(test["m"], test["r"])), test["e"])
            self.assertEqual(oracle.decrypt(f, test["e"]), test["m"])
        self.assertEqual(exhibit_basis(h), FIXTURE["basis"])
        self.assertEqual(lll.determinant(FIXTURE["basis"]), int(FIXTURE["lattice_determinant"]))
        reduced = lll.reduce(FIXTURE["basis"])
        self.assertEqual(reduced, FIXTURE["reduced"])
        short = sorted([v if next(x for x in row if x) > 0 else -v for v in row] for row in reduced if length2(row) < 100)
        self.assertEqual(short, FIXTURE["short_rows"])

    def test_every_fixture_answer_is_decided_as_the_fixture_says(self):
        for decision in FIXTURE["decisions"]:
            game = oracle.Game("lattice-key", KEY, TESTS)
            for name in decision["reduce"]:
                game.reduce(FIXTURE["bases"][name])
            result = game.finish(FIXTURE["answers"][decision["answer"]])
            self.assertEqual(tuple(result), (decision["won"], decision["title"], decision["detail"]), decision)


class GameTests(unittest.TestCase):
    def test_parameters_limits_and_info(self):
        self.assertEqual((oracle.N, oracle.P, oracle.Q, oracle.DF, oracle.DG, oracle.DR), (9, 3, 2048, 3, 3, 3))
        self.assertEqual(
            (oracle.INFO_LIMIT, oracle.REDUCE_LIMIT, oracle.MAX_ROWS, oracle.MAX_ENTRY, oracle.MAX_COEFFICIENT,
             oracle.TEST_MESSAGES, oracle.SHORT_PUBLIC_KEY),
            (8, 2, 18, 65_536, 1024, 3, 64),
        )
        self.assertEqual(oracle.Game("lattice-key", KEY).info(), {"n": 9, "p": 3, "q": 2048, "h": FIXTURE["h"]})

    def test_every_game_is_new_and_h_is_never_short(self):
        first, second = oracle.generate_key(), oracle.generate_key()
        self.assertNotEqual(first.h, second.h)
        for key in (first, second):
            self.assertEqual((key.f.count(1), key.f.count(-1), key.g.count(1), key.g.count(-1)), (3, 2, 3, 3))
            self.assertEqual(ntru.center(ntru.multiply(key.f, key.h, 2048), 2048), [3 * v for v in key.g])
            self.assertFalse(oracle.public_key_is_short(key.h))
        drawn = [oracle.draw_test() for _ in range(20)]
        self.assertEqual({value for test in drawn for value in test.m}, {-1, 0, 1})
        self.assertEqual({(test.r.count(1), test.r.count(-1)) for test in drawn}, {(3, 3)})
        self.assertGreater(len({tuple(test.r) for test in drawn}), 1)
        self.assertNotEqual(oracle.create_game("lattice-key").info()["h"], oracle.create_game("lattice-key").info()["h"])
        # 86 f decrypts some ciphertexts of this key and not others, so fresh ciphertexts give different results.
        details = set()
        for _ in range(24):
            game = oracle.Game("lattice-key", KEY)
            game.reduce(FIXTURE["basis"])
            details.add(game.finish(FIXTURE["answers"]["partial"]).detail)
        self.assertGreater(len(details), 1)
        self.assertFalse(any(oracle.public_key_is_short(oracle.generate_key().h) for _ in range(200)))
        weak = FIXTURE["short_public_key"]
        self.assertEqual(oracle.public_key(weak["f"], weak["g"]), weak["h"])
        self.assertTrue(oracle.public_key_is_short(weak["h"]))
        for test in weak["tests"]:
            self.assertEqual(oracle.decrypt(ONE, test["e"]), test["m"])
        self.assertFalse(oracle.public_key_is_short([64] + [0] * 8))
        self.assertTrue(oracle.public_key_is_short([63, 2048 - 63] + [0] * 7))

    def test_each_win_condition_matters_on_its_own(self):
        exhibit = oracle.read_basis(FIXTURE["basis"])

        def conditions(f, reductions, tests=TESTS):
            result = oracle.evaluate(f, KEY, reductions, tests)
            return (result.reduced, result.invertible, result.decrypts, result.won)

        self.assertEqual(conditions(FIXTURE["f"], [exhibit]), (True, True, True, True))
        self.assertEqual(conditions(FIXTURE["f"], []), (False, True, True, False))
        self.assertEqual(conditions(FIXTURE["answers"]["ones"], [exhibit]), (True, False, False, False))
        self.assertEqual(conditions(ONE, [exhibit]), (True, True, False, False))
        self.assertEqual(conditions(FIXTURE["answers"]["partial"], [exhibit]), (True, True, False, False))
        self.assertEqual(conditions(FIXTURE["f"], [exhibit], []), (True, True, False, False))
        other = oracle.generate_key()
        self.assertEqual(conditions(FIXTURE["f"], [oracle.read_basis(exhibit_basis(other.h))]), (False, True, True, False))
        self.assertIsNone(oracle.lattice_problem(oracle.read_basis(FIXTURE["bases"]["shuffled"]), FIXTURE["h"]))
        swapped = oracle.read_basis(FIXTURE["bases"]["swapped"])
        self.assertEqual(swapped.determinant, -oracle.LATTICE_DETERMINANT)
        self.assertIsNone(oracle.lattice_problem(swapped, FIXTURE["h"]))
        won = oracle.Game("lattice-key", KEY)
        self.assertEqual(won.reduce(FIXTURE["basis"]), FIXTURE["reduced"])
        with mock.patch.object(oracle, "draw_test", wraps=oracle.draw_test) as draw:
            self.assertTrue(won.finish(FIXTURE["f"]).won)
        self.assertEqual(draw.call_count, 3)
        self.assertEqual(oracle.lattice_problem(oracle.read_basis(FIXTURE["bases"]["small"]), FIXTURE["h"]), ("size", 2))
        self.assertEqual(oracle.lattice_problem(oracle.read_basis(FIXTURE["bases"]["doubled"]), FIXTURE["h"]), ("span", 2))

    def test_wrong_answers_wrong_arguments_and_extra_calls_stop_the_game(self):
        self.assertEqual(oracle.read_key((1, 2.0, -1, 0, 0, 1024, -1024, 0, 0)), [1, 2, -1, 0, 0, 1024, -1024, 0, 0])
        for wrong, error in (("110100100", TypeError), (7, TypeError), (None, TypeError), ([1, 0, 1], ValueError),
                             ([0] * 8 + [1025], ValueError), ([0.5] + [0] * 8, ValueError), ([True] + [0] * 8, ValueError)):
            with self.assertRaises(error):
                oracle.read_key(wrong)
        for wrong in ("basis", [[1]], [[1, 0], [0, 1, 0]], [[1, 0], [0, 1.5]], [[65_537, 0], [0, 1]], [[1, 2], [2, 4]],
                      [[1 if k == i else 0 for k in range(19)] for i in range(19)]):
            with self.assertRaises((TypeError, ValueError)):
                oracle.read_basis(wrong)
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle.Game("lattice-key", KEY).info("please")
        game = oracle.Game("lattice-key", KEY)
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        game = oracle.Game("lattice-key", KEY)
        for _ in range(oracle.REDUCE_LIMIT):
            game.reduce([[2, 0], [1, 1]])
        with self.assertRaisesRegex(RuntimeError, "at most 2 calls to oracle.reduce"):
            game.reduce([[2, 0], [1, 1]])

    def test_with_n_9_an_inverse_mod_3_exists_exactly_when_the_sum_is_not_a_multiple_of_3(self):
        for index in range(3**9):
            f = [(index // 3**k) % 3 - 1 for k in range(9)]
            self.assertEqual(ntru.inverse_mod_prime(f, 3) is not None, sum(f) % 3 != 0, f)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_the_control_and_starter_do_not(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        for _ in range(3):
            self.assertTrue(run_game.play(program(SOLUTION)(), "lattice-key").won)
            lost = run_game.play(program(CONTROL)(), "lattice-key")
            self.assertEqual((lost.won, lost.title), (False, "This game's lattice was never reduced"))
            start = run_game.load_program(ROOT / "starters" / "lattice_key.py")
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertFalse(run_game.play(start(), "lattice-key").won)
            self.assertIn("public key h:", printed.getvalue())

    def test_the_command_line_counts_wins(self):
        for folder, line in (("solutions", "lattice-key: 2/2 wins"), ("starters", "lattice-key: 0/1 wins")):
            trials = "2" if folder == "solutions" else "1"
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "lattice_key.py"), "--trials", trials]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
