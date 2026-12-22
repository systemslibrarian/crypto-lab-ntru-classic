import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  DF,
  DG,
  DR,
  INFO_LIMIT,
  LATTICE_DETERMINANT,
  MAX_COEFFICIENT,
  MAX_ENTRY,
  MAX_ROWS,
  N,
  P,
  Q,
  REDUCE_LIMIT,
  SHORT_PUBLIC_KEY,
  TEST_MESSAGES,
  createLatticeKeyChallenge,
  decryptWith,
  determinant,
  drawTestMessage,
  encryptTest,
  evaluateKey,
  generateLatticeKey,
  latticeProblem,
  publicKey,
  publicKeyIsShort,
  readBasis,
  readKey,
  reduceBasis,
  type LatticeKey,
  type Reduction,
  type TestMessage,
} from '../src/challenge/lattice-key';
import { inverseModP, inverseModQ } from '../src/inverse';
import { centerReduce, multiply } from '../src/polynomial';

/** Values computed with sympy and exact rational arithmetic, not with this lab's code. */
const fixture = JSON.parse(readFileSync(new URL('../python/fixtures/lattice-key.json', import.meta.url), 'utf8')) as {
  f: number[]; g: number[]; h: number[]; f_inverse_mod_3: number[]; f_inverse_mod_2048: number[];
  lattice_determinant: string; basis: number[][]; reduced: number[][]; short_rows: number[][]; first_key_row: number[];
  tests: (TestMessage & { e: number[]; decrypted_with_f: number[] })[];
  bases: Record<string, number[][]>; answers: Record<string, number[]>;
  decisions: { reduce: string[]; answer: string; won: boolean; title: string; detail: string }[];
  short_public_key: { f: number[]; g: number[]; h: number[]; tests: (TestMessage & { e: number[] })[] };
};
const KEY: LatticeKey = { f: fixture.f, g: fixture.g, h: fixture.h };
const TESTS: TestMessage[] = fixture.tests.map(({ m, r }) => ({ m, r }));
const ONE = [1, 0, 0, 0, 0, 0, 0, 0, 0];

const norm2 = (row: readonly number[]): number => row.reduce((sum, value) => sum + value * value, 0);
const sum = (row: readonly number[]): number => row.reduce((total, value) => total + value, 0);
const count = (row: readonly number[], value: number): number => row.filter((item) => item === value).length;

/** The basis built as in Exhibit 3, Part B: rows (q e_i || 0), then (x^i h || e_i). */
function exhibitBasis(h: readonly number[]): number[][] {
  const rows: number[][] = [];
  for (let i = 0; i < N; i += 1) rows.push(Array.from({ length: 2 * N }, (_, k) => (k === i ? Q : 0)));
  for (let i = 0; i < N; i += 1) {
    rows.push([...Array.from({ length: N }, (_, k) => h[(k - i + N) % N]!), ...Array.from({ length: N }, (_, k) => (k === i ? 1 : 0))]);
  }
  return rows;
}

/** The worked attack: reduce, sort by length, take the first row whose f has an inverse mod 3. */
async function attack(game: StudentGame<number[]>, reduce = true): Promise<number[]> {
  const info = await game.oracles.info([]) as unknown as { h: number[] };
  const basis = exhibitBasis(info.h);
  const rows = reduce ? await game.oracles.reduce(basis) as unknown as number[][] : basis;
  const sorted = [...rows].sort((a, b) => norm2(a) - norm2(b));
  return sorted.find((row) => sum(row.slice(N)) % P !== 0)!.slice(N);
}

const reductionOf = (basis: number[][]): Reduction => readBasis(basis);

// LLL and 200 key draws take a few seconds on a busy machine.
describe('NTRU lattice-key Challenge', { timeout: 60_000 }, () => {
  it('pins the parameters, the limits and what info() discloses', async () => {
    expect([N, P, Q, DF, DG, DR]).toEqual([9, 3, 2048, 3, 3, 3]);
    expect([INFO_LIMIT, REDUCE_LIMIT, MAX_ROWS, MAX_ENTRY, MAX_COEFFICIENT, TEST_MESSAGES, SHORT_PUBLIC_KEY])
      .toEqual([8, 2, 18, 65_536, 1024, 3, 64]);
    expect(LATTICE_DETERMINANT.toString()).toBe(fixture.lattice_determinant);
    const game = createLatticeKeyChallenge({ key: KEY });
    const info = await game.oracles.info([]);
    expect(info).toEqual({ n: 9, p: 3, q: 2048, h: fixture.h });
    expect(Object.keys(info as object)).toEqual(['n', 'p', 'q', 'h']);
  });

  it('reproduces the key, the ciphertexts and the reduction of the sympy fixture', () => {
    expect(Array.from(inverseModP(Int32Array.from(fixture.f), N, P)!)).toEqual(fixture.f_inverse_mod_3);
    expect(Array.from(inverseModQ(Int32Array.from(fixture.f), N, Q)!)).toEqual(fixture.f_inverse_mod_2048);
    expect(publicKey(fixture.f, fixture.g)).toEqual(fixture.h);
    for (const test of fixture.tests) {
      expect(encryptTest(fixture.h, test)).toEqual(test.e);
      expect(decryptWith(fixture.f, test.e)).toEqual(test.m);
    }
    expect(exhibitBasis(fixture.h)).toEqual(fixture.basis);
    expect(determinant(fixture.basis)).toBe(LATTICE_DETERMINANT);
    const reduced = reduceBasis(fixture.basis);
    expect(reduced).toEqual(fixture.reduced);
    const short = reduced.filter((row) => norm2(row) < 100).map((row) => (row.find((v) => v !== 0)! > 0 ? row : row.map((v) => -v + 0)));
    expect(short.sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1))).toEqual(fixture.short_rows);
  });

  it('decides every fixture answer exactly as the fixture says', async () => {
    for (const decision of fixture.decisions) {
      const game = createLatticeKeyChallenge({ key: KEY, tests: TESTS });
      for (const name of decision.reduce) await game.oracles.reduce(fixture.bases[name]!);
      const outcome = await game.finish(game.parseResult(fixture.answers[decision.answer]!));
      expect({ won: outcome.won, title: outcome.title, detail: outcome.detail }, `${decision.reduce} ${decision.answer}`)
        .toEqual({ won: decision.won, title: decision.title, detail: decision.detail });
    }
  });

  it('is won by the worked attack in fresh games and never without the reduction', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createLatticeKeyChallenge();
      expect(await game.finish(game.parseResult(await attack(game)))).toMatchObject({
        won: true, title: 'Private key recovered from h alone', record: { ciphertexts_decrypted: TEST_MESSAGES },
      });
      const control = createLatticeKeyChallenge();
      const lost = await control.finish(control.parseResult(await attack(control, false)));
      expect(lost).toMatchObject({ won: false, title: "This game's lattice was never reduced" });
    }
  });

  it('draws a new key and new test messages in every game, and never a key whose h is short', () => {
    const [first, second] = [generateLatticeKey(), generateLatticeKey()];
    expect(first.h).not.toEqual(second.h);
    for (const key of [first, second]) {
      expect([count(key.f, 1), count(key.f, -1), count(key.g, 1), count(key.g, -1)]).toEqual([DF, DF - 1, DG, DG]);
      expect(publicKey(key.f, key.g)).toEqual(key.h);
      expect(Array.from(centerReduce(multiply(Int32Array.from(key.f), Int32Array.from(key.h), Q), Q))).toEqual(key.g.map((v) => P * v));
      expect(publicKeyIsShort(key.h)).toBe(false);
    }
    const tests = Array.from({ length: 4 }, drawTestMessage);
    expect(new Set(tests.map((test) => JSON.stringify(test.m))).size).toBeGreaterThan(1);
    expect(new Set(tests.map((test) => JSON.stringify(test.r))).size).toBeGreaterThan(1);
    for (const test of tests) {
      expect(test.m.every((v) => v === -1 || v === 0 || v === 1)).toBe(true);
      expect([count(test.r, 1), count(test.r, -1)]).toEqual([DR, DR]);
    }
  });

  it('gives every game its own key and every answer its own ciphertexts', async () => {
    const keys = await Promise.all(Array.from({ length: 3 }, () => createLatticeKeyChallenge().oracles.info([])));
    expect(new Set(keys.map((info) => JSON.stringify(info))).size).toBe(3);
    // 86 f decrypts some ciphertexts of this key and not others, so the result depends on the drawn ciphertexts. The most
    // frequent result has a chance of about 0.53, so 24 equal results in a row happen in fewer than 1 test in a million.
    const details = new Set<string>();
    for (let trial = 0; trial < 24; trial += 1) {
      const game = createLatticeKeyChallenge({ key: KEY });
      await game.oracles.reduce(fixture.basis);
      details.add((await game.finish(fixture.answers.partial!)).detail);
    }
    expect(details.size).toBeGreaterThan(1);
  });

  it('draws again when h is short, because then f = 1 decrypts without any lattice', () => {
    const weak = fixture.short_public_key;
    expect(publicKey(weak.f, weak.g)).toEqual(weak.h);
    expect(publicKeyIsShort(weak.h)).toBe(true);
    for (const test of weak.tests) expect(decryptWith(ONE, test.e)).toEqual(test.m);
    expect(publicKeyIsShort(fixture.h)).toBe(false);
    // About 1 raw key in 21 has a short h, so 200 fresh keys would show one with near certainty.
    expect(Array.from({ length: 200 }, generateLatticeKey).filter((key) => publicKeyIsShort(key.h))).toEqual([]);
    expect(publicKeyIsShort([63, -63, 0, 0, 0, 0, 0, 0, 0].map((v) => (v + Q) % Q))).toBe(true);
    expect(publicKeyIsShort([64, 0, 0, 0, 0, 0, 0, 0, 0])).toBe(false);
    expect(publicKeyIsShort([Q - 64, 0, 0, 0, 0, 0, 0, 0, 0])).toBe(false);
  });

  it("needs a basis of this game's lattice and a key that decrypts, each on its own", () => {
    const exhibit = reductionOf(fixture.basis);
    const conditions = (f: number[], reductions: Reduction[], tests = TESTS): unknown => {
      const { reduced, invertible, decrypts, won } = evaluateKey(f, KEY, reductions, tests);
      return { reduced, invertible, decrypts, won };
    };
    const all = { reduced: true, invertible: true, decrypts: true, won: true };
    expect(conditions(fixture.f, [exhibit])).toEqual(all);
    expect(conditions(fixture.answers['x^2 f']!, [exhibit])).toEqual(all);
    expect(conditions(fixture.f, [])).toEqual({ ...all, reduced: false, won: false });
    expect(conditions(fixture.answers.ones!, [exhibit])).toEqual({ ...all, invertible: false, decrypts: false, won: false });
    expect(conditions(ONE, [exhibit])).toEqual({ ...all, decrypts: false, won: false });
    expect(conditions(fixture.answers.partial!, [exhibit])).toEqual({ ...all, decrypts: false, won: false });
    expect(evaluateKey(fixture.answers.partial!, KEY, [exhibit], TESTS).decrypted).toBe(2);
    expect(conditions(fixture.f, [exhibit], [])).toEqual({ ...all, decrypts: false, won: false });
    // Every way to miss the lattice, each on its own.
    expect(latticeProblem(exhibit, fixture.h)).toBeNull();
    expect(latticeProblem(reductionOf(fixture.bases.shuffled!), fixture.h)).toBeNull();
    expect(reductionOf(fixture.bases.swapped!).determinant).toBe(-LATTICE_DETERMINANT);
    expect(latticeProblem(reductionOf(fixture.bases.swapped!), fixture.h)).toBeNull();
    expect(latticeProblem(reductionOf(fixture.bases.small!), fixture.h)).toEqual({ kind: 'size', rows: 2 });
    expect(latticeProblem(reductionOf(fixture.bases.transposed!), fixture.h)).toEqual({ kind: 'row', row: 10, coefficient: 0 });
    expect(latticeProblem(reductionOf(fixture.bases.doubled!), fixture.h)).toEqual({ kind: 'span', multiple: 2n });
    const other = generateLatticeKey();
    expect(conditions(fixture.f, [reductionOf(exhibitBasis(other.h))])).toEqual({ ...all, reduced: false, won: false });
  });

  it('stops the game on a wrong return type, a wrong argument or too many calls', async () => {
    expect(readKey([1, 2.0, -1, 0, 0, 1024, -1024, 0, 0])).toEqual([1, 2, -1, 0, 0, 1024, -1024, 0, 0]);
    expect(() => readKey('110100100')).toThrow(/not text/);
    for (const wrong of [7, null, { f: 1 }]) expect(() => readKey(wrong)).toThrow(/must return f as a list of 9 whole numbers/);
    expect(() => readKey([1, 0, 1])).toThrow(/Your list has 3 items/);
    expect(() => readKey([1, 0, 0, 0, 0, 0, 0, 0, 1025])).toThrow(/index 8 is not a whole number from -1024 to 1024/);
    expect(() => readKey([0.5, 0, 0, 0, 0, 0, 0, 0, 0])).toThrow(/index 0 is not a whole number/);
    expect(() => readKey([true, 0, 0, 0, 0, 0, 0, 0, 0])).toThrow(/index 0 is not a whole number/);

    expect(() => readBasis('basis')).toThrow(/needs a basis: a list of rows/);
    expect(() => readBasis([[1]])).toThrow(/from 2 to 18 rows, but your basis has 1/);
    expect(() => readBasis(Array.from({ length: 19 }, (_, i) => Array.from({ length: 19 }, (_, k) => (k === i ? 1 : 0))))).toThrow(/from 2 to 18 rows, but your basis has 19/);
    expect(() => readBasis([[1, 0], [0, 1, 0]])).toThrow(/must be square: 2 rows of 2 numbers each\. The row at index 1 has 3/);
    expect(() => readBasis([[1, 0], [0, 1.5]])).toThrow(/basis\[1\]\[1\] is not a whole number/);
    expect(() => readBasis([[65_537, 0], [0, 1]])).toThrow(/basis\[0\]\[0\] is too large or too small\. oracle\.reduce takes whole numbers from -65536 to 65536/);
    expect(() => readBasis([[1, 0], [0, -65_537]])).toThrow(/basis\[1\]\[1\] is too large or too small/);
    expect(() => readKey([1, 0, 0, 0, 0, 0, 0, 0, -1025])).toThrow(/index 8 is not a whole number/);
    expect(readBasis([[65_536, 0], [0, -65_536]]).determinant).toBe(-(65_536n ** 2n));
    expect(() => readBasis([[1, 2], [2, 4]])).toThrow(/not linearly independent/);

    const game = createLatticeKeyChallenge({ key: KEY });
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info([])).rejects.toThrow(/ended/);
    const busy = createLatticeKeyChallenge({ key: KEY });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 8 calls to oracle\.info\(\)/);
    const reducer = createLatticeKeyChallenge({ key: KEY });
    for (let call = 0; call < REDUCE_LIMIT; call += 1) await reducer.oracles.reduce([[2, 0], [1, 1]]);
    await expect(reducer.oracles.reduce([[2, 0], [1, 1]])).rejects.toThrow(/at most 2 calls to oracle\.reduce/);
    // All the calls that the rules allow fit into one game.
    const full = createLatticeKeyChallenge({ key: KEY, tests: TESTS });
    for (let call = 0; call < INFO_LIMIT; call += 1) await full.oracles.info([]);
    await full.oracles.reduce([[2, 0], [1, 1]]);
    await full.oracles.reduce(fixture.basis);
    expect((await full.finish(fixture.f)).won).toBe(true);
  });

  it('records the decision and the key after the game', async () => {
    const game = createLatticeKeyChallenge({ key: KEY, tests: TESTS });
    await game.oracles.reduce(fixture.basis);
    const outcome = await game.finish(game.parseResult(fixture.first_key_row.slice(N)));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      exercise: 'lattice-key', n: 9, p: 3, q: 2048, public_key_h: fixture.h, returned_f: fixture.first_key_row.slice(N),
      reduce_calls: 1, reduced_this_games_lattice: true, f_has_inverse_mod_3: true, ciphertexts_decrypted: 3,
      secret_f: fixture.f, secret_g: fixture.g,
    });
  });

  it('with N = 9, f has an inverse mod 3 exactly when its coefficients do not add up to a multiple of 3', () => {
    for (let index = 0; index < 3 ** N; index += 1) {
      const f = Array.from({ length: N }, (_, k) => (Math.floor(index / 3 ** k) % 3) - 1);
      expect(inverseModP(Int32Array.from(f), N, P) !== null).toBe(sum(f) % P !== 0);
    }
  });

  it('the worked attack wins 30 fresh games in a row (statistics, owns no deliberate mistake)', async () => {
    let wins = 0;
    for (let trial = 0; trial < 30; trial += 1) {
      const game = createLatticeKeyChallenge();
      wins += Number((await game.finish(game.parseResult(await attack(game)))).won);
    }
    expect(wins).toBe(30);
  }, 180_000);
});
