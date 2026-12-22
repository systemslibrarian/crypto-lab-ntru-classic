/**
 * Challenge game: recover an NTRU private key from the public key h alone, with the lattice
 * of Exhibit 3, Part B and this lab's LLL.
 *
 * Every game makes a fresh toy key with the lab's own functions: randomTernary, inverseModP,
 * inverseModQ and multiply, in the same steps as generateKeyPair (h = p * F_q * g mod q). The
 * student's program receives only h and the parameters. It may hand a basis to oracle.reduce,
 * which runs the lab's lllReduce, the engine of Exhibit 3, Part B. The answer f is judged by decryption:
 * the game encrypts fresh messages with the steps of the lab's encrypt (e = r * h + m mod q) and
 * decrypts them with f in the steps of the lab's decrypt. generateKeyPair, encrypt and decrypt
 * themselves are fixed to N = 443, so this file calls the functions they call.
 *
 * Why the lattice is part of the win: only 990 values of f are possible (1,260 polynomials have the
 * right shape, and 990 of them have an inverse modulo q), so trying them all fits in the time limit.
 * The game cannot see how a program found its f. It counts a game only when oracle.reduce also
 * received a basis of this game's lattice, and the card says so.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { inverseModP, inverseModQ } from '../inverse';
import { lllReduce } from '../ntru-lattice';
import { add, centerReduce, modPos, multiply, randomIntExclusive, randomTernary, reduceMod } from '../polynomial';

/** N: the number of coefficients. The lattice has 2N = 18 dimensions. */
export const N = 9;
/** The small modulus, as on the rest of the page. */
export const P = 3;
/** The large modulus, the same q = 2048 as the page's N = 443 profile. */
export const Q = 2048;
/** f has DF coefficients +1 and DF - 1 coefficients -1; g and r have DG and DR of each sign. */
export const DF = 3;
export const DG = 3;
export const DR = 3;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** At most two calls to `oracle.reduce` in one game. */
export const REDUCE_LIMIT = 2;
/** The largest basis `oracle.reduce` takes: the lattice of this game has 2N rows. */
export const MAX_ROWS = 2 * N;
/** The largest size of one number in a basis. */
export const MAX_ENTRY = 65_536;
/** The largest size of one coefficient of the returned f. */
export const MAX_COEFFICIENT = Q / 2;
/** How many fresh ciphertexts the returned f must decrypt. */
export const TEST_MESSAGES = 3;
/** A key is drawn again when every centered coefficient of h is smaller than this. */
export const SHORT_PUBLIC_KEY = 64;

/** One toy NTRU key. h is public; f and g stay inside the game. */
export interface LatticeKey {
  readonly f: readonly number[];
  readonly g: readonly number[];
  readonly h: readonly number[];
}

/** One test encryption of the judge: a message m and its blinding polynomial r. */
export interface TestMessage {
  readonly m: readonly number[];
  readonly r: readonly number[];
}

const poly = (values: readonly number[]): Int32Array => Int32Array.from(values);
const plain = (values: Int32Array): number[] => Array.from(values, (value) => value + 0);

/**
 * True when h is itself short: every coefficient, centered between -1023 and 1024, is smaller
 * than 64 in size. That happens when g is f times a short polynomial k, so that h = 3k. Then
 * f = 1 decrypts without any lattice, and the game draws the key again.
 */
export function publicKeyIsShort(h: readonly number[]): boolean {
  return plain(centerReduce(poly(h), Q)).every((value) => Math.abs(value) < SHORT_PUBLIC_KEY);
}

/**
 * h = p * F_q * g mod q, in the steps of the lab's generateKeyPair, or null when f has no inverse
 * modulo p or modulo q (generateKeyPair then draws f again).
 */
export function publicKey(f: readonly number[], g: readonly number[]): number[] | null {
  if (inverseModP(poly(f), N, P) === null) return null;
  const Fq = inverseModQ(poly(f), N, Q);
  if (Fq === null) return null;
  return Array.from(multiply(Fq, poly(g), Q), (value) => modPos(value * P, Q));
}

/** A fresh key with f in L(3, 2) and g in L(3, 3), drawn again until h exists and is not short. */
export function generateLatticeKey(): LatticeKey {
  while (true) {
    const f = plain(randomTernary(N, DF, DF - 1));
    const g = plain(randomTernary(N, DG, DG));
    const h = publicKey(f, g);
    if (h === null || publicKeyIsShort(h)) continue;
    return { f, g, h };
  }
}

/** A fresh message with coefficients -1, 0 and 1, and a fresh blinding polynomial r in L(3, 3). */
export function drawTestMessage(): TestMessage {
  return {
    m: Array.from({ length: N }, () => randomIntExclusive(P) - 1),
    r: plain(randomTernary(N, DR, DR)),
  };
}

/** The steps of the lab's encrypt: e = r * h + m mod q. */
export function encryptTest(h: readonly number[], test: TestMessage): number[] {
  return plain(add(multiply(poly(test.r), poly(h), Q), reduceMod(poly(test.m), Q), Q));
}

/**
 * The steps of the lab's decrypt, with any f: a = f * e mod q, centered; then F_p * (a mod p) mod p,
 * written with -1, 0 and 1. Null when f has no inverse modulo p.
 */
export function decryptWith(f: readonly number[], e: readonly number[]): number[] | null {
  const Fp = inverseModP(poly(f), N, P);
  if (Fp === null) return null;
  const a = centerReduce(multiply(poly(f), poly(e), Q), Q);
  return plain(centerReduce(multiply(Fp, reduceMod(a, P), P), P));
}

/** v * h mod q, the product in Z[x]/(x^N - 1). */
function timesH(v: readonly number[], h: readonly number[]): number[] {
  const out: number[] = [];
  for (let k = 0; k < N; k += 1) {
    let sum = 0;
    for (let i = 0; i < N; i += 1) sum += v[i]! * h[modPos(k - i, N)]!;
    out.push(modPos(sum, Q));
  }
  return out;
}

/** Exact determinant of a square integer matrix (fraction-free elimination). */
export function determinant(rows: readonly (readonly number[])[]): bigint {
  const work = rows.map((row) => row.map((value) => BigInt(value)));
  const n = work.length;
  let sign = 1n;
  let previous = 1n;
  for (let k = 0; k < n - 1; k += 1) {
    const pivot = work.findIndex((row, index) => index >= k && row[k] !== 0n);
    if (pivot < 0) return 0n;
    if (pivot !== k) {
      [work[k], work[pivot]] = [work[pivot]!, work[k]!];
      sign = -sign;
    }
    for (let i = k + 1; i < n; i += 1) {
      for (let j = k + 1; j < n; j += 1) {
        work[i]![j] = (work[i]![j]! * work[k]![k]! - work[i]![k]! * work[k]![j]!) / previous;
      }
    }
    previous = work[k]![k]!;
  }
  return sign * work[n - 1]![n - 1]!;
}

/** The determinant of this game's lattice: q^N. */
export const LATTICE_DETERMINANT = BigInt(Q) ** BigInt(N);

/** Why a basis is not a basis of this game's lattice, or null when it is one. */
export type LatticeProblem =
  | { readonly kind: 'size'; readonly rows: number }
  | { readonly kind: 'row'; readonly row: number; readonly coefficient: number }
  | { readonly kind: 'span'; readonly multiple: bigint };

/** One call of oracle.reduce: the basis it received and its exact determinant. */
export interface Reduction {
  readonly basis: readonly (readonly number[])[];
  readonly determinant: bigint;
}

/**
 * Is this a basis of L(h) = {(u || v) : u = v * h mod q}? It is when it has 2N rows, every row is
 * in L(h), and the determinant is +-q^N, the determinant of L(h) itself.
 */
export function latticeProblem(reduction: Reduction, h: readonly number[]): LatticeProblem | null {
  const { basis } = reduction;
  if (basis.length !== MAX_ROWS) return { kind: 'size', rows: basis.length };
  for (const [row, values] of basis.entries()) {
    const u = values.slice(0, N);
    const vh = timesH(values.slice(N), h);
    const coefficient = u.findIndex((value, index) => modPos(value, Q) !== vh[index]);
    if (coefficient >= 0) return { kind: 'row', row, coefficient };
  }
  const size = reduction.determinant < 0n ? -reduction.determinant : reduction.determinant;
  if (size !== LATTICE_DETERMINANT) return { kind: 'span', multiple: size / LATTICE_DETERMINANT };
  return null;
}

/** How a winning f relates to the f of the game: the same, a rotation of f or -f, or another key. */
export type Relation =
  | { readonly kind: 'same' }
  | { readonly kind: 'rotated'; readonly places: number; readonly negated: boolean }
  | { readonly kind: 'other' };

export function relationTo(f: readonly number[], secret: readonly number[]): Relation {
  for (const negated of [false, true]) {
    for (let places = 0; places < N; places += 1) {
      const sign = negated ? -1 : 1;
      if (f.every((value, index) => value === sign * secret[modPos(index - places, N)]!)) {
        return places === 0 && !negated ? { kind: 'same' } : { kind: 'rotated', places, negated };
      }
    }
  }
  return { kind: 'other' };
}

export interface KeyEvaluation {
  /** Win condition 1: some call of oracle.reduce received a basis of this game's lattice. */
  readonly reduced: boolean;
  /** f has an inverse modulo 3, so that decryption can use it. */
  readonly invertible: boolean;
  /** How many of the fresh ciphertexts f turned back into their messages. */
  readonly decrypted: number;
  /** Win condition 2: f decrypted every fresh ciphertext. */
  readonly decrypts: boolean;
  readonly won: boolean;
  /** The first ciphertext that came back wrong (counting from 1) and how many coefficients differ. */
  readonly firstWrong: { readonly ciphertext: number; readonly differences: number } | null;
  readonly relation: Relation;
}

/** Judge one answer and state each win condition separately. */
export function evaluateKey(
  f: readonly number[],
  key: LatticeKey,
  reductions: readonly Reduction[],
  tests: readonly TestMessage[],
): KeyEvaluation {
  const reduced = reductions.some((reduction) => latticeProblem(reduction, key.h) === null);
  const invertible = inverseModP(poly(f), N, P) !== null;
  let decrypted = 0;
  let firstWrong: KeyEvaluation['firstWrong'] = null;
  for (const [index, test] of tests.entries()) {
    const back = decryptWith(f, encryptTest(key.h, test));
    const differences = back === null ? N : test.m.filter((value, k) => modPos(value - back[k]!, P) !== 0).length;
    if (differences === 0) decrypted += 1;
    else if (firstWrong === null) firstWrong = { ciphertext: index + 1, differences };
  }
  const decrypts = invertible && tests.length > 0 && decrypted === tests.length;
  return {
    reduced,
    invertible,
    decrypted,
    decrypts,
    won: reduced && decrypts,
    firstWrong,
    relation: relationTo(f, key.f),
  };
}

function describeProblem(problem: LatticeProblem): string {
  if (problem.kind === 'size') {
    return `Your first basis has ${problem.rows} rows, but this game's lattice has ${MAX_ROWS} dimensions, so a basis of it has ${MAX_ROWS} rows of ${MAX_ROWS} numbers each.`;
  }
  if (problem.kind === 'row') {
    return `In your first basis, the row at index ${problem.row} is not in this game's lattice. A row (u ‖ v) is in it when u = v·h mod ${Q}, with v·h multiplied as polynomials. In this row, the number at index ${problem.coefficient} does not match.`;
  }
  return `Every row of your first basis is in this game's lattice, but together they reach only a part of it. Without its sign, the determinant of your basis is ${problem.multiple} times ${Q}^${N}. For a basis of the whole lattice it is ${Q}^${N}.`;
}

const inPlaces = (places: number): string => (places === 1 ? '1 place' : `${places} places`);

function describeRelation(relation: Relation): string {
  if (relation.kind === 'same') return 'It is the f that this game made.';
  if (relation.kind === 'other') return 'It is not the f that this game made, but another short polynomial that decrypts just as well.';
  if (!relation.negated) return `It is the f that this game made, rotated by ${inPlaces(relation.places)}: x^${relation.places}·f.`;
  if (relation.places === 0) return 'It is -f, the f that this game made with every sign changed.';
  return `It is -x^${relation.places}·f: the f that this game made, rotated by ${inPlaces(relation.places)} and with every sign changed.`;
}

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainKey(
  result: KeyEvaluation,
  f: readonly number[],
  reductions: readonly Reduction[],
  h: readonly number[],
): { readonly title: string; readonly detail: string } {
  if (!result.reduced) {
    return {
      title: "This game's lattice was never reduced",
      detail: reductions.length === 0
        ? `Your program did not call oracle.reduce. Build a basis of this game's lattice from h (${MAX_ROWS} rows of ${MAX_ROWS} numbers) and reduce it. A key counts only when oracle.reduce also received a basis of this game's lattice, because this game measures the lattice attack.`
        : `No call to oracle.reduce used a basis of this game's lattice. ${describeProblem(latticeProblem(reductions[0]!, h)!)}`,
    };
  }
  if (!result.invertible) {
    const sum = f.reduce((total, value) => total + value, 0);
    const allSame = f[0] !== 0 && f.every((value) => value === f[0]);
    return {
      title: 'This f cannot decrypt',
      detail: `Decryption multiplies by the inverse of f modulo ${P}, and your f has none: its coefficients add up to ${sum}, a multiple of ${P}. With N = ${N}, f has no inverse exactly when this happens.${allSame ? ' The row (0, …, 0 ‖ 1, …, 1) is in the lattice of every game, because the coefficients of g add up to 0. It is short, but it is not a key.' : ''}`,
    };
  }
  if (!result.decrypts) {
    const wrong = result.firstWrong!;
    return {
      title: 'This f does not decrypt',
      detail: `Ciphertext ${wrong.ciphertext} of ${TEST_MESSAGES} came back as a different message: ${wrong.differences} of its ${N} coefficients are wrong. A key must give back every message exactly.`,
    };
  }
  return {
    title: 'Private key recovered from h alone',
    detail: `Your f decrypted all ${TEST_MESSAGES} fresh ciphertexts. ${describeRelation(result.relation)}`,
  };
}

const SHAPE = `f as a list of ${N} whole numbers, the coefficient of x^0 first, for example [1, 0, -1, 0, 1, 1, 0, -1, 0]`;

/** Check the shape of the answer. A wrong shape ends the game as an error, never as a loss. */
export function readKey(raw: unknown): number[] {
  if (typeof raw === 'string') throw new Error(`recover(oracle) must return ${SHAPE}, not text.`);
  if (!Array.isArray(raw)) throw new Error(`recover(oracle) must return ${SHAPE}.`);
  if (raw.length !== N) throw new Error(`recover(oracle) must return ${SHAPE}. Your list has ${raw.length} items.`);
  const wrong = raw.findIndex((value) => typeof value !== 'number' || !Number.isInteger(value) || Math.abs(value) > MAX_COEFFICIENT);
  if (wrong >= 0) {
    throw new Error(`recover(oracle) must return ${SHAPE}. The item at index ${wrong} is not a whole number from -${MAX_COEFFICIENT} to ${MAX_COEFFICIENT}.`);
  }
  return raw.map((value: number) => value + 0);
}

const BASIS_EXAMPLE = 'for example [[2048, 0], [1234, 1]]';

/** Check a basis for oracle.reduce. Every refusal ends the game as an error. */
export function readBasis(raw: unknown): Reduction {
  if (!Array.isArray(raw) || !raw.every((row) => Array.isArray(row))) {
    throw new Error(`oracle.reduce(basis) needs a basis: a list of rows, each a list of whole numbers, ${BASIS_EXAMPLE}.`);
  }
  const rows = raw as unknown[][];
  if (rows.length < 2 || rows.length > MAX_ROWS) {
    throw new Error(`oracle.reduce takes from 2 to ${MAX_ROWS} rows, but your basis has ${rows.length}.`);
  }
  for (const [r, row] of rows.entries()) {
    if (row.length !== rows.length) {
      throw new Error(`The basis must be square: ${rows.length} rows of ${rows.length} numbers each. The row at index ${r} has ${row.length}.`);
    }
    for (const [c, value] of row.entries()) {
      if (typeof value !== 'number' || !Number.isInteger(value)) {
        throw new Error(`basis[${r}][${c}] is not a whole number.`);
      }
      if (Math.abs(value) > MAX_ENTRY) {
        throw new Error(`basis[${r}][${c}] is too large or too small. oracle.reduce takes whole numbers from -${MAX_ENTRY} to ${MAX_ENTRY}.`);
      }
    }
  }
  const basis = rows.map((row) => (row as number[]).map((value) => value + 0));
  const size = determinant(basis);
  if (size === 0n) {
    throw new Error('oracle.reduce: the rows of your basis are not linearly independent. One row is a sum of multiples of the others, so they do not form a basis.');
  }
  return { basis, determinant: size };
}

/** oracle.reduce: the lab's own LLL with its default constant 0.75, as in Exhibit 3, Part B. */
export function reduceBasis(basis: readonly (readonly number[])[]): number[][] {
  return lllReduce(basis.map((row) => row.slice())).map((row) => row.map((value) => value + 0));
}

export interface LatticeKeyOptions {
  /** A fixed key for tests. Real games always draw a new one. */
  readonly key?: LatticeKey;
  /** Fixed test messages for tests. Real games draw them when the answer arrives. */
  readonly tests?: readonly TestMessage[];
}

/** `oracle.info()` arrives as an empty list. */
const isEmpty = (argument: unknown): boolean => Array.isArray(argument) && argument.length === 0;

/** One fresh game for the browser Challenge. */
export function createLatticeKeyChallenge(options: LatticeKeyOptions = {}): StudentGame<number[]> {
  const key = options.key ?? generateLatticeKey();
  const info: WireValue = { n: N, p: P, q: Q, h: [...key.h] };
  const reductions: Reduction[] = [];
  let infoCalls = 0;
  let reduceCalls = 0;
  return createBudgetedGame<number[]>({
    budget: 0,
    // Each method keeps its own limit below. The failing call is at most call number 11.
    publicLimit: INFO_LIMIT + REDUCE_LIMIT + 1,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          infoCalls += 1;
          if (infoCalls > INFO_LIMIT) throw new Error(`This game allows at most ${INFO_LIMIT} calls to oracle.info().`);
          if (!isEmpty(argument)) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      reduce: {
        counted: false,
        run(argument: unknown): WireValue {
          reduceCalls += 1;
          if (reduceCalls > REDUCE_LIMIT) throw new Error(`This game allows at most ${REDUCE_LIMIT} calls to oracle.reduce.`);
          const reduction = readBasis(argument);
          const reduced = reduceBasis(reduction.basis);
          reductions.push(reduction);
          return reduced;
        },
      },
    },
    parseResult: readKey,
    judge(f: number[]): KitJudgement {
      const tests = options.tests ?? Array.from({ length: TEST_MESSAGES }, drawTestMessage);
      const result = evaluateKey(f, key, reductions, tests);
      return {
        won: result.won,
        ...explainKey(result, f, reductions, key.h),
        record: {
          exercise: 'lattice-key',
          n: N,
          p: P,
          q: Q,
          public_key_h: [...key.h],
          returned_f: [...f],
          reduce_calls: reductions.length,
          reduced_this_games_lattice: result.reduced,
          f_has_inverse_mod_3: result.invertible,
          ciphertexts_decrypted: result.decrypted,
          secret_f: [...key.f],
          secret_g: [...key.g],
        },
      };
    },
  });
}
