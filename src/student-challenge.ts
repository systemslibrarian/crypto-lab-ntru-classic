import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import latticeKeySolution from '../python/solutions/lattice_key.py?raw';
import latticeKeyStarter from '../python/starters/lattice_key.py?raw';
import {
  INFO_LIMIT,
  MAX_COEFFICIENT,
  MAX_ENTRY,
  MAX_ROWS,
  N,
  P,
  Q,
  REDUCE_LIMIT,
  TEST_MESSAGES,
  createLatticeKeyChallenge,
} from './challenge/lattice-key';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const API =
  `def recover(oracle) -> list[int]. oracle.info() returns a dictionary with "n" (${N}), "p" (${P}), "q" (${Q}) and "h", the public key as ${N} numbers from 0 to ${Q - 1}. oracle.reduce(basis) takes a square list of 2 to ${MAX_ROWS} rows of whole numbers and returns the rows that this lab's LLL makes from them. Return f as a list of ${N} whole numbers, the coefficient of x^0 first.`;

export const latticeKey: StudentExercise<number[]> = {
  id: 'lattice-key',
  label: 'Recover a private key from h with LLL',
  description:
    `A toy NTRU key with N = ${N} hides the short private key f inside the public key h. Build its lattice from h, as in Exhibit 3, Part B, reduce the basis, and read a key out of a short row.`,
  inputHint:
    `Return f as a list of ${N} whole numbers from -${MAX_COEFFICIENT} to ${MAX_COEFFICIENT}, the coefficient of x^0 first, for example [1, 0, -1, 0, 1, 1, 0, -1, 0].`,
  apiHint: API,
  metric: {
    kind: 'recovery',
    explanation:
      `Success is the share of fresh games you won. A game counts as won only when one of your oracle.reduce calls received a basis of that game's lattice and your f decrypts ${TEST_MESSAGES} fresh ciphertexts. The result is about these toy keys with N = ${N}. It says nothing about the page's N = 443 profile or about deployed lattice schemes.`,
  },
  card: {
    construction:
      `A polynomial here has ${N} coefficients, and every product is taken modulo x^${N} - 1. The private key f has three coefficients +1, two coefficients -1 and four 0. The secret g has three coefficients +1 and three -1. The public key is h = p·F_q·g mod q, with p = ${P}, q = ${Q} and F_q the inverse of f modulo q. A message m has ${N} coefficients from -1, 0 and 1. Its ciphertext is e = r·h + m mod q, where r is random, with three coefficients +1 and three -1.`,
    game:
      `A row (u ‖ v) is the ${N} coefficients of u, then the ${N} coefficients of v. The lattice of this game holds every row with u = v·h mod q. Because f·h = p·g mod q, the short row (p·g ‖ f) is in it. The basis is built as in Exhibit 3, Part B, but here it has ${MAX_ROWS} rows. For i from 0 to ${N - 1}, row i has q in place i and 0 everywhere else, and row ${N} + i has the coefficients of x^i·h, then a 1 in place ${N} + i. Places count from 0. Reduce this basis with oracle.reduce and return f from a short row. The game then decrypts ${TEST_MESSAGES} fresh ciphertexts with your f.`,
    budget:
      `Reading h is free, up to ${INFO_LIMIT} times. You may call oracle.reduce at most ${REDUCE_LIMIT} times per game, with numbers from -${MAX_ENTRY} to ${MAX_ENTRY}. You get one answer per game.`,
    predict:
      'The length of a row is the square root of the sum of its numbers squared. The row (p·g ‖ f) has length about 8. Most rows you start with are longer than 2,000. Before you run anything, decide how often LLL will give you a row that decrypts: never, sometimes or almost always.',
    notes: [
      `Decryption multiplies by the inverse of f modulo ${P}. With N = ${N}, f has one exactly when its coefficients do not add up to a multiple of ${P}. The shortest reduced row is usually (0, …, 0 ‖ 1, …, 1), which has none.`,
      `A rotation of f decrypts too: x^i·f is f with every coefficient moved i places, and those that pass the end start again at place 0. So do -f and some other short polynomials. The game therefore does not compare your answer with its own f.`,
      'Only 990 values of f are possible here, so a program could also try them all. The game cannot see how you found your f. It counts a key only when oracle.reduce also received a basis of this game\'s lattice, because the exercise is the lattice attack. With the N = 443 of this page, no program could try every f. Real NTRU uses a prime N, much larger than 9.',
    ],
    links: [
      {
        href: 'https://doi.org/10.1007/BFb0054868',
        label: 'Hoffstein, Pipher and Silverman (1998), NTRU: A ring-based public key cryptosystem: the construction that this lab follows',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: latticeKeyStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: latticeKeySolution,
    title: 'Build the basis from h, reduce it and keep the first short row with an inverse',
    prediction:
      'Every game is won. This game can draw 1,581,390 different pairs of f and g. We ran these steps on every pair, with a copy of this lab\'s LLL that gives the same rows. Each time, the first short row with an inverse decrypts every message.',
    explanation:
      `Add up row ${N} + i times the coefficient f_i, for every i, and subtract the right multiples of the first ${N} rows. The result is (p·g ‖ f), because f·h = p·g mod q. So this row is in the lattice. Its numbers are only -3, 0, 3 and -1, 0, 1, while most rows of the basis you build are longer than 2,000. LLL rewrites the basis so that its rows become short, and it never leaves the lattice, so short rows of the form (p·g′ ‖ f′) appear. Here f′ is a rotation of f, its negative, or f times another small polynomial, and g′ is g changed in the same way. A row whose f′ has an inverse modulo ${P} decrypts: f′·e mod q equals p·r·g′ + f′·m, whose numbers stay far inside the window from -1023 to 1024, and the inverse of f′ modulo ${P} then removes f′. The row (0, …, 0 ‖ 1, …, 1) is usually shorter still, but its f has no inverse, so the program skips it. The program never receives f, g or F_q: h alone is enough. The page's own profile has N = 443, so its lattice has 886 dimensions. This game does not test that lattice, and the page makes no claim about how hard it is.`,
  },
  createGame: () => createLatticeKeyChallenge(),
};

const RETURN_TYPE =
  `In this lab, <code>recover(oracle)</code> returns f as a list of ${N} whole numbers, for example <code>return [1, 0, -1, 0, 1, 1, 0, -1, 0]</code>. <code>oracle.reduce(basis)</code> returns a list of rows.`;

export function mountNtruChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [latticeKey],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'From the public key h alone, recover a private key that decrypts, with the lattice of Exhibit 3, Part B and LLL.',
    intro:
      'In Exhibit 3, Part B the page reduced a small NTRU lattice for you with LLL, a method that replaces the rows of a basis by shorter rows of the same lattice. Now you write the attack yourself in Python and measure how often it works. Your program gets only the public key h of a fresh toy key. It builds the lattice basis, asks this lab\'s LLL to reduce it, and returns a private key that it reads out of a short row.',
    rules:
      `Every game makes a new toy key with N = ${N}, p = ${P} and q = ${Q}. You win a game when both of these are true: one of your oracle.reduce calls received a basis of this game's lattice, and your f decrypts ${TEST_MESSAGES} fresh ciphertexts. An exception, a wrong return type, too many calls or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key. Your Python runs inside this page, in a separate worker. oracle.reduce runs in the page and takes a fraction of a second. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls your program made and what came back. The rows of a basis are written one after another, and a long list is cut: … stands for the numbers left out. To see every number, print the rows in your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter without changing it. Read why the game is lost.',
        'On paper, multiply row 9 + i by the coefficient f_i, for every i from 0 to 8, and add up the results. Show that the sum is (f·h ‖ f). Explain how the first 9 rows turn f·h into p·g.',
        'Write the program. Compare your measured success with your prediction.',
        'Return the right half of the shortest reduced row instead. Explain the message you get.',
        'Remove the call to oracle.reduce and read the rows of the basis you built. Explain why their right halves do not decrypt.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to steps 2, 4 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'ntru-classic-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ntru-classic-challenge.json',
    onMount: (mounted) => {
      // The shared quick reference says that recover() returns bytes. In this lab it returns a list of numbers.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('recover returns bytes')) item.innerHTML = RETURN_TYPE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // The printed text and the section around it share one name. Give the inner box its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
