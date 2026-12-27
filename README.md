# crypto-lab-ntru-classic

## What It Is

Browser-based educational demo of the original Hoffstein-Pipher-Silverman NTRU equations at `N = 443`, `p = 3`, `q = 2048`, and demo-selected weights `df = dg = dr = 143`. It is a raw teaching construction, not a published parameter set or a submitted/standardized NTRU PKE/KEM, and it claims no production security level.

The code uses `h = p · f⁻¹ · g (mod q)` with these fixed-weight distributions:

- N = 443
- p = 3
- q = 2048
- df = dg = dr = 143
- `f ∈ L(df, df − 1)`: 143 coefficients are +1 and 142 are −1
- `g ∈ L(dg, dg)` and `r ∈ L(dr, dr)`: 143 coefficients of each sign

The coefficient shapes come from the [original HPS paper](https://www.ntru.org/f/hps98.pdf), which defines `L_f = L(df, df − 1)`, `L_g = L(dg, dg)`, and the blinding space `L_φ = L(d, d)`. The demo itself chooses 143 for all three weights. Its `N = 443`, `p = 3`, `q = 2048` scale and the numeral 143 echo NTRU-443 in Table 1 of the official [first-round NTRUEncrypt supporting package](https://www.ntru.org/f/NTRUEncrypt.zip), but combining those values with the original equations is an educational hybrid—not the published NTRU-443 profile.

The original HPS convention defines `h_HPS = f⁻¹ · g (mod q)` and encrypts as `e = p · r · h_HPS + m`. This lab absorbs `p` into the public key, `h = p · h_HPS`, and therefore displays `e = r · h + m`. The two equations are algebraically equivalent; the lab now names the scaling convention explicitly.

The submitted scheme used `h = g/(p f + 1)`, padding, message masking, deterministic coins, and decrypt-and-verify rejection; this demo instead uses the raw equation above, a custom six-digit base-3 byte encoding with centered residue representatives, fresh random `r`, and no ciphertext validation. Its security and decryption-failure estimates therefore do not transfer.

Earlier revisions first mislabeled the profile as EESS#1 `ees443ep1`, then incorrectly moved the attribution to an earlier preprint. Neither is the source of this flat profile: `ees443ep1` is product-form, and Table 4 of the published [CT-RSA 2017 paper (author copy)](https://jmschanck.info/papers/20170110-ntruparams.pdf) gives the distinct product-form `N = 443` row `(d1, d2, d3, dg, dm) = (9, 8, 5, 148, 115)`. No security or decryption-failure estimate from either construction applies to this demo.

All polynomial arithmetic is implemented from scratch with `Int32Array` coefficients in the ring `Z[X]/(X^N - 1)`, including:

- cyclic convolution multiplication
- inversion modulo 3 via polynomial extended Euclidean algorithm
- inversion modulo 2048 via Hensel lifting from mod 2

The demo retains a key-generation retry fallback for a candidate `f` that is not invertible, although the current fixed-weight preset is unlikely to exercise it in an ordinary session. It then walks through encryption and decryption using:

`f · e ≡ p·r·g + f·m (mod q)`

In the **Challenge** at the end of the page, students write the lattice attack of Exhibit 3, Part B themselves in Python: they build the NTRU lattice of a fresh toy key (N = 9) from its public key h, reduce it with the lab's LLL and return a private key that must decrypt fresh ciphertexts.

It is built for two audiences at once. A newcomer gets a plain-language on-ramp, a message-encoding-first Exhibit 2 whose four equations unlock only when their objects exist, and an animated decryption pipeline that distinguishes centered-residue boundary distance from the unreduced integer witness. A professional gets the construction boundary stated explicitly and a computed small-instance lattice exercise: it builds a genuine tiny NTRU keypair, assembles its 2N-dimensional public lattice from `h` alone, computes a real LLL result, and reveals whether it recovers a useful private-key vector up to rotation and sign.

## When to Use It

- understand the origin of lattice public-key cryptography
- learn polynomial ring arithmetic behind post-quantum schemes
- compare original NTRU design choices with modern ML-KEM (Kyber)
- teach why short-vector problems became central in PQC
- Do NOT use this as production cryptography — it is a teaching demo; for standardized KEM deployment, use ML-KEM implementations.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ntru-classic](https://systemslibrarian.github.io/crypto-lab-ntru-classic/)**

The demo runs its raw NTRU teaching flow in the browser: observe the key-generation fallback log, encode a string as ordinary base-3 digits represented by ternary residues, then encrypt, decrypt, and corrupt a ciphertext. A collapsible walkthrough verifies `f · e ≡ p·r·g + f·m (mod q)` with live values, separately checks the unreduced witness for wraparound, and makes clear that corruption is recognized only because the page retained the original plaintext. A live Gauss–Lagrange 2D reduction, a tiny precomputed-then-revealed NTRU lattice result, a construction-aware ML-KEM-768 comparison, and a historical timeline round out the exhibits.

## What Can Go Wrong

- This raw profile can suffer decryption failure when a coefficient of `p·r·g + f·m` crosses the ±q/2 window. The demo has no derived failure bound; 100 passing trials are only a regression check.
- Key generation is probabilistic; some candidate `f` values are discarded.
- This TypeScript demo is not constant-time and can leak timing structure.
- The raw ciphertext has no authentication or standalone integrity check. The tamper exercise can report a difference only because the page retained the original plaintext.
- The hybrid profile does not carry over NTRU-443's security estimate because the construction, distributions, encoding, and validation behavior differ.
- Do not assign this code an IND-CPA or IND-CCA label without a proof for its exact construction. It intentionally omits the transforms and validation used by deployable schemes.

## Real-World Usage

- NTRU was introduced in 1996 by Jeffrey Hoffstein, Jill Pipher, and Joseph Silverman at Brown University.
- 1996–1998: invention, CRYPTO rump-session presentation, and ANTS-III publication.
- 2008–2009: [IEEE 1363.1-2008](https://standards.ieee.org/ieee/1363.1/3074/) was approved and published; IEEE now lists it as inactive-reserved.
- 2010: [ANSI X9.98-2010](https://webstore.ansi.org/standards/ascx9/ANSIX9982010) specified lattice-based polynomial public-key establishment for financial services. The store lists the 2010 record as historical; the standard was reaffirmed on 2 February 2017 as [X9.98-2010 (R2017)](https://webstore.ansi.org/standards/ascx9/ansix9982010r2017).
- 2017: Security Innovation's OnBoard Security division [placed all NTRUEncrypt patents in the public domain](https://www.globenewswire.com/news-release/2017/03/28/945815/0/en/Security-Innovation-Makes-NTRUEncrypt-Patent-Free.html) under CC0 1.0, announced 28 March 2017 and naming US 6,081,597, 6,298,137, 6,959,085, and 7,031,468. The companion pqNTRUsign patents were not included. NIST IR 8413-upd1 cites that release but misprints the year as 2007.
- 2017–2022: NTRU entered the NIST PQC process, advanced as a third-round finalist, and was not selected after round three. NIST identified key-generation performance as a significant selection factor and noted more security evidence for structured Module-LWE.
- 2024: ML-KEM (Kyber) standardized as FIPS 203. NTRU remains historically foundational and pedagogically important for understanding modern lattice cryptography.

See [NIST IR 8413-upd1](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=935591) for the selection statements and its own patent footnote, the [28 March 2017 announcement](https://www.globenewswire.com/news-release/2017/03/28/945815/0/en/Security-Innovation-Makes-NTRUEncrypt-Patent-Free.html) that report cites as its reference [113] for the dedication itself, and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) for ML-KEM.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ntru-classic
cd crypto-lab-ntru-classic
npm install
npm run dev
```

## Exhibits

A short **"What is NTRU?" intro** opens the page above Exhibit 1: public `h` looks noisy, private `f` is short, and `f` supplies the trapdoor that reverses the public scrambling operation.

1. **Build the keypair** — inspect the key-generation log and its supported retry fallback, with ring visualizations of public `h` and private `f`. The current fixed-weight preset ordinarily succeeds on its first candidate. The page gives the exact 143/142/158 coefficient profile rather than incorrectly calling `f` sparse.
2. **Encrypt and decrypt** — message-encoding first: encode a string as six ordinary positional base-3 digits per byte, storing digit 2 as residue representative −1, then encrypt, decrypt, and tamper. The four scheme equations are typeset with KaTeX but stay **locked and dimmed until their inputs appear on screen**, unlocking in sequence (`h` → `e` → congruence → recovery), each with a hover glossary for every symbol. An animated **decryption pipeline** flows the real polynomials left to right — `e → a → mod p → F_p → m'` — and a collapsible **walkthrough** distinguishes the verified modulo-`q` congruence, centered-residue boundary distance, and unreduced integer no-wrap check. Hovering any ring reveals individual coefficients.
3. **The lattice perspective** — *Part A* is a live **Gauss–Lagrange reduction** of a 2D lattice: the basis shrinks while its determinant remains invariant. *Part B* builds a genuine small NTRU key (`N=5, q=32`) and its true 10-dimensional public lattice from `h` alone. Initialization computes LLL; the named control reveals the already-computed result and tests recovery of an equivalent short private-key vector.
4. **Raw NTRU teaching profile vs ML-KEM-768** — a comparison table that distinguishes an in-memory teaching construction from a standardized byte-level KEM.
5. **Historical impact and patent story** — a timeline.
6. **Challenge** — write the lattice attack of Exhibit 3, Part B yourself in Python and measure how often it recovers a key that decrypts. See [Challenge: Recover the Private Key with LLL](#challenge-recover-the-private-key-with-lll).

## Challenge: Recover the Private Key with LLL

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-ntru-classic/#challenge) lets
students write and run Python in the page. It has one exercise, at advanced level.

Every game makes a new toy NTRU key with N = 9, p = 3 and q = 2048, using the lab's own
functions in the steps of `generateKeyPair`: f has three coefficients +1 and two −1, g has three
of each sign, and h = p·F_q·g mod q. A key whose h is itself short (every centered coefficient
below 64, about 1 key in 20) is drawn again, because then f = 1 decrypts without any lattice.

| What the program receives | What it must return |
| --- | --- |
| `oracle.info()`: n, p, q and the public key h (at most 8 calls); `oracle.reduce(basis)`: the lab's `lllReduce` (delta 0.75) on a square basis of 2 to 18 rows (at most 2 calls) | `recover(oracle) -> list[int]`: f as 9 whole numbers from −1024 to 1024, the coefficient of x^0 first |

A game is won only when both of these are true:

1. At least one `oracle.reduce` call received a basis of this game's lattice: 18 rows (u ‖ v),
   each with u = v·h mod q, and determinant ±2048^9. A basis built as in Exhibit 3, Part B is one
   of them.
2. The returned f decrypts three fresh ciphertexts e = r·h + m mod q, in the steps of the lab's
   `decrypt`. A rotation of f, −f and some other short polynomials decrypt too, so the game never
   compares with the stored f.

The first rule exists because only 990 values of f are possible here (1,260 polynomials have the
right shape, and 990 of them have an inverse modulo q), so a program can also try them all within
the time limit. The game cannot see how a program found its f. A program that reduces the lattice,
ignores the result and then tries every f wins too, and the card says so.

N is 9 and not the 5 of Exhibit 3, Part B, because at N = 5 more than one ternary polynomial in ten
decrypts every ciphertext. N = 9 also keeps the lab's LLL reliable: with N = 11, no reduced row is a
key in about 1 key of 500 to 1,000. With N = 9 = 3², f has an inverse modulo 3 exactly when its
coefficients do not add up to a multiple of 3. Real NTRU uses a prime N.

Predicted results:

| Program | Games won |
| --- | --- |
| The worked solution | every game |
| The starter, and the solution without its `oracle.reduce` call | none, with certainty |
| Reduces the lattice, then returns a random ternary f | about 1% |
| Reduces the lattice, then returns the best fixed ternary f | about 7% |

The first line was checked on all 1,581,390 pairs of f and g that the game can draw, with a C++
copy of `lllReduce` that returned the same rows as `lllReduce` on a sample of 2,429 of them. The
last two lines were measured on 6,000 and 20,000 fresh keys.

An exception, a wrong return type, too many calls or a timeout stops the run as an error and is
never counted as a win. The result is about this toy key; it says nothing about the N = 443
profile or deployed lattice schemes.

The rules of the game are in `src/challenge/lattice-key.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `ntru-classic-python-kit.zip`, which plays the same game on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## Development

```sh
npm install      # install dependencies
npm run dev      # local dev server
npm test         # Python kit tests, then Vitest unit + DOM smoke tests
npm run verify   # 12 project verification gates
npm run build    # type-check and production build
```

## Build & Verify

```sh
npm test                          # 16 Python kit tests, then 78 Vitest tests
npm run verify                    # 12 project verification gates
npm run build                     # type check and production build
npm run test:a11y                 # 24 browser tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **78 unit tests**, 12 of them for the Challenge. They reproduce a toy key, its ciphertexts and
  an LLL reduction computed with sympy and exact rational arithmetic.
- **16 tests for the Python kit**, which has its own separate Python version of the game.
- **24 browser tests**: the claims and accessibility gates, and 14 for the Challenge. They run
  real Python in the page.
- **63 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/lattice-key.json` holds the key, the ciphertexts and the decisions that the page
and the kit must both reproduce. They were computed with sympy and again with python-flint, not with this
lab's code.

Correctness is guarded by Vitest (polynomial arithmetic, fixed-weight sampling, malformed-input rejection, inversion, encode/decode, encrypt/decrypt round-trips, the decryption identity, Gauss reduction fuzzing, and the small-instance lattice bridge) plus browser behavior and axe-core WCAG 2.1 A/AA gates. CI runs unit and production-build controls on Node 22, 24, and 26, isolates Pages authority from jobs that execute repository code, and publishes only the exact bundle retained by the successful browser job.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original NTRU construction.** Jeffrey Hoffstein, Jill Pipher, Joseph H. Silverman. NTRU: A ring-based public key cryptosystem. Algorithmic Number Theory (ANTS III), 1998, pp. 267-288. [doi:10.1007/BFb0054868](https://doi.org/10.1007/BFb0054868). The Hoffstein–Pipher–Silverman construction paper. The lab separately identifies its teaching parameters.
- **Lattice attack on NTRU keys.** Don Coppersmith, Adi Shamir. Lattice attacks on NTRU. Advances in Cryptology (EUROCRYPT 1997), 1997, pp. 52-61. [doi:10.1007/3-540-69053-0_5](https://doi.org/10.1007/3-540-69053-0_5). Lattice attacks on NTRU by lattice reduction: the kind of attack that Exhibit 3, Part B runs on a small key, reducing the lattice built from the public key h until a short key vector appears, and that the Challenge asks students to write.
- **Original LLL reduction paper.** Arjen K. Lenstra, Hendrik W. Lenstra Jr., László Lovász. Factoring polynomials with rational coefficients. Mathematische Annalen 261(4), 1982, pp. 515-534. [doi:10.1007/BF01457454](https://doi.org/10.1007/BF01457454). The paper that introduced the LLL lattice basis reduction algorithm, as its tool for factoring polynomials with rational coefficients; the lab's lllReduce (delta 0.75), used in Exhibit 3, Part B and by the Challenge's oracle.reduce, is this algorithm.
- **Hybrid lattice and meet-in-the-middle attack.** Nick Howgrave-Graham. A hybrid lattice-reduction and meet-in-the-middle attack against NTRU. Advances in Cryptology (CRYPTO 2007), 2007, pp. 150-169. [doi:10.1007/978-3-540-74143-5_9](https://doi.org/10.1007/978-3-540-74143-5_9). Combines lattice reduction with a meet-in-the-middle search in one attack on NTRU: the step from the plain LLL reduction that breaks the lab's toy keys to attacks that NTRU parameter choices must withstand.
- **Decryption failures and NTRU security.** Nick Howgrave-Graham, Phong Q. Nguyen, David Pointcheval, John Proos, Joseph H. Silverman, Ari Singer, William Whyte. The impact of decryption failures on the security of NTRU encryption. Advances in Cryptology (CRYPTO 2003), 2003, pp. 226-246. [doi:10.1007/978-3-540-45146-4_14](https://doi.org/10.1007/978-3-540-45146-4_14). Studies how decryption failures, the ±q/2 wraparound that Exhibit 2's walkthrough checks for, affect NTRU's security and can lead to private key recovery, which is why a failure rate with no derived bound, as in this lab, is a security question and not only a reliability one.
- **Chosen-ciphertext attack on NTRU.** Éliane Jaulmes, Antoine Joux. A chosen-ciphertext attack against NTRU. Advances in Cryptology (CRYPTO 2000), 2000, pp. 20-35. [doi:10.1007/3-540-44598-6_2](https://doi.org/10.1007/3-540-44598-6_2). An attack on NTRU that uses the decryptions of ciphertexts the attacker chooses; the lab's raw construction decrypts any ciphertext without validation and claims no IND-CCA security.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [LLL Break](https://systemslibrarian.github.io/crypto-lab-lll-break/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)
- [Frodo Vault](https://systemslibrarian.github.io/crypto-lab-frodo-vault/)
- [PQ Families](https://systemslibrarian.github.io/crypto-lab-pq-families/)

<!-- END GENERATED RELATED DEMOS -->
