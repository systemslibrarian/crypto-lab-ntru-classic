import './style.css';
import 'katex/dist/katex.min.css';
import katex from 'katex';
import { NTRU_PARAMS, modPos, type Polynomial } from './polynomial';
import { mountNtruChallenge } from './student-challenge';
import {
  decodeMessage,
  decrypt,
  diagnoseDecryption,
  encodeMessage,
  encrypt,
  explainDecryption,
  generateKeyPair,
  type NTRUKeyPair,
} from './ntru';
import {
  type ReductionStep,
  type Vec2,
  gaussReduce,
  norm,
  randomBadBasis,
} from './lattice';
import {
  type LatticeBridge,
  buildLatticeBridge,
} from './ntru-lattice';

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) {
  throw new Error('Missing #app root');
}

/** Render a LaTeX string to an HTML string (inline mode), never throwing. */
function tex(latex: string, displayMode = false): string {
  return katex.renderToString(latex, { throwOnError: false, displayMode });
}

/** Typeset every [data-tex] (inline) and [data-tex-display] (block) element. */
function renderMathIn(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>('[data-tex]').forEach((el) => {
    el.innerHTML = tex(el.dataset.tex ?? '');
  });
  root.querySelectorAll<HTMLElement>('[data-tex-display]').forEach((el) => {
    el.innerHTML = tex(el.dataset.texDisplay ?? '', true);
  });
}

app.innerHTML = `
  <a class="skip-link" href="#exhibit1">Skip to exhibits</a>
  <main class="lab">
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">NTRU</h1>
        <p class="cl-hero-sub">1996 · lattice public-key · ring Z[X]/(Xᴺ−1)</p>
        <p class="cl-hero-desc">Generate a real keypair, then encrypt with e = r·h + m and watch decryption exploit the f·e ≡ p·r·g + f·m identity to peel the message back out of the noisy polynomial ring.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Quantum computers already exist. Even a fault-tolerant machine can be too small or slow for Q-Day, when a quantum computer could break a system like RSA at real key sizes. No efficient quantum algorithm is known for the lattice problems used by NTRU; this 1996 design helped establish lattice cryptography as a post-quantum direction.</p>
      </aside>
    </header>
    <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>
    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        <li><a class="exhibit-strip-item" href="#exhibit1"><span class="exhibit-strip-num" aria-hidden="true">01</span> Build the Keypair</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit2"><span class="exhibit-strip-num" aria-hidden="true">02</span> Encrypt and Decrypt</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit3"><span class="exhibit-strip-num" aria-hidden="true">03</span> The Lattice Perspective</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit4"><span class="exhibit-strip-num" aria-hidden="true">04</span> Raw NTRU teaching profile vs ML-KEM-768</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit5"><span class="exhibit-strip-num" aria-hidden="true">05</span> Historical Impact and Patent Story</a></li>
        <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">06</span> Challenge</a></li>
      </ol>
    </nav>

    <section class="card intro-card" id="intro" aria-labelledby="intro-h">
      <h2 id="intro-h">What is NTRU? Start here.</h2>
      <p class="intro-lede">The public key <b>h</b> looks like random noise. The private key <b>f</b> is a secret <em>short</em> pattern. The public algorithm scrambles a message with <b>h</b>; possession of <b>f</b> supplies the trapdoor that cleanly reverses the operation.</p>
      <p>That one sentence is the whole idea. Everything below earns the algebra behind it, one step at a time:</p>
      <ol class="intro-map">
        <li><b>Exhibit 1</b> builds the keypair — you will meet the short secret <b>f</b> and the noisy public <b>h</b>, and see why they look so different.</li>
        <li><b>Exhibit 2</b> encrypts and decrypts, revealing each equation only once the things it talks about are on screen.</li>
        <li><b>Exhibit 3</b> shows one central attack route: finding an equivalent useful short vector in the public NTRU lattice — demonstrated on a fully worked small key.</li>
      </ol>
      <p class="intro-note">Why "short" and "noise"? A lattice is an infinite grid of points. NTRU embeds <b>f</b> and <b>g</b> as a <em>short</em> vector on that grid; multiplying and inverting them modulo <b>q</b> to form <b>h</b> hides that relation inside a public polynomial. Security depends on the full construction and parameters resisting known attacks; this demo illustrates the geometry but does not establish a security level.</p>
    </section>

    <section class="card" id="exhibit1">
      <h2>Exhibit 1: Build the Keypair</h2>
      <p><b>Goal:</b> produce two polynomials — a secret short <b>f</b> and a public noisy <b>h</b>. Key generation includes a retry fallback because <b>f</b> must be invertible mod 3 and mod 2048 (it needs an inverse for both decryption and for building <b>h</b>). The current fixed-weight preset is unlikely to discard a candidate in an ordinary session, so the log usually completes on its first attempt.</p>
      <div class="controls">
        <button id="generate-keypair" type="button" aria-controls="keygen-log ring-public ring-private">Generate Keypair</button>
        <span id="keygen-summary" class="status neutral" role="status" aria-live="polite">No keypair generated yet.</span>
      </div>
      <pre id="keygen-log" class="log" role="region" aria-label="Key generation attempt log" tabindex="0" aria-live="polite"></pre>
      <div class="ring-grid">
        <figure>
          <figcaption>Public key h — noisy (gold = coefficient size mod q)</figcaption>
          <canvas id="ring-public" width="330" height="330" role="img" aria-label="Public key ring visualization"></canvas>
        </figure>
        <figure>
          <figcaption>Private key f — small coefficients (blue/pink = ±1, censored)</figcaption>
          <canvas id="ring-private" width="330" height="330" role="img" aria-label="Private key ring visualization"></canvas>
        </figure>
      </div>
      <p class="ring-legend" aria-hidden="true">
        <span class="swatch" style="background:#00d4ff"></span> +1
        <span class="swatch" style="background:#ff00aa"></span> −1
        <span class="swatch" style="background:#3e414b"></span> 0
        <span class="swatch" style="background:linear-gradient(90deg,#caa000,#fff0a8)"></span> mod-q magnitude (gold)
      </p>
      <p id="inspect-1" class="ring-inspect" role="status" aria-live="polite">Hover or move over a ring to inspect individual coefficients.</p>
      <p class="ring-story"><b>Read the two rings side by side.</b> The private <b>f</b> is <em>short</em> because every coefficient is only −1, 0, or +1; for this profile it has 143 +1s, 142 −1s, and 158 zeros, so calling it sparse would be misleading. The public <b>h = p·F<sub>q</sub>·g</b> is produced by polynomial inversion and multiplication modulo <b>q = 2048</b>, leaving residues throughout the mod-q range. Inspecting one public coefficient does not reveal a private coefficient directly; the attack problem concerns the relation across the whole polynomial.</p>
      <p class="assistive"><b>Scaling convention:</b> the original HPS paper defines <b>h<sub>HPS</sub> = F<sub>q</sub>·g</b> and encrypts as <b>e = p·r·h<sub>HPS</sub> + m</b>. This lab absorbs the factor <b>p</b> into its public key, <b>h = p·h<sub>HPS</sub></b>, so its displayed <b>e = r·h + m</b> is the same algebra under a different public-key scaling convention.</p>
    </section>

    <section class="card" id="exhibit2">
      <h2>Exhibit 2: Encrypt and Decrypt</h2>
      <p class="section-lede">The equations below stay <b>locked and dimmed</b> until the things they talk about actually appear on screen. Type a message, hit Encrypt, then Decrypt — each formula unlocks the moment its inputs are drawn, so you meet every symbol as an object, not as algebra dumped up front.</p>

      <h3 class="step-h">Step 1 — turn your message into a ternary polynomial</h3>
      <label for="message-input">Message</label>
      <input id="message-input" value="Hello, NTRU 1996!" maxlength="73" aria-describedby="message-help" />
      <p id="message-help" class="assistive">Maximum 73 bytes for this demo's N=443 encoding.</p>
      <p id="message-meta" class="assistive" role="status" aria-live="polite"></p>
      <p class="ring-story"><b>Why ternary (base 3)?</b> This NTRU form sets <b>p = 3</b>. The demo writes each byte (0–255) as six ordinary positional base-3 digits, then stores digit 2 as its centered residue representative −1 modulo 3. That is not a balanced-ternary expansion: for example, byte 2 is stored as [−1, 0, …], not [−1, +1, …]. Keeping the residue representatives small helps keep the decryption witness inside its ±q/2 window (Exhibit 2, Step 4).</p>

      <h3 class="step-h">Step 2 — scramble it with the public key</h3>
      <div class="controls">
        <button id="encrypt-message" type="button" aria-controls="ring-message ring-blind ring-cipher">Encrypt</button>
        <button id="decrypt-message" type="button" aria-controls="ring-recovered" disabled>Decrypt</button>
        <button id="tamper-ciphertext" type="button" aria-controls="ring-cipher ring-recovered" disabled>Tamper Ciphertext</button>
      </div>
      <p id="enc-status" class="status neutral" role="status" aria-live="polite">Ready.</p>
      <p id="dec-status" class="status neutral" role="status" aria-live="polite">Decryption pending.</p>

      <div class="ring-grid">
        <figure>
          <figcaption>Message m (ternary ring)</figcaption>
          <canvas id="ring-message" width="330" height="330" role="img" aria-label="Message polynomial ring"></canvas>
        </figure>
        <figure>
          <figcaption>Blinding r (ternary ring)</figcaption>
          <canvas id="ring-blind" width="330" height="330" role="img" aria-label="Blinding polynomial ring"></canvas>
        </figure>
        <figure>
          <figcaption>Ciphertext e (mod q ring)</figcaption>
          <canvas id="ring-cipher" width="330" height="330" role="img" aria-label="Ciphertext polynomial ring"></canvas>
        </figure>
        <figure>
          <figcaption>Recovered m' (ternary ring)</figcaption>
          <canvas id="ring-recovered" width="330" height="330" role="img" aria-label="Recovered message polynomial ring"></canvas>
        </figure>
      </div>
      <p class="ring-legend" aria-hidden="true">
        <span class="swatch" style="background:#00d4ff"></span> +1
        <span class="swatch" style="background:#ff00aa"></span> −1
        <span class="swatch" style="background:#3e414b"></span> 0
        <span class="swatch" style="background:linear-gradient(90deg,#1f8fff,#ff5cc8)"></span> centered mod-q (cipher)
      </p>
      <p id="inspect-2" class="ring-inspect" role="status" aria-live="polite">Hover or move over a ring to inspect individual coefficients.</p>
      <p id="decode-output" class="decode" role="status" aria-live="polite"></p>

      <h3 class="step-h">The equations, unlocked as you go</h3>
      <p class="assistive">Hover any symbol chip for a one-line definition. Locked rows are greyed until their inputs are on screen.</p>
      <ol class="scheme-eqs" aria-label="NTRU scheme equations, revealed progressively" tabindex="0">
        <li class="eq-step" data-eq="h" data-unlocked="false">
          <span class="eq-badge" data-state="locked" aria-live="polite">Needs a keypair</span>
          <div class="math-display" data-tex-display="h = p \\cdot F_q \\cdot g \\pmod q"></div>
          <p class="eq-gloss">Public key: <span class="chip" title="the secret polynomial you invert with">f⁻¹ mod q = F_q</span> <span class="chip" title="a second secret short polynomial">g</span> <span class="chip" title="the small prime 3 (ternary)">p</span> combine into the noisy <span class="chip" title="the shared public key">h</span>.</p>
        </li>
        <li class="eq-step" data-eq="e" data-unlocked="false">
          <span class="eq-badge" data-state="locked" aria-live="polite">Needs Encrypt</span>
          <div class="math-display" data-tex-display="e = r \\cdot h + m \\pmod q"></div>
          <p class="eq-gloss">Ciphertext: a fresh random <span class="chip" title="one-time blinding polynomial, ternary">r</span> times <span class="chip" title="the public key">h</span>, plus your <span class="chip" title="the message polynomial, ternary">m</span>, gives <span class="chip" title="the ciphertext sent on the wire">e</span>.</p>
        </li>
        <li class="eq-step" data-eq="identity" data-unlocked="false">
          <span class="eq-badge" data-state="locked" aria-live="polite">Needs Decrypt</span>
          <div class="math-display" data-tex-display="f \\cdot e \\equiv p\\,r\\,g + f\\,m \\pmod q"></div>
          <p class="eq-gloss">The load-bearing identity: multiplying <span class="chip" title="the private key">f</span> into <span class="chip" title="the ciphertext">e</span> reorganizes it into a <span class="chip" title="the p·r·g layer that mod-p erases">p·r·g</span> layer plus <span class="chip" title="the message, scaled by f">f·m</span>.</p>
        </li>
        <li class="eq-step" data-eq="recover" data-unlocked="false">
          <span class="eq-badge" data-state="locked" aria-live="polite">Needs Decrypt</span>
          <div class="math-display" data-tex-display="m \\equiv F_p \\cdot (\\langle f \\cdot e \\rangle_q \\bmod p) \\pmod p"></div>
          <p class="eq-gloss">Recovery: first reduce <span class="chip" title="the private key times the ciphertext">f·e</span> modulo <span class="chip" title="the ciphertext modulus 2048">q</span> and choose its centered representative. Then reduce that lift modulo <span class="chip" title="the prime 3">p</span>, where the p·r·g layer vanishes; <span class="chip" title="f⁻¹ mod p">F_p</span> undoes the leftover f·m to return <span class="chip" title="the original message">m</span>.</p>
        </li>
      </ol>
      <p class="assistive">The third line is the congruence that makes decryption work. Decryption first center-lifts f·e modulo q; reducing that lift modulo p makes the p·r·g term vanish, leaving f·m, which F<sub>p</sub> inverts back to m.</p>

      <h3 class="step-h">Step 3 — watch decryption peel the layers off</h3>
      <p class="assistive">The pipeline below animates the real recovered polynomials left to right. The bands mark where the displayed centered residue approaches ±q/2. That residue distance is not proof that the unreduced integer witness never wrapped; Step 4 reports the witness separately. Decrypt to populate it.</p>
      <div class="pipeline" id="dec-pipeline" role="group" aria-label="Decryption pipeline: e to a to mod p to recovered message">
        <figure class="pipe-cell">
          <figcaption>e — ciphertext</figcaption>
          <canvas id="pipe-e" width="150" height="150" role="img" aria-label="Ciphertext ring in the decryption pipeline"></canvas>
        </figure>
        <span class="pipe-arrow" aria-hidden="true"><span class="pipe-op">× f</span>→</span>
        <figure class="pipe-cell pipe-cell-wide">
          <figcaption>a = ⟨f·e⟩<sub>q</sub> — centered residue near ±q/2</figcaption>
          <canvas id="pipe-a" width="300" height="150" role="img" aria-label="Centered residue coefficients and distance to the plus or minus q over 2 boundary"></canvas>
          <span class="pipe-margin" id="pipe-margin" role="status" aria-live="polite"></span>
        </figure>
        <span class="pipe-arrow" aria-hidden="true"><span class="pipe-op">mod p</span>→</span>
        <figure class="pipe-cell">
          <figcaption>strip p·r·g</figcaption>
          <canvas id="pipe-b" width="150" height="150" role="img" aria-label="Ring after reducing mod p"></canvas>
        </figure>
        <span class="pipe-arrow" aria-hidden="true"><span class="pipe-op">× F_p</span>→</span>
        <figure class="pipe-cell">
          <figcaption>m' — recovered</figcaption>
          <canvas id="pipe-m" width="150" height="150" role="img" aria-label="Recovered message ring"></canvas>
        </figure>
      </div>

      <h3 class="step-h">Step 4 — the algebra, verified with live values</h3>
      <details id="decrypt-walkthrough" class="walkthrough">
        <summary>Show the decryption walkthrough (the algebra, step by step)</summary>
        <div id="walkthrough-body" class="walkthrough-body">
          <p class="assistive">Decrypt a message to populate this walkthrough with live values.</p>
        </div>
      </details>
      <p class="warning">This raw teaching construction can suffer decryption failures: if a coefficient of <b>p·r·g + f·m</b> crosses the ±q/2 window, modular wraparound can corrupt the message. This demo has no derived failure bound; its 100-trial verifier is a regression check, not a probability estimate. Later NTRU constructions use different profiles and correctness mechanisms, so their analyses must not be transferred here.</p>
    </section>

    <section class="card" id="exhibit3">
      <h2>Exhibit 3: The Lattice Perspective — how you would attack NTRU</h2>
      <p class="section-lede">A central attack route is to recover an equivalent sufficiently short private-key vector from the public NTRU lattice; an attacker need not recover the originally sampled <b>f</b> exactly. Part A builds the geometric intuition in 2D. Part B closes the loop with a fully worked small NTRU key and lets reduction recover its short key vector.</p>

      <h3 class="step-h">Part A — the geometry: reducing a basis finds a short vector</h3>
      <p>Below is the honest 2D case: Gauss–Lagrange reduction, the exact analogue of LLL, computed live step by step. Watch the basis vectors (b₁, b₂) shrink onto the same fixed lattice. The lattice points never move — only the basis describing them gets shorter and more orthogonal. The determinant stays constant because every step is unimodular.</p>
      <p>LLL is polynomial-time but coarse; BKZ is stronger and grows expensive with block size. The coefficient shapes follow the <a class="paper-link" href="https://www.ntru.org/f/hps98.pdf" target="_blank" rel="noopener">original HPS paper</a>: <b>f ∈ L(df,df−1)</b> and <b>g,r ∈ L(d,d)</b>. The demo's <b>N=443, p=3, q=2048</b> scale and the number <b>143</b> echo Table 1 of the official <a class="paper-link" href="https://www.ntru.org/f/NTRUEncrypt.zip" target="_blank" rel="noopener">first-round NTRUEncrypt supporting package</a>, but combining them with the original equations and three demo-selected weights is an educational hybrid. It does <em>not</em> implement submitted NTRU-443, and the distinct N=443 row in the author copy of the published <a class="paper-link" href="https://jmschanck.info/papers/20170110-ntruparams.pdf" target="_blank" rel="noopener">CT-RSA 2017 paper, Table 4</a>, is product-form rather than this flat profile; neither source's security estimate transfers.</p>
      <div class="controls">
        <button id="lll-step" type="button" aria-controls="lattice-canvas lll-readout">Apply Reduction Step</button>
        <button id="lll-auto" type="button" aria-controls="lattice-canvas lll-readout">Auto-Reduce</button>
        <button id="lll-new" type="button" aria-controls="lattice-canvas lll-readout">New Basis</button>
        <span id="lll-state" class="status neutral" role="status" aria-live="polite"></span>
      </div>
      <div class="ring-grid lattice-layout">
        <figure>
          <figcaption>2D lattice with current basis (b₁ cyan, b₂ magenta, shortest highlighted)</figcaption>
          <canvas id="lattice-canvas" width="520" height="360" role="img" aria-label="2D toy lattice visualization"></canvas>
        </figure>
        <pre id="lll-readout" class="log lattice-readout" role="status" aria-label="Lattice reduction readout" tabindex="0" aria-live="polite"></pre>
      </div>

      <h3 class="step-h">Part B — the bridge: this short vector <em>is</em> the NTRU key</h3>
      <p>The teaching profile's public lattice has 2N = 886 dimensions, too many to draw. Here is a genuine scaled-down NTRU key — ternary <b>f</b> and <b>g</b>, a computed polynomial inverse, and public <b>h = p·F<sub>q</sub>·g</b> at <b>N=5, q=32</b> — with its true 10-dimensional public lattice. Loading a small key also computes its LLL reduction in memory; press <b>Reveal computed result</b> to disclose whether a reduced row equals the private-key vector up to sign and cyclic rotation.</p>
      <div class="controls">
        <button id="bridge-attack" type="button" aria-controls="bridge-out">Reveal computed result</button>
        <button id="bridge-new" type="button" aria-controls="bridge-out">New Small Key</button>
        <span id="bridge-state" class="status neutral" role="status" aria-live="polite">A fresh small NTRU key and hidden LLL result are loaded.</span>
      </div>
      <div id="bridge-out" class="bridge-out">
        <div class="bridge-known">
          <h4>What the attacker sees (public)</h4>
          <p class="bridge-line" id="bridge-h">h = …</p>
          <p class="bridge-hint">The attacker knows only <b>h</b> and the parameters. The 10×10 lattice basis is built entirely from <b>h</b> and <b>q</b> — no secret goes in.</p>
        </div>
        <div class="bridge-target">
          <h4>The hidden short vector (the secret)</h4>
          <p class="bridge-line" id="bridge-secret">f and g are hidden until you reveal the computed result.</p>
        </div>
        <div class="bridge-result" id="bridge-result" role="status" aria-live="polite">
          <p class="bridge-hint">The LLL reduction is already computed but hidden. Press <b>Reveal computed result</b> to display it.</p>
        </div>
      </div>
      <p class="assistive">Why does it come out rotated or negated? A cyclic rotation or negation of (p·g ‖ f) preserves the short relation, so lattice reduction may return any of them — a genuine ring symmetry, not a demo shortcut. The N=443 view illustrates the same lattice structure, but this page makes no attack-cost or production-security claim for its raw profile.</p>
    </section>

    <section class="card" id="exhibit4">
      <h2>Exhibit 4: Raw NTRU teaching profile vs ML-KEM-768</h2>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Comparison of the raw NTRU teaching profile and ML-KEM-768 (scrollable table)">
      <table>
        <caption>Construction-level comparison; the raw demo is not a standardized wire format or KEM</caption>
        <thead><tr><th scope="col">Property</th><th scope="col">This raw NTRU demo</th><th scope="col">ML-KEM-768 (FIPS 203)</th><th scope="col">Why it matters</th></tr></thead>
        <tbody>
          <tr><th scope="row">Designer(s)</th><td>Hoffstein, Pipher, Silverman</td><td>Avanzi, Bos, Ducas, Kiltz et al.</td><td class="why">Both use structured lattices, but their algebra and security arguments are construction-specific.</td></tr>
          <tr><th scope="row">Ring</th><td>Z[X]/(X^N − 1)</td><td>Z_q[X]/(X^n + 1), n=256</td><td class="why">ML-KEM's power-of-two module ring supports efficient NTT multiplication; real performance still depends on the full construction and implementation.</td></tr>
          <tr><th scope="row">Parameters</th><td>N=443, q=2048; df=dg=dr=143 (demo choice)</td><td>n=256, q=3329, module rank 3</td><td class="why">The numbers describe different constructions and do not create comparable security levels by themselves.</td></tr>
          <tr><th scope="row">Public key encoding</th><td>No wire format; 443×11 bits needs 610 bytes if simply packed</td><td>1184 bytes</td><td class="why">An in-memory coefficient array is not an interoperable encoding, so the demo cannot claim the submitted NTRU-443 size.</td></tr>
          <tr><th scope="row">Ciphertext encoding</th><td>No wire format; 443×11 bits needs 610 bytes if simply packed</td><td>1088 bytes</td><td class="why">Standardized sizes include an exact byte-level format; this demo defines none.</td></tr>
          <tr><th scope="row">Security basis</th><td>NTRU lattice structure; no level claimed here</td><td>Module-LWE-based standardized KEM</td><td class="why">A security estimate belongs to an exact construction, distribution, encoding, and implementation boundary.</td></tr>
          <tr><th scope="row">Decryption failures</th><td>Not established for this demo</td><td>Analyzed for the standardized parameter set</td><td class="why">A 100-trial regression run cannot estimate a cryptographic failure probability.</td></tr>
          <tr><th scope="row">NIST status</th><td>Related NTRU submission was a third-round finalist, then not selected</td><td>Standardized in FIPS 203</td><td class="why">The raw demo is neither the submission nor a NIST standard.</td></tr>
          <tr><th scope="row">Recorded US patent history</th><td>Security Innovation placed the NTRUEncrypt patents in the public domain in March 2017</td><td>Outside this demo's claim</td><td class="why">A historical US patent event is not a worldwide freedom-to-operate opinion.</td></tr>
        </tbody>
      </table>
      </div>
      <p class="assistive">Sources: <a class="paper-link" href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noopener">FIPS 203</a> for ML-KEM, <a class="paper-link" href="https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=935591" target="_blank" rel="noopener">NIST IR 8413-upd1</a> for the third-round selection, and the <a class="paper-link" href="https://www.globenewswire.com/news-release/2017/03/28/945815/0/en/Security-Innovation-Makes-NTRUEncrypt-Patent-Free.html" target="_blank" rel="noopener">28 March 2017 announcement</a> for the NTRUEncrypt patent dedication.</p>
      <p class="lineage">Selected lattice-PQC milestones (not a direct derivation): NTRU (1996) → Ring-LWE (2010) → Kyber / ML-KEM (2024)</p>
    </section>

    <section class="card" id="exhibit5">
      <h2>Exhibit 5: Historical Impact and Patent Story</h2>
      <ul class="timeline">
        <li>1996: NTRU invented at Brown University</li>
        <li>1997: US Patent 6,081,597 filed</li>
        <li>1998: ANTS-III publication</li>
        <li>2008–2009: IEEE 1363.1-2008 approved and published (now inactive-reserved)</li>
        <li>2010: ANSI X9.98-2010 financial-services standard (reaffirmed in 2017 as X9.98-2010 (R2017))</li>
        <li>2017: Security Innovation places the NTRUEncrypt patents in the public domain on 28 March (NIST IR 8413-upd1 cites that release but misprints the year as 2007)</li>
        <li>2017: NTRUEncrypt enters NIST's first-round PQC process</li>
        <li>2020: NTRU advances as a third-round finalist</li>
        <li>2022: NIST selects Kyber and does not select NTRU after round three</li>
        <li>2024: ML-KEM standardized as FIPS 203</li>
      </ul>
      <p>NIST's third-round report identifies NTRU key-generation performance as a significant selection factor and says there was more security evidence for structured Module-LWE. Those are documented factors, not a claim that one slogan decided the selection. The IEEE and ANSI standards above are documented by the <a class="paper-link" href="https://standards.ieee.org/ieee/1363.1/3074/" target="_blank" rel="noopener">IEEE 1363.1-2008 record</a>, the <a class="paper-link" href="https://webstore.ansi.org/standards/ascx9/ANSIX9982010" target="_blank" rel="noopener">ANSI X9.98-2010 record</a> (now historical) and the <a class="paper-link" href="https://webstore.ansi.org/standards/ascx9/ansix9982010r2017" target="_blank" rel="noopener">reaffirmed 2017 edition</a>. NTRU remains foundational for understanding lattice cryptography.</p>
      <p class="cross-links">Related labs: crypto-lab-kyber-vault, crypto-lab-dilithium-seal, crypto-lab-falcon-seal, crypto-lab-lll-break, crypto-lab-lattice-fault, crypto-lab-hybrid-wire, crypto-lab-harvest-vault.</p>
    </section>
  </main>
  <section id="challenge" class="challenge-shell" aria-label="Challenge"></section>
`;

renderMathIn(app);

/** Progressive equation reveal: unlock a scheme equation once its inputs exist
 * on screen, so a newcomer meets each symbol as a drawn object, not up front. */
function setEquationUnlocked(eq: string, unlocked: boolean, readyLabel: string): void {
  const step = app!.querySelector<HTMLElement>(`.eq-step[data-eq="${eq}"]`);
  if (!step) {
    return;
  }
  step.dataset.unlocked = String(unlocked);
  const badge = step.querySelector<HTMLElement>('.eq-badge');
  if (badge) {
    badge.dataset.state = unlocked ? 'unlocked' : 'locked';
    badge.textContent = unlocked ? readyLabel : badge.dataset.lockedLabel ?? badge.textContent ?? '';
  }
}

// Remember each locked label so re-locking restores the "Needs …" prompt.
app.querySelectorAll<HTMLElement>('.eq-badge').forEach((b) => {
  b.dataset.lockedLabel = b.textContent ?? '';
});

function lockAllEquations(): void {
  setEquationUnlocked('h', false, '');
  setEquationUnlocked('e', false, '');
  setEquationUnlocked('identity', false, '');
  setEquationUnlocked('recover', false, '');
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const keyLog = document.querySelector<HTMLPreElement>('#keygen-log');
const keySummary = document.querySelector<HTMLSpanElement>('#keygen-summary');
const generateButton = document.querySelector<HTMLButtonElement>('#generate-keypair');
const encryptButton = document.querySelector<HTMLButtonElement>('#encrypt-message');
const decryptButton = document.querySelector<HTMLButtonElement>('#decrypt-message');
const tamperButton = document.querySelector<HTMLButtonElement>('#tamper-ciphertext');
const encStatus = document.querySelector<HTMLParagraphElement>('#enc-status');
const decStatus = document.querySelector<HTMLParagraphElement>('#dec-status');
const decodeOutput = document.querySelector<HTMLParagraphElement>('#decode-output');
const messageInput = document.querySelector<HTMLInputElement>('#message-input');
const messageMeta = document.querySelector<HTMLParagraphElement>('#message-meta');

const ringPublic = document.querySelector<HTMLCanvasElement>('#ring-public');
const ringPrivate = document.querySelector<HTMLCanvasElement>('#ring-private');
const ringMessage = document.querySelector<HTMLCanvasElement>('#ring-message');
const ringBlind = document.querySelector<HTMLCanvasElement>('#ring-blind');
const ringCipher = document.querySelector<HTMLCanvasElement>('#ring-cipher');
const ringRecovered = document.querySelector<HTMLCanvasElement>('#ring-recovered');

const lllStateEl = document.querySelector<HTMLSpanElement>('#lll-state');
const lllReadoutEl = document.querySelector<HTMLPreElement>('#lll-readout');
const lllStepBtn = document.querySelector<HTMLButtonElement>('#lll-step');
const lllAutoBtn = document.querySelector<HTMLButtonElement>('#lll-auto');
const lllNewBtn = document.querySelector<HTMLButtonElement>('#lll-new');
const latticeCanvas = document.querySelector<HTMLCanvasElement>('#lattice-canvas');

if (
  !keyLog ||
  !keySummary ||
  !generateButton ||
  !encryptButton ||
  !decryptButton ||
  !tamperButton ||
  !encStatus ||
  !decStatus ||
  !decodeOutput ||
  !messageInput ||
  !messageMeta ||
  !ringPublic ||
  !ringPrivate ||
  !ringMessage ||
  !ringBlind ||
  !ringCipher ||
  !ringRecovered ||
  !lllStateEl ||
  !lllReadoutEl ||
  !lllStepBtn ||
  !lllAutoBtn ||
  !lllNewBtn ||
  !latticeCanvas
) {
  throw new Error('UI initialization failed');
}

const keyLogEl = keyLog;
const keySummaryEl = keySummary;
const generateButtonEl = generateButton;
const encryptButtonEl = encryptButton;
const decryptButtonEl = decryptButton;
const tamperButtonEl = tamperButton;
const encStatusEl = encStatus;
const decStatusEl = decStatus;
const decodeOutputEl = decodeOutput;
const messageInputEl = messageInput;
const messageMetaEl = messageMeta;
const ringPublicEl = ringPublic;
const ringPrivateEl = ringPrivate;
const ringMessageEl = ringMessage;
const ringBlindEl = ringBlind;
const ringCipherEl = ringCipher;
const ringRecoveredEl = ringRecovered;
const lllStateText = lllStateEl;
const lllReadout = lllReadoutEl;
const lllStep = lllStepBtn;
const lllAuto = lllAutoBtn;
const lllNew = lllNewBtn;
const latticeCanvasEl = latticeCanvas;
const maxBytes = Math.floor(NTRU_PARAMS.N / 6);

messageInputEl.maxLength = maxBytes;
updateMessageMeta(encoder.encode(messageInputEl.value).length);

messageInputEl.addEventListener('input', () => {
  const bytes = encoder.encode(messageInputEl.value);
  updateMessageMeta(bytes.length);
  if (bytes.length > maxBytes) {
    messageInputEl.setAttribute('aria-invalid', 'true');
  } else {
    messageInputEl.removeAttribute('aria-invalid');
  }
  if (ciphertext || messagePoly || blindingPoly) {
    retireMessageEvidence();
  }
});

type RingMode = 'ternary' | 'cipher' | 'public' | 'private';

interface RingRecord {
  poly: Polynomial;
  mode: RingMode;
  label: string;
}

const ringRegistry = new Map<HTMLCanvasElement, RingRecord>();

function clearCanvas(canvas: HTMLCanvasElement): CanvasRenderingContext2D {
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('2D canvas context unavailable');
  }
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  return ctx;
}

function drawRing(canvas: HTMLCanvasElement, poly: Polynomial, mode: RingMode, label?: string): void {
  const existing = ringRegistry.get(canvas);
  ringRegistry.set(canvas, { poly, mode, label: label ?? existing?.label ?? 'Coefficient' });

  const ctx = clearCanvas(canvas);
  const cx = canvas.width / 2;
  const cy = canvas.height / 2;
  const outer = Math.min(cx, cy) - 8;
  const inner = outer - 34;
  const n = poly.length;

  ctx.beginPath();
  ctx.arc(cx, cy, outer + 5, 0, Math.PI * 2);
  ctx.fillStyle = '#101521';
  ctx.fill();

  for (let i = 0; i < n; i += 1) {
    const start = (i / n) * Math.PI * 2 - Math.PI / 2;
    const end = ((i + 1) / n) * Math.PI * 2 - Math.PI / 2;
    const coeff = poly[i];

    let color = '#3e414b';
    if (mode === 'ternary') {
      color = coeff === 1 ? '#00d4ff' : coeff === -1 ? '#ff00aa' : '#3e414b';
    } else if (mode === 'public') {
      const centered = centerCoeff(coeff, NTRU_PARAMS.q);
      const intensity = Math.min(100, Math.abs(centered) / 7);
      color = `hsl(47 100% ${40 + intensity * 0.35}%)`;
    } else if (mode === 'private') {
      color = coeff === 1 || coeff === -1 ? '#ff3366' : '#3e414b';
    } else {
      const centered = centerCoeff(coeff, NTRU_PARAMS.q);
      const base = centered >= 0 ? 190 : 320;
      const lum = 34 + Math.min(40, Math.abs(centered) / 30);
      color = `hsl(${base} 93% ${lum}%)`;
    }

    ctx.beginPath();
    ctx.arc(cx, cy, outer, start, end);
    ctx.arc(cx, cy, inner, end, start, true);
    ctx.closePath();
    ctx.fillStyle = color;
    ctx.fill();
  }

  if (mode === 'private') {
    ctx.fillStyle = 'rgba(8, 11, 18, 0.86)';
    ctx.fillRect(50, cy - 18, canvas.width - 100, 36);
    ctx.fillStyle = '#ffacbe';
    ctx.font = '600 13px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.fillText('private key hidden', cx, cy + 5);
  }
}

function centerCoeff(value: number, m: number): number {
  const half = m / 2;
  const reduced = modPos(value, m);
  return reduced > half ? reduced - m : reduced;
}

function countCoefficients(poly: Polynomial): string {
  let plus = 0;
  let minus = 0;
  let zero = 0;

  for (let i = 0; i < poly.length; i += 1) {
    if (poly[i] === 1) {
      plus += 1;
    } else if (poly[i] === -1) {
      minus += 1;
    } else if (poly[i] === 0) {
      zero += 1;
    }
  }

  return `${plus} x +1, ${minus} x -1, ${zero} x 0`;
}

function describeCoeff(record: RingRecord, index: number): string {
  const value = record.poly[index];
  if (record.mode === 'private') {
    return 'hidden (secret key)';
  }
  if (record.mode === 'cipher' || record.mode === 'public') {
    return `${value} (centered ${centerCoeff(value, NTRU_PARAMS.q)})`;
  }
  return `${value}`;
}

function ringIndexAt(canvas: HTMLCanvasElement, clientX: number, clientY: number): number | null {
  const rect = canvas.getBoundingClientRect();
  const mx = (clientX - rect.left) * (canvas.width / rect.width);
  const my = (clientY - rect.top) * (canvas.height / rect.height);
  const cx = canvas.width / 2;
  const cy = canvas.height / 2;
  const dx = mx - cx;
  const dy = my - cy;
  const dist = Math.hypot(dx, dy);
  const outer = Math.min(cx, cy) - 8;
  const inner = outer - 34;
  if (dist < inner - 8 || dist > outer + 8) {
    return null;
  }
  const record = ringRegistry.get(canvas);
  const n = record ? record.poly.length : 0;
  if (n === 0) {
    return null;
  }
  // Slice i starts at angle (i/n)·2π − π/2 (top), increasing clockwise.
  let ang = Math.atan2(dy, dx) + Math.PI / 2;
  ang = ((ang % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
  return Math.floor((ang / (Math.PI * 2)) * n) % n;
}

function attachRingInspector(canvas: HTMLCanvasElement): void {
  const readout = canvas.closest('section')?.querySelector<HTMLElement>('.ring-inspect');
  if (!readout) {
    return;
  }
  const idle = 'Hover or move over a ring to inspect individual coefficients.';
  const update = (clientX: number, clientY: number): void => {
    const record = ringRegistry.get(canvas);
    const index = ringIndexAt(canvas, clientX, clientY);
    if (!record || index === null) {
      readout.textContent = idle;
      return;
    }
    readout.textContent = `${record.label}: coefficient[${index}] = ${describeCoeff(record, index)}`;
  };
  canvas.addEventListener('mousemove', (event) => update(event.clientX, event.clientY));
  canvas.addEventListener('mouseleave', () => {
    readout.textContent = idle;
  });
}

function setStatus(el: HTMLElement, text: string, kind: 'neutral' | 'ok' | 'warn'): void {
  el.textContent = text;
  el.className = `status ${kind}`;

  if (kind === 'warn') {
    el.setAttribute('role', 'alert');
    el.setAttribute('aria-live', 'assertive');
  } else {
    el.setAttribute('role', 'status');
    el.setAttribute('aria-live', 'polite');
  }
}

function setButtonBusy(button: HTMLButtonElement, busy: boolean, idleLabel: string): void {
  button.disabled = busy;
  button.setAttribute('aria-busy', String(busy));
  button.textContent = busy ? `${idleLabel}...` : idleLabel;
}

function updateMessageMeta(bytesLength: number): void {
  const remaining = maxBytes - bytesLength;
  messageMetaEl.textContent = `${bytesLength}/${maxBytes} bytes used (${remaining} remaining).`;
}

const walkthroughBodyEl = document.querySelector<HTMLDivElement>('#walkthrough-body');

let keyPair: NTRUKeyPair | null = null;
let messagePoly: Polynomial | null = null;
let blindingPoly: Polynomial | null = null;
let ciphertext: Polynomial | null = null;
let originalLength = 0;

function resetWalkthrough(): void {
  if (walkthroughBodyEl) {
    walkthroughBodyEl.innerHTML =
      '<p class="assistive">Decrypt a message to populate this walkthrough with live values.</p>';
  }
}

function walkthroughStep(titleHtml: string, detail: string): string {
  return `<li><span class="wt-title">${titleHtml}</span><span class="wt-detail">${detail}</span></li>`;
}

function renderWalkthrough() {
  if (!walkthroughBodyEl || !keyPair || !ciphertext || !blindingPoly || !messagePoly) {
    return null;
  }
  const w = explainDecryption(ciphertext, keyPair.privateKey, {
    r: blindingPoly,
    g: keyPair.g,
    m: messagePoly,
  });
  const half = Math.floor(NTRU_PARAMS.q / 2);

  const rows = [
    walkthroughStep(
      `Lift ${tex('a = \\langle f \\cdot e \\rangle')} (center-reduced mod q)`,
      `max |coefficient| = ${w.maxLiftCoeff}  ·  window is ±${half}`,
    ),
    walkthroughStep(
      `Congruence check: ${tex('a \\stackrel{?}{=} \\langle p\\,r\\,g + f\\,m \\rangle_q')}`,
      w.congruenceHolds
        ? 'verified modulo q — the centered residues agree ✓'
        : 'mismatch modulo q — ciphertext was altered ✗',
    ),
    walkthroughStep(
      'Displayed residue distance to the ±q/2 boundary',
      `${w.residueBoundaryDistance} of ${half}  ·  this alone cannot prove that the integer witness did not already wrap`,
    ),
    walkthroughStep(
      `Unreduced integer witness ${tex('p\\,r\\,g + f\\,m')}`,
      `largest |coefficient| = ${w.unreducedMaxCoeff}  ·  ${w.unreducedWraps ? 'at least one coefficient reaches or crosses ±q/2' : 'all coefficients stay strictly inside ±q/2'}`,
    ),
    walkthroughStep(
      `Strip the ${tex('p\\,r\\,g')} term: ${tex('b = a \\bmod p')}`,
      `coefficient profile: ${countCoefficients(w.aModP)}`,
    ),
    walkthroughStep(
      `Recover ${tex("m' = F_p \\cdot b \\bmod p")}`,
      `coefficient profile: ${countCoefficients(w.recovered)}`,
    ),
  ];

  walkthroughBodyEl.innerHTML = `<ol class="walkthrough-steps">${rows.join('')}</ol>`;
  return w;
}

// ---- Decryption pipeline (Step 3): left-to-right flow of the real polynomials.
const pipeE = document.querySelector<HTMLCanvasElement>('#pipe-e');
const pipeA = document.querySelector<HTMLCanvasElement>('#pipe-a');
const pipeB = document.querySelector<HTMLCanvasElement>('#pipe-b');
const pipeM = document.querySelector<HTMLCanvasElement>('#pipe-m');
const pipeMargin = document.querySelector<HTMLElement>('#pipe-margin');

function drawMiniRing(canvas: HTMLCanvasElement, poly: Polynomial, mode: RingMode): void {
  const ctx = clearCanvas(canvas);
  const cx = canvas.width / 2;
  const cy = canvas.height / 2;
  const outer = Math.min(cx, cy) - 4;
  const inner = outer - 16;
  const n = poly.length;
  ctx.fillStyle = '#101521';
  ctx.beginPath();
  ctx.arc(cx, cy, outer + 3, 0, Math.PI * 2);
  ctx.fill();
  for (let i = 0; i < n; i += 1) {
    const start = (i / n) * Math.PI * 2 - Math.PI / 2;
    const end = ((i + 1) / n) * Math.PI * 2 - Math.PI / 2;
    const coeff = poly[i];
    let color = '#3e414b';
    if (mode === 'ternary') {
      color = coeff === 1 ? '#00d4ff' : coeff === -1 ? '#ff00aa' : '#3e414b';
    } else {
      const centered = centerCoeff(coeff, NTRU_PARAMS.q);
      const base = centered >= 0 ? 190 : 320;
      const lum = 34 + Math.min(40, Math.abs(centered) / 30);
      color = `hsl(${base} 93% ${lum}%)`;
    }
    ctx.beginPath();
    ctx.arc(cx, cy, outer, start, end);
    ctx.arc(cx, cy, inner, end, start, true);
    ctx.closePath();
    ctx.fillStyle = color;
    ctx.fill();
  }
}

/**
 * Draw the centered residue a = <f·e>_q with bands near +/-q/2. This is only
 * residue-boundary distance; the unreduced witness is analyzed separately.
 */
function drawLiftBars(canvas: HTMLCanvasElement, a: Polynomial): void {
  const ctx = clearCanvas(canvas);
  const w = canvas.width;
  const h = canvas.height;
  const half = NTRU_PARAMS.q / 2; // ±1024
  const mid = h / 2;
  const scale = (mid - 6) / half;

  ctx.fillStyle = '#0b0f18';
  ctx.fillRect(0, 0, w, h);

  // Danger-zone bands near ±q/2 (top and bottom ~12% of range).
  const dangerFrac = 0.12;
  const dangerPx = half * dangerFrac * scale;
  ctx.fillStyle = 'rgba(255, 51, 102, 0.22)';
  ctx.fillRect(0, 0, w, dangerPx);
  ctx.fillRect(0, h - dangerPx, w, dangerPx);
  // Threshold lines at ±q/2 boundary of the safe region.
  ctx.strokeStyle = '#ff5c7a';
  ctx.setLineDash([4, 3]);
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(0, dangerPx);
  ctx.lineTo(w, dangerPx);
  ctx.moveTo(0, h - dangerPx);
  ctx.lineTo(w, h - dangerPx);
  ctx.stroke();
  ctx.setLineDash([]);

  // Zero axis.
  ctx.strokeStyle = '#2b3241';
  ctx.beginPath();
  ctx.moveTo(0, mid);
  ctx.lineTo(w, mid);
  ctx.stroke();

  const n = a.length;
  const barW = Math.max(1, w / n);
  let maxMag = 0;
  for (let i = 0; i < n; i += 1) {
    const v = centerCoeff(a[i], NTRU_PARAMS.q);
    if (Math.abs(v) > maxMag) {
      maxMag = Math.abs(v);
    }
    const x = i * barW;
    const barH = v * scale;
    const inDanger = Math.abs(v) >= half * (1 - dangerFrac);
    ctx.fillStyle = inDanger ? '#ff3366' : '#35d6bb';
    ctx.fillRect(x, mid - barH, Math.max(0.7, barW - 0.4), barH === 0 ? 1 : barH);
  }

  if (pipeMargin) {
    const margin = Math.floor(half) - maxMag;
    pipeMargin.textContent = `largest centered |residue| = ${maxMag} · boundary distance = ${margin} of ${Math.floor(half)}`;
  }
}

function renderPipeline(): void {
  if (!pipeE || !pipeA || !pipeB || !pipeM) {
    return;
  }
  if (!keyPair || !ciphertext || !blindingPoly || !messagePoly) {
    return;
  }
  const w = explainDecryption(ciphertext, keyPair.privateKey, {
    r: blindingPoly,
    g: keyPair.g,
    m: messagePoly,
  });
  drawMiniRing(pipeE, ciphertext, 'cipher');
  drawLiftBars(pipeA, w.a);
  drawMiniRing(pipeB, w.aModP, 'ternary');
  drawMiniRing(pipeM, w.recovered, 'ternary');
}

function clearPipeline(): void {
  if (pipeE) {
    clearCanvas(pipeE);
  }
  if (pipeA) {
    clearCanvas(pipeA);
  }
  if (pipeB) {
    clearCanvas(pipeB);
  }
  if (pipeM) {
    clearCanvas(pipeM);
  }
  if (pipeMargin) {
    pipeMargin.textContent = '';
  }
}

function retireMessageEvidence(): void {
  ciphertext = null;
  messagePoly = null;
  blindingPoly = null;
  originalLength = 0;
  decryptButtonEl.disabled = true;
  tamperButtonEl.disabled = true;
  setStatus(
    encStatusEl,
    'Message changed. Previous ciphertext and recovery retired. Encrypt again.',
    'neutral',
  );
  setStatus(decStatusEl, 'No result for the current message.', 'neutral');
  decodeOutputEl.textContent = '';
  resetWalkthrough();
  clearPipeline();
  clearCanvas(ringMessageEl);
  clearCanvas(ringBlindEl);
  clearCanvas(ringCipherEl);
  clearCanvas(ringRecoveredEl);
  lockAllEquations();
  if (keyPair) {
    setEquationUnlocked('h', true, 'h is on screen ✓');
  }
}

generateButtonEl.addEventListener('click', () => {
    setButtonBusy(generateButtonEl, true, 'Generate Keypair');
    const lines: string[] = [];
    let sawFailure = false;

    keyPair = generateKeyPair((attempt, reason) => {
      const failed = reason.includes('not invertible');
      if (failed) {
        sawFailure = true;
      }
      lines.push(`Attempt ${attempt}: ${reason}${failed ? ' ✗' : ' ✓'}`);
    });

    lines.unshift(
      'Teaching profile: N=443, p=3, q=2048, df=dg=dr=143; ' +
        'f in L(143,142), g and r in L(143,143), following the original HPS coefficient shapes. ' +
        'The N=443 scale and numeral 143 echo official first-round NTRU-443, but this hybrid ' +
        'demo is not ntru-pke-443 and the submitted scheme\'s security estimate does not transfer.',
    );
    if (!sawFailure) {
      lines.push('Retry fallback not exercised. Under this fixed-weight preset, an ordinary session is unlikely to encounter a discarded candidate.');
    }

    keyLogEl.textContent = lines.join('\n');
    setStatus(
      keySummaryEl,
      `Keypair ready in ${keyPair.generationAttempts} attempt(s).`,
      'ok',
    );
    setStatus(decStatusEl, 'Ciphertext invalidated after key regeneration. Re-encrypt to continue.', 'neutral');
    decryptButtonEl.disabled = true;
    tamperButtonEl.disabled = true;
    ciphertext = null;
    messagePoly = null;
    blindingPoly = null;
    resetWalkthrough();
    clearPipeline();
    decodeOutputEl.textContent = '';

    // Equation reveal: h now exists; the rest wait for their inputs.
    lockAllEquations();
    setEquationUnlocked('h', true, 'h is on screen ✓');

    drawRing(ringPublicEl, keyPair.publicKey, 'public');
    drawRing(ringPrivateEl, keyPair.privateKey.f, 'private');
    setButtonBusy(generateButtonEl, false, 'Generate Keypair');
  });

encryptButtonEl.addEventListener('click', () => {
    if (!keyPair) {
      setStatus(encStatusEl, 'Generate a keypair first.', 'warn');
      return;
    }

    const bytes = encoder.encode(messageInputEl.value);
    updateMessageMeta(bytes.length);
    if (bytes.length > maxBytes) {
      messageInputEl.setAttribute('aria-invalid', 'true');
      setStatus(encStatusEl, `Message is too long for N=${NTRU_PARAMS.N}. Max ${maxBytes} bytes.`, 'warn');
      return;
    }
    messageInputEl.removeAttribute('aria-invalid');
    try {
      messagePoly = encodeMessage(bytes, NTRU_PARAMS.N);
    } catch (error) {
      setStatus(encStatusEl, `Encoding failed: ${(error as Error).message}`, 'warn');
      return;
    }

    originalLength = bytes.length;
    const encrypted = encrypt(messagePoly, keyPair.publicKey);
    ciphertext = encrypted.ciphertext;
    blindingPoly = encrypted.blindingPoly;
    resetWalkthrough();
    clearPipeline();

    // Equation reveal: r, m and e are now drawn; identity/recovery still pending.
    setEquationUnlocked('e', true, 'e is on screen ✓');
    setEquationUnlocked('identity', false, '');
    setEquationUnlocked('recover', false, '');

    drawRing(ringMessageEl, messagePoly, 'ternary');
    drawRing(ringBlindEl, encrypted.blindingPoly, 'ternary');
    drawRing(ringCipherEl, ciphertext, 'cipher');

    setStatus(
      encStatusEl,
      `Encoded ${bytes.length} bytes into ${bytes.length * 6} ternary coefficients with ${NTRU_PARAMS.N - bytes.length * 6} zero padding.`,
      'ok',
    );
    setStatus(decStatusEl, 'Ciphertext ready. Click decrypt.', 'neutral');
    decryptButtonEl.disabled = false;
    tamperButtonEl.disabled = false;
    decodeOutputEl.textContent = `Message coefficient profile: ${countCoefficients(messagePoly)}`;
  });

decryptButtonEl.addEventListener('click', () => {
    if (!keyPair || !ciphertext || !messagePoly) {
      setStatus(decStatusEl, 'Encrypt first so there is ciphertext to decrypt.', 'warn');
      return;
    }

    const recovered = decrypt(ciphertext, keyPair.privateKey);
    drawRing(ringRecoveredEl, recovered, 'ternary');
    const walkthrough = renderWalkthrough();
    renderPipeline();

    const diagnosis = diagnoseDecryption(messagePoly, recovered);
    // Equation badges describe this ciphertext's observed result, not a prior run.
    setEquationUnlocked(
      'identity',
      true,
      walkthrough?.congruenceHolds ? 'verified live ✓' : 'congruence broken ✗',
    );
    setEquationUnlocked(
      'recover',
      true,
      diagnosis.matches ? "m' recovered ✓" : "m' mismatch ✗",
    );
    if (diagnosis.matches) {
      const decoded = decodeMessage(recovered, originalLength);
      setStatus(decStatusEl, 'Valid decryption: m recovered exactly.', 'ok');
      decodeOutputEl.textContent = `Recovered text: ${decoder.decode(decoded)}`;
    } else {
      setStatus(
        decStatusEl,
        `Decryption mismatch detected: ${diagnosis.differingCoefficients}/${diagnosis.totalCoefficients} coefficients differ.`,
        'warn',
      );
      decodeOutputEl.textContent =
        'Recovery mismatch observed. This raw construction cannot authenticate whether ciphertext modification caused it.';
    }
  });

tamperButtonEl.addEventListener('click', () => {
  if (!keyPair || !ciphertext || !messagePoly) {
    setStatus(decStatusEl, 'Encrypt first so ciphertext exists before tampering.', 'warn');
    return;
  }

  const tampered = new Int32Array(ciphertext);
  tampered[0] = modPos(tampered[0] + 777, NTRU_PARAMS.q);
  tampered[5] = modPos(tampered[5] + 999, NTRU_PARAMS.q);
  ciphertext = tampered;

  drawRing(ringCipherEl, ciphertext, 'cipher');

  const recoveredTampered = decrypt(ciphertext, keyPair.privateKey);
  drawRing(ringRecoveredEl, recoveredTampered, 'ternary');
  const walkthrough = renderWalkthrough();
  renderPipeline();
  const diagnosis = diagnoseDecryption(messagePoly, recoveredTampered);

  setEquationUnlocked(
    'identity',
    true,
    walkthrough?.congruenceHolds ? 'verified live ✓' : 'congruence broken ✗',
  );
  setEquationUnlocked('recover', true, diagnosis.matches ? "m' recovered ✓" : "m' mismatch ✗");

  setStatus(
    decStatusEl,
    `Tampering demo: ${diagnosis.differingCoefficients}/${diagnosis.totalCoefficients} coefficients now differ.`,
    'warn',
  );
  decodeOutputEl.textContent =
    'Raw ciphertext corruption changed the recovered polynomial. The demo detects that only by retaining and comparing the original plaintext; this scheme has no standalone integrity or authentication check.';
});

const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

let reductionTrace: ReductionStep[] = [];
let reductionIndex = 0;
let latticeScale = 34;
let latticePoints: Vec2[] = [];
let autoTimer: number | null = null;

function drawArrow(
  ctx: CanvasRenderingContext2D,
  ox: number,
  oy: number,
  vx: number,
  vy: number,
  color: string,
  width: number,
): void {
  const tipX = ox + vx * latticeScale;
  const tipY = oy - vy * latticeScale;
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = width;
  ctx.beginPath();
  ctx.moveTo(ox, oy);
  ctx.lineTo(tipX, tipY);
  ctx.stroke();

  const len = Math.hypot(tipX - ox, tipY - oy);
  if (len < 6) {
    return;
  }
  const ux = (tipX - ox) / len;
  const uy = (tipY - oy) / len;
  const head = 9;
  ctx.beginPath();
  ctx.moveTo(tipX, tipY);
  ctx.lineTo(tipX - head * ux + head * 0.55 * uy, tipY - head * uy - head * 0.55 * ux);
  ctx.lineTo(tipX - head * ux - head * 0.55 * uy, tipY - head * uy + head * 0.55 * ux);
  ctx.closePath();
  ctx.fill();
}

function buildLatticePoints(b1: Vec2, b2: Vec2): Vec2[] {
  const halfW = latticeCanvasEl.width / 2 / latticeScale;
  const halfH = latticeCanvasEl.height / 2 / latticeScale;
  const shortest = Math.max(0.5, Math.min(norm(b1), norm(b2)));
  const reach = Math.hypot(halfW, halfH);
  const range = Math.min(80, Math.ceil(reach / shortest) + 2);

  const points: Vec2[] = [];
  for (let i = -range; i <= range; i += 1) {
    for (let j = -range; j <= range; j += 1) {
      const x = i * b1.x + j * b2.x;
      const y = i * b1.y + j * b2.y;
      if (Math.abs(x) <= halfW + 0.01 && Math.abs(y) <= halfH + 0.01) {
        points.push({ x, y });
      }
    }
  }
  return points;
}

function drawLattice(step: ReductionStep): void {
  const ctx = clearCanvas(latticeCanvasEl);
  const ox = latticeCanvasEl.width / 2;
  const oy = latticeCanvasEl.height / 2;

  ctx.fillStyle = '#0b0f18';
  ctx.fillRect(0, 0, latticeCanvasEl.width, latticeCanvasEl.height);

  ctx.strokeStyle = '#2b3241';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(0, oy);
  ctx.lineTo(latticeCanvasEl.width, oy);
  ctx.moveTo(ox, 0);
  ctx.lineTo(ox, latticeCanvasEl.height);
  ctx.stroke();

  for (const p of latticePoints) {
    ctx.fillStyle = '#47526a';
    ctx.beginPath();
    ctx.arc(ox + p.x * latticeScale, oy - p.y * latticeScale, 2.2, 0, Math.PI * 2);
    ctx.fill();
  }

  // Highlight the shortest vector underneath, then draw both basis vectors.
  drawArrow(ctx, ox, oy, step.shortest.x, step.shortest.y, '#9d4edd', 7);
  drawArrow(ctx, ox, oy, step.b1.x, step.b1.y, '#00d4ff', 3);
  drawArrow(ctx, ox, oy, step.b2.x, step.b2.y, '#ff00aa', 3);
}

function formatVec(v: Vec2): string {
  const round = (n: number) => (Number.isInteger(n) ? String(n) : n.toFixed(2));
  return `(${round(v.x)}, ${round(v.y)})`;
}

function renderReductionStep(): void {
  const step = reductionTrace[reductionIndex];
  drawLattice(step);

  const det = Math.abs(step.b1.x * step.b2.y - step.b1.y * step.b2.x);
  const shortNorm = Math.min(step.norms[0], step.norms[1]);
  lllReadout.textContent = [
    `Step ${reductionIndex} / ${reductionTrace.length - 1}`,
    step.description,
    '',
    `b₁ = ${formatVec(step.b1)}    ‖b₁‖ = ${step.norms[0].toFixed(3)}`,
    `b₂ = ${formatVec(step.b2)}    ‖b₂‖ = ${step.norms[1].toFixed(3)}`,
    '',
    `shortest ‖·‖ = ${shortNorm.toFixed(3)}    det = ${det.toFixed(0)} (invariant)`,
  ].join('\n');

  const atEnd = step.done || reductionIndex >= reductionTrace.length - 1;
  setStatus(
    lllStateText,
    atEnd ? 'Basis reduced: b₁ is a shortest lattice vector.' : 'Reduction in progress.',
    atEnd ? 'ok' : 'neutral',
  );
  latticeCanvasEl.setAttribute(
    'aria-label',
    `2D lattice reduction step ${reductionIndex} of ${reductionTrace.length - 1}. ${step.description}. Shortest vector norm ${shortNorm.toFixed(2)}.`,
  );

  lllStep.disabled = atEnd;
  lllStep.textContent = atEnd ? 'Reduced' : 'Apply Reduction Step';
}

function stopAuto(): void {
  if (autoTimer !== null) {
    window.clearInterval(autoTimer);
    autoTimer = null;
  }
  lllAuto.textContent = 'Auto-Reduce';
  lllAuto.setAttribute('aria-pressed', 'false');
}

function startReduction(b1: Vec2, b2: Vec2): void {
  stopAuto();
  reductionTrace = gaussReduce(b1, b2);
  reductionIndex = 0;

  let maxNorm = 1;
  for (const s of reductionTrace) {
    maxNorm = Math.max(maxNorm, s.norms[0], s.norms[1]);
  }
  const halfMin = Math.min(latticeCanvasEl.width, latticeCanvasEl.height) / 2 - 24;
  latticeScale = halfMin / maxNorm;

  const reduced = reductionTrace[reductionTrace.length - 1];
  latticePoints = buildLatticePoints(reduced.b1, reduced.b2);
  renderReductionStep();
}

lllStep.addEventListener('click', () => {
  stopAuto();
  if (reductionIndex < reductionTrace.length - 1) {
    reductionIndex += 1;
    renderReductionStep();
  }
});

lllAuto.addEventListener('click', () => {
  if (autoTimer !== null) {
    stopAuto();
    return;
  }
  if (reductionIndex >= reductionTrace.length - 1) {
    return;
  }
  if (prefersReducedMotion) {
    reductionIndex = reductionTrace.length - 1;
    renderReductionStep();
    return;
  }
  lllAuto.textContent = 'Pause';
  lllAuto.setAttribute('aria-pressed', 'true');
  autoTimer = window.setInterval(() => {
    if (reductionIndex >= reductionTrace.length - 1) {
      stopAuto();
      return;
    }
    reductionIndex += 1;
    renderReductionStep();
  }, 850);
});

lllNew.addEventListener('click', () => {
  const { b1, b2 } = randomBadBasis();
  startReduction(b1, b2);
});

startReduction({ x: 12, y: 2 }, { x: 13, y: 4 });

const empty = new Int32Array(NTRU_PARAMS.N);
drawRing(ringMessageEl, empty, 'ternary', 'Message m');
drawRing(ringBlindEl, empty, 'ternary', 'Blinding r');
drawRing(ringCipherEl, empty, 'cipher', 'Ciphertext e');
drawRing(ringRecoveredEl, empty, 'ternary', "Recovered m'");
drawRing(ringPublicEl, empty, 'public', 'Public key h');
drawRing(ringPrivateEl, empty, 'private', 'Private key f');

for (const canvas of [
  ringPublicEl,
  ringPrivateEl,
  ringMessageEl,
  ringBlindEl,
  ringCipherEl,
  ringRecoveredEl,
]) {
  attachRingInspector(canvas);
}

// ---- Exhibit 3 Part B: honest small NTRU → lattice recovery bridge.
const bridgeAttackBtn = document.querySelector<HTMLButtonElement>('#bridge-attack');
const bridgeNewBtn = document.querySelector<HTMLButtonElement>('#bridge-new');
const bridgeStateEl = document.querySelector<HTMLElement>('#bridge-state');
const bridgeHEl = document.querySelector<HTMLElement>('#bridge-h');
const bridgeSecretEl = document.querySelector<HTMLElement>('#bridge-secret');
const bridgeResultEl = document.querySelector<HTMLElement>('#bridge-result');

let currentBridge: LatticeBridge | null = null;

function fmtVec(v: number[]): string {
  return `[${v.join(', ')}]`;
}

function loadBridge(): void {
  currentBridge = buildLatticeBridge();
  if (bridgeHEl) {
    bridgeHEl.textContent = `h = ${fmtVec(currentBridge.h)}  (N=${currentBridge.N}, q=${currentBridge.q}, p=${currentBridge.p})`;
  }
  if (bridgeSecretEl) {
    bridgeSecretEl.textContent = 'f and g are hidden until you reveal the computed result.';
  }
  if (bridgeResultEl) {
    bridgeResultEl.innerHTML =
      '<p class="bridge-hint">The LLL reduction is already computed but hidden. Press <b>Reveal computed result</b> to display it.</p>';
  }
  if (bridgeStateEl) {
    setStatus(bridgeStateEl, 'A fresh small NTRU key and hidden LLL result are loaded.', 'neutral');
  }
}

function revealBridgeResult(): void {
  if (!currentBridge) {
    loadBridge();
  }
  const b = currentBridge;
  if (!b || !bridgeResultEl) {
    return;
  }
  const pg = b.g.map((x) => x * b.p);
  const row = b.reduced[b.shortestIndex];
  const recFirst = row.slice(0, b.N);
  const recSecond = row.slice(b.N);
  if (!b.found) {
    if (bridgeSecretEl) {
      bridgeSecretEl.textContent = `secret f = ${fmtVec(b.f)}   ·   p·g = ${fmtVec(pg)}`;
    }
    bridgeResultEl.innerHTML = `
      <p class="bridge-hint"><b>LLL did not recover the key in this run.</b> The shortest reduced vector was:</p>
      <p class="bridge-line">shortest = ( ${fmtVec(recFirst)} ‖ ${fmtVec(recSecond)} )</p>
      <p class="bridge-hint">It was checked against every sign and cyclic rotation of (p·g ‖ f), and no match was found. Generate another tiny instance to try again.</p>`;
    if (bridgeStateEl) {
      setStatus(bridgeStateEl, 'Result revealed: no matching private-key vector was found.', 'neutral');
    }
    return;
  }
  const rotNote =
    b.recovery.rotation === 0 && b.recovery.sign === 1
      ? 'an exact match'
      : `${b.recovery.sign === -1 ? 'negated and ' : ''}cyclically rotated by ${b.recovery.rotation} — still a valid private key`;

  if (bridgeSecretEl) {
    bridgeSecretEl.textContent = `secret f = ${fmtVec(b.f)}   ·   p·g = ${fmtVec(pg)}`;
  }
  bridgeResultEl.innerHTML = `
    <p class="bridge-win"><b>LLL recovered the key.</b> The shortest vector in the public lattice is:</p>
    <p class="bridge-line">recovered = ( ${fmtVec(recFirst)} ‖ ${fmtVec(recSecond)} )</p>
    <p class="bridge-line bridge-key">= ( p·g ‖ f ), ${rotNote}</p>
    <p class="bridge-hint">The right half <em>is</em> the private key <b>f</b> (up to the rotation/sign symmetry). The lattice was built only from public <b>h</b>, yet reduction found a useful short private-key vector in this tiny instance. Larger constructions require a separate attack analysis; this demo does not assign one to its N=443 profile.</p>`;
  if (bridgeStateEl) {
    setStatus(bridgeStateEl, 'Result revealed: the short vector is the private key.', 'ok');
  }
}

if (bridgeAttackBtn) {
  bridgeAttackBtn.addEventListener('click', revealBridgeResult);
}
if (bridgeNewBtn) {
  bridgeNewBtn.addEventListener('click', loadBridge);
}
loadBridge();

// ---- The Challenge: student-written Python, drawn once with the rest of the page.
const challenge = document.getElementById('challenge');
if (challenge) {
  mountNtruChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}
