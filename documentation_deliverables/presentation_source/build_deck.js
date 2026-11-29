// Build SecureVault presentation deck: 7 slides (pptxgenjs, structured: theme + layouts + sections)
const path = require("path");
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa");

const SKILL = process.argv[2];
const OUT = process.argv[3];
const { applyTheme } = require(path.join(SKILL, "scripts", "apply_theme.js"));

const HEX = {
  ink: "0F172A", white: "FFFFFF", deep: "134E4A", mist: "F1F5F9",
  teal: "0D9488", amber: "F59E0B", red: "DC2626", green: "16A34A",
  slate: "64748B", night: "1E293B",
};
const THEME = {
  name: "SecureVault Ink",
  headFontFace: "Cambria",
  bodyFontFace: "Calibri",
  colors: {
    dk1: HEX.ink, lt1: HEX.white, dk2: HEX.deep, lt2: HEX.mist,
    accent1: HEX.teal, accent2: HEX.amber, accent3: HEX.red, accent4: HEX.green,
    accent5: HEX.slate, accent6: HEX.night, hlink: HEX.teal, folHlink: HEX.slate,
  },
};

async function icon(Comp, color = "#FFFFFF", size = 256) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(Comp, { color, size }));
  const buf = await sharp(Buffer.from(svg)).resize(size, size).png().toBuffer();
  return "image/png;base64," + buf.toString("base64");
}

(async () => {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_16x9"; // 10 x 5.625
  pres.title = "SecureVault: CP-ABE Document Locker";
  pres.author = "Abdullah Khan (24i-2034), Syed Ali Zaidi (24i-2098), Maryam Imran (24i-2070)";
  pres.subject = "CS-3002 Information Security - Topic 12";
  pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
  const C = pres.SchemeColor;

  // ---------------- Layouts ----------------
  pres.defineSlideMaster({
    title: "TITLE_DARK",
    background: { color: C.text1 },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 1.55, w: 8.8, h: 1.1, fontSize: 48, bold: true, color: C.background1, align: "left", valign: "bottom", margin: 0 }, text: "" } },
      { placeholder: { options: { name: "body", type: "body", x: 0.6, y: 2.75, w: 8.8, h: 0.9, fontSize: 20, color: C.accent1, align: "left", valign: "top", margin: 0 }, text: "" } },
    ],
  });
  pres.defineSlideMaster({
    title: "CONTENT",
    background: { color: C.background1 },
    margin: [0.5, 0.5, 0.5, 0.5],
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.5, y: 0.3, w: 9.0, h: 0.75, fontSize: 30, bold: true, color: C.text1, align: "left", valign: "middle", margin: 0 }, text: "" } },
      { text: { text: "SecureVault  ·  CS-3002 Topic 12", options: { x: 0.5, y: 5.2, w: 5, h: 0.3, fontSize: 10, color: C.accent5, margin: 0, isTextBox: true } } },
    ],
    slideNumber: { x: 9.0, y: 5.2, w: 0.5, h: 0.3, fontSize: 10, color: C.accent5, align: "right" },
  });
  pres.defineSlideMaster({
    title: "CLOSING_DARK",
    background: { color: C.text1 },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.5, y: 0.3, w: 9.0, h: 0.75, fontSize: 30, bold: true, color: C.background1, align: "left", valign: "middle", margin: 0 }, text: "" } },
    ],
    slideNumber: { x: 9.0, y: 5.2, w: 0.5, h: 0.3, fontSize: 10, color: C.accent5, align: "right" },
  });

  // ---------------- Icons ----------------
  const I = {};
  const iconSpecs = {
    lock: fa.FaLock, db: fa.FaDatabase, admin: fa.FaUserSecret, users: fa.FaUsers, key: fa.FaKey,
    shield: fa.FaShieldAlt, merge: fa.FaRandom, pen: fa.FaPenFancy, bolt: fa.FaBolt, history: fa.FaHistory,
    clock: fa.FaStopwatch, userlock: fa.FaUserLock, cloud: fa.FaCloud, server: fa.FaServer,
    desktop: fa.FaDesktop, file: fa.FaFileAlt, flask: fa.FaFlask, check: fa.FaCheck, times: fa.FaTimes,
    bug: fa.FaBug, play: fa.FaPlay,
  };
  for (const [k, Comp] of Object.entries(iconSpecs)) I[k] = await icon(Comp);

  // Motif: white icon inside a filled circle
  function circleIcon(slide, img, x, y, d, fill, name) {
    slide.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: fill }, line: { color: fill }, objectName: name + " circle" });
    const pad = d * 0.27;
    slide.addImage({ data: img, x: x + pad, y: y + pad, w: d - 2 * pad, h: d - 2 * pad, objectName: name + " icon", altText: name });
  }
  const card = (slide, x, y, w, h, fill, name) =>
    slide.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: 0.08, fill: { color: fill }, line: { color: fill }, objectName: name });
  const T = (slide, text, opts) => slide.addText(text, Object.assign({ isTextBox: true, margin: 0, valign: "top" }, opts));


  // Small helpers used by several slides
  const label = (slide, text, x, y, w, color) =>
    T(slide, text, { x, y, w, h: 0.28, fontSize: 11, bold: true, color: color || C.accent1, charSpacing: 2 });
  const pill = (slide, text, x, y, w, fill, name, fs) => {
    slide.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h: 0.3, rectRadius: 0.08, fill: { color: fill }, line: { color: fill }, objectName: name });
    T(slide, text, { x, y, w, h: 0.3, fontSize: fs || 11, bold: true, color: C.background1, align: "center", valign: "middle" });
  };
  const chip = (slide, text, x, y, w, fill, fc, name) => {
    slide.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h: 0.46, rectRadius: 0.08, fill: { color: fill }, line: { color: fill }, objectName: name });
    T(slide, text, { x: x + 0.08, y, w: w - 0.16, h: 0.46, fontSize: 12, bold: true, color: fc, align: "center", valign: "middle" });
  };
  const rarrow = (slide, x, y, name, color) =>
    slide.addShape(pres.shapes.RIGHT_ARROW, { x, y, w: 0.24, h: 0.24, fill: { color: color || C.accent5 }, line: { color: color || C.accent5 }, objectName: name });
  const darrow = (slide, x, y, name) =>
    slide.addShape(pres.shapes.DOWN_ARROW, { x, y, w: 0.24, h: 0.2, fill: { color: C.accent5 }, line: { color: C.accent5 }, objectName: name });

  // =========================================================
  // 1. Title
  // =========================================================
  pres.addSection({ title: "Opening" });
  let s = pres.addSlide({ masterName: "TITLE_DARK", sectionTitle: "Opening" });
  s.addText("SecureVault", { placeholder: "title" });
  s.addText("Fine-grained access control with Ciphertext-Policy Attribute-Based Encryption", { placeholder: "body" });
  circleIcon(s, I.lock, 0.6, 0.55, 0.85, C.accent1, "Vault");
  T(s, "Abdullah Khan (24i-2034)  ·  Syed Ali Zaidi (24i-2098)  ·  Maryam Imran (24i-2070)", { x: 0.6, y: 4.3, w: 8.8, h: 0.35, fontSize: 14, color: C.background1 });
  T(s, "CS-3002 Information Security  ·  Topic 12  ·  November 2026", { x: 0.6, y: 4.7, w: 8.8, h: 0.3, fontSize: 12, color: C.accent5 });
  s.addNotes("Open with the one-line idea: in SecureVault the file itself carries its access rule, and the maths decides who can open it, not the server. Introduce the team and who covers which part: core crypto (slides 2-3), architecture and key lifecycle (slide 4), security evaluation and demo (slides 5-7).");

  // =========================================================
  // 2. Problem, idea and the required policy
  // =========================================================
  pres.addSection({ title: "Problem & idea" });
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Problem & idea" });
  s.addText("The file carries its own access rule", { placeholder: "title" });
  label(s, "THE PROBLEM TODAY", 0.5, 1.2, 4.3, C.accent3);
  const probs = [
    [I.db, "Stolen database or backup", "Access checks live in code; data on disk is readable"],
    [I.admin, "Curious or rogue admin", "Whoever runs the server can bypass role checks"],
    [I.users, "Groups don't fit PKI", "N readers means N encrypted copies or one shared key"],
  ];
  probs.forEach(([img, h, d], i) => {
    const y = 1.58 + i * 0.78;
    circleIcon(s, img, 0.5, y, 0.55, C.text1, h);
    T(s, h, { x: 1.2, y: y - 0.04, w: 3.6, h: 0.3, fontSize: 15, bold: true, color: C.text1 });
    T(s, d, { x: 1.2, y: y + 0.27, w: 3.6, h: 0.3, fontSize: 12, color: C.accent5 });
  });
  card(s, 0.5, 4.0, 4.3, 0.95, C.accent1, "Idea card");
  T(s, [
    { text: "OUR IDEA  ", options: { bold: true, color: C.text1, charSpacing: 2 } },
    { text: "encrypt each file under its policy, so only keys with matching attributes can decrypt it", options: { color: C.background1 } },
  ], { x: 0.7, y: 4.0, w: 3.95, h: 0.95, fontSize: 13, valign: "middle" });

  card(s, 5.1, 1.2, 4.4, 3.75, C.background2, "Policy card");
  label(s, "REQUIRED POLICY (EMBEDDED IN EVERY FILE)", 5.3, 1.35, 4.1);
  T(s, "(Role:Engineer OR Role:Manager)\nAND Clearance:Level-3", { x: 5.3, y: 1.68, w: 4.1, h: 0.62, fontSize: 13, bold: true, color: C.text1, fontFace: "Courier New" });
  const people = [
    ["Alice", "Engineer · Level-3", true],
    ["Charlie", "Manager · Level-3", true],
    ["Bob", "Student · Level-3", false],
    ["David", "Engineer · Level-2", false],
  ];
  people.forEach(([n, a, ok], i) => {
    const y = 2.45 + i * 0.6;
    card(s, 5.3, y, 4.0, 0.5, C.background1, n + " row");
    T(s, n, { x: 5.45, y, w: 0.95, h: 0.5, fontSize: 14, bold: true, color: C.text1, valign: "middle" });
    T(s, a, { x: 6.4, y, w: 1.75, h: 0.5, fontSize: 12, color: C.accent5, valign: "middle" });
    pill(s, ok ? "OPENS" : "DENIED", 8.2, y + 0.1, 0.98, ok ? C.accent4 : C.accent3, n + " verdict");
  });
  s.addNotes("Why RBAC is not enough: it is a software check over data stored in readable form, so a stolen backup or a rogue admin bypasses it. Our answer is CP-ABE: the policy is baked into the ciphertext and the user's attributes into their key. Walk the policy as a tree: AND at the root, OR over the two roles, plus the clearance leaf. Bob fails the OR branch (Student); David fails the clearance leaf (Level-2). The server never evaluates this tree to grant access; decryption simply fails for Bob and David.");

  // =========================================================
  // 3. How it works: BSW07 + hybrid encryption
  // =========================================================
  pres.addSection({ title: "How it works" });
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "How it works" });
  s.addText("ABE locks the key, AES-GCM locks the file", { placeholder: "title" });
  label(s, "BSW07 CP-ABE · FOUR ALGORITHMS", 0.5, 1.2, 4.6);
  const algs = [
    ["1", "Setup", "Authority creates public key PK and master key MK"],
    ["2", "KeyGen", "MK + attributes → private key blinded by random r"],
    ["3", "Encrypt", "PK + policy → ciphertext holding secret shares"],
    ["4", "Decrypt", "Pairings recombine shares only if attributes satisfy it"],
  ];
  algs.forEach(([n, h, d], i) => {
    const y = 1.6 + i * 0.66;
    s.addShape(pres.shapes.OVAL, { x: 0.5, y, w: 0.46, h: 0.46, fill: { color: C.text1 }, line: { color: C.text1 }, objectName: h + " number" });
    T(s, n, { x: 0.5, y, w: 0.46, h: 0.46, fontSize: 15, bold: true, color: C.background1, align: "center", valign: "middle" });
    T(s, h, { x: 1.12, y: y - 0.04, w: 3.9, h: 0.28, fontSize: 14, bold: true, color: C.text1 });
    T(s, d, { x: 1.12, y: y + 0.23, w: 3.9, h: 0.28, fontSize: 12, color: C.accent5 });
  });

  label(s, "HYBRID ENCRYPTION (KEM / DEM)", 5.4, 1.2, 4.1);
  chip(s, "Random group element M", 5.4, 1.58, 4.1, C.background2, C.text1, "M");
  darrow(s, 7.33, 2.08, "down1");
  chip(s, "CP-ABE encrypt M under the policy → CT", 5.4, 2.32, 4.1, C.accent1, C.background1, "ABE");
  darrow(s, 7.33, 2.82, "down2");
  chip(s, "AES-256 key = SHA-256(M)", 5.4, 3.06, 4.1, C.background2, C.text1, "K");
  darrow(s, 7.33, 3.56, "down3");
  chip(s, "AES-256-GCM encrypt file + 128-bit tag", 5.4, 3.8, 4.1, C.text1, C.background1, "AES");

  card(s, 0.5, 4.42, 9.0, 0.55, C.text1, "Collusion callout");
  T(s, [
    { text: "Why users can't pool keys: ", options: { bold: true, color: C.accent2 } },
    { text: "every component of a key shares that user's random r, so pieces from two users never cancel out.", options: { color: C.background1 } },
  ], { x: 0.7, y: 4.42, w: 8.7, h: 0.55, fontSize: 13, valign: "middle" });
  s.addNotes("We did not write any primitive ourselves: BSW07 comes from Charm-Crypto (CPabe_BSW07) over the BN254 pairing curve (about 100-bit security today), AES-GCM and PBKDF2 from PyCryptodome. Pairings can only encrypt a group element, not a PDF, so we use KEM/DEM: CP-ABE protects a random element M, its SHA-256 hash is the AES-256 key, and AES-GCM encrypts the document with an authentication tag so tampering is detected. Encrypting 1 MB takes about 28 ms; nothing in plaintext is ever stored. Collusion: decryption computes e(g,g)^(r*s) by Lagrange interpolation, and r is unique per user, so merged keys fail.");

  // =========================================================
  // 4. Architecture and key lifecycle
  // =========================================================
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "How it works" });
  s.addText("Architecture and key lifecycle", { placeholder: "title" });
  const tiers = [
    [I.desktop, "Browser", "React 19 + Vite · Vercel", "Locker · Attack Lab · Admin · walkthrough", C.background2, C.text1],
    [I.server, "API + Trusted Authority", "Flask · Docker · Railway", "BSW07 · AES-GCM · PBKDF2 · HMAC audit", C.text1, C.background1],
    [I.db, "Untrusted storage", "SQLite + encrypted blobs", "Only ciphertext and wrapped keys", C.background2, C.text1],
  ];
  tiers.forEach(([img, h, sub, d, fill, fc], i) => {
    const x = 0.5 + i * 3.1;
    card(s, x, 1.2, 2.8, 1.5, fill, h + " tier");
    circleIcon(s, img, x + 0.18, 1.35, 0.45, C.accent1, h);
    T(s, h, { x: x + 0.75, y: 1.35, w: 2.0, h: 0.45, fontSize: 14, bold: true, color: fc, valign: "middle" });
    T(s, sub, { x: x + 0.18, y: 1.88, w: 2.5, h: 0.28, fontSize: 11, italic: true, color: fill === C.text1 ? C.accent1 : C.accent5 });
    T(s, d, { x: x + 0.18, y: 2.17, w: 2.5, h: 0.45, fontSize: 12, color: fc });
    if (i < 2) rarrow(s, x + 2.83, 1.83, "tier arrow " + i, C.accent2);
  });
  const lanes = [
    ["CHANGING ATTRIBUTES", [["Admin sets David to Level-3", C.background2, C.text1], ["Next login issues key v2", C.background2, C.text1], ["David can now decrypt", C.accent4, C.background1]]],
    ["REVOCATION WITH EPOCHS", [["Admin advances Epoch 1 → 2", C.background2, C.text1], ["Files re-encrypted with Epoch:2", C.background2, C.text1], ["Old keys fail the pairing", C.accent3, C.background1]]],
  ];
  lanes.forEach(([lab, steps], li) => {
    const y = 2.98 + li * 1.0;
    label(s, lab, 0.5, y, 5);
    steps.forEach(([txt, fill, fc], si) => {
      const x = 0.5 + si * 3.1;
      chip(s, txt, x, y + 0.32, 2.8, fill, fc, lab + " step " + si);
      if (si < 2) rarrow(s, x + 2.83, y + 0.43, lab + " arrow " + si);
    });
  });
  s.addNotes("Browser talks HTTPS with a bearer token to the Flask API. The CryptoService is the Trusted Authority: it holds the master key in memory and issues user keys. Storage is treated as untrusted: steal it and you get ciphertext, password hashes and password-wrapped keys. Five REST blueprints: auth, documents, admin, audit, attacks. Changing attributes: admins never see passwords; the user's own password wraps the new key at their next login. Revocation: Epoch is just another attribute in every policy, so advancing it and re-encrypting makes old keys mathematically useless without regenerating the master key. Plaintext a user already downloaded is out of scope.");

  // =========================================================
  // 5. Threat model + Attack Lab
  // =========================================================
  pres.addSection({ title: "Security evaluation" });
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Security evaluation" });
  s.addText("Threat model, and six real attacks blocked", { placeholder: "title" });
  label(s, "WHO WE TRUST", 0.5, 1.2, 4.2);
  const hdr = (t) => ({ text: t, options: { bold: true, color: HEX.white, fill: { color: HEX.ink } } });
  s.addTable([
    [hdr("Party"), hdr("Trust"), hdr("Assumption")],
    ["Trusted Authority", "Full", "Issues keys honestly"],
    ["Server & storage", "Honest-but-curious", "May read or leak all it stores"],
    ["Admin", "Attributes only", "Never learns passwords"],
    ["Users", "Malicious", "Collude, keep old keys, tamper"],
  ], { x: 0.5, y: 1.52, w: 4.25, colW: [1.25, 1.25, 1.75], fontSize: 11, color: HEX.ink, border: { type: "solid", pt: 0.75, color: "CBD5E1" }, fill: { color: HEX.white }, valign: "middle", rowH: 0.4, margin: 0.05, objectName: "Trust table" });
  card(s, 0.5, 3.68, 4.25, 1.28, C.text1, "Guarantees card");
  T(s, [
    { text: "GUARANTEED  ", options: { bold: true, color: C.accent1 } },
    { text: "policy confidentiality, collusion resistance, tamper detection, revocation", options: { color: C.background1, breakLine: true } },
    { text: "OUT OF SCOPE  ", options: { bold: true, color: C.accent2 } },
    { text: "takeover of the running authority; files already downloaded", options: { color: C.background1 } },
  ], { x: 0.68, y: 3.74, w: 3.95, h: 1.16, fontSize: 11.5, valign: "middle", paraSpaceAfter: 4 });

  label(s, "ATTACK LAB · RUNS LIVE IN THE APP", 5.0, 1.2, 4.5);
  const attacks = [
    [I.merge, "Collusion", "pairing mismatch"],
    [I.pen, "Policy tampering", "pairing mismatch"],
    [I.bolt, "Bit-flip", "4 / 4 detected"],
    [I.history, "Revoked key", "old key denied"],
    [I.userlock, "Brute force", "locked after 5"],
    [I.clock, "Timing leak", "gap 26 → 0.6 ms"],
  ];
  attacks.forEach(([img, h, r], i) => {
    const x = 5.0 + (i % 2) * 2.27, y = 1.52 + Math.floor(i / 2) * 1.16;
    card(s, x, y, 2.17, 1.04, C.background2, h + " card");
    circleIcon(s, img, x + 0.14, y + 0.12, 0.4, C.text1, h);
    T(s, h, { x: x + 0.62, y: y + 0.12, w: 1.5, h: 0.4, fontSize: 13, bold: true, color: C.text1, valign: "middle" });
    pill(s, "BLOCKED · " + r, x + 0.14, y + 0.62, 1.89, C.accent4, h + " result", 10);
  });
  s.addNotes("Threat model: be explicit; examiners like a clear boundary. Storage compromise is covered: an attacker gets ciphertext and wrapped keys. A live compromise of the authority process is not: it holds MK in RAM, which production would move to an HSM or KMS. Decryption is server-side, so the server sees plaintext transiently. Attack Lab: any logged-in user can press Run all. Every attack runs real Charm/AES/PBKDF2 code against a throw-away sandbox authority, so no real keys are touched, and each run is written to the audit chain. Collusion is the ABE-specific one: the merged key has the right labels but the wrong randomness. Bit-flip: AES-GCM's tag catches all 4 flips. Brute force: lockout after 5 guesses (HTTP 429), PBKDF2 is about 61,000x slower than plain SHA-256. Timing: unknown usernames now run the same dummy PBKDF2.");

  // =========================================================
  // 6. Cost, trade-offs and review fixes
  // =========================================================
  s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Security evaluation" });
  s.addText("What security costs, and what our review fixed", { placeholder: "title" });
  s.addChart(pres.charts.BAR, [{
    name: "Latency (ms)",
    labels: ["Denied decrypt", "KeyGen (2 attrs)", "PBKDF2 key unwrap", "Encrypt 1 MB", "Authorized decrypt"],
    values: [2.4, 5.0, 13.0, 28.5, 154.4],
  }], {
    x: 0.5, y: 1.2, w: 4.9, h: 3.78, barDir: "bar",
    chartColors: [HEX.teal], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: HEX.ink, dataLabelFontSize: 11, dataLabelFontFace: "+mn-lt",
    showTitle: true, title: "Measured latency (ms, mean of 5)", titleFontSize: 13, titleColor: HEX.ink, titleFontFace: "+mn-lt",
    catAxisLabelColor: HEX.slate, catAxisLabelFontSize: 11, catAxisLabelFontFace: "+mn-lt",
    valAxisLabelColor: HEX.slate, valAxisLabelFontSize: 10, valAxisLabelFontFace: "+mn-lt", valAxisMinVal: 0, valAxisMaxVal: 180, valAxisMajorUnit: 45,
    valGridLine: { color: "E2E8F0", size: 0.5 }, catGridLine: { style: "none" }, showLegend: false, objectName: "Latency chart",
  });
  label(s, "TRADE-OFFS", 5.7, 1.2, 3.8);
  const tradeoffs = [
    ["PBKDF2 100k iterations", "Far harder cracking for +13 ms per key unwrap"],
    ["Richer policies", "Decrypt time grows with every attribute leaf"],
    ["Real revocation", "Re-encrypt each file (~0.2 s) and reissue keys"],
  ];
  tradeoffs.forEach(([h, d], i) => {
    const y = 1.5 + i * 0.56;
    T(s, h, { x: 5.7, y, w: 3.8, h: 0.27, fontSize: 13, bold: true, color: C.text1 });
    T(s, d, { x: 5.7, y: y + 0.26, w: 3.8, h: 0.27, fontSize: 11.5, color: C.accent5 });
  });
  card(s, 5.7, 3.24, 3.8, 1.74, C.text1, "Fixed card");
  label(s, "FOUND AND FIXED", 5.88, 3.34, 3.5, C.accent2);
  T(s, [
    { text: "Open sign-up as admin → authority-only enrolment", options: { bullet: { indent: 12 }, breakLine: true } },
    { text: "Forged keys gave HTTP 500 → clean 403", options: { bullet: { indent: 12 }, breakLine: true } },
    { text: "Unverified downloads → SHA-256 + pinned versions", options: { bullet: { indent: 12 } } },
  ], { x: 5.88, y: 3.66, w: 3.55, h: 1.22, fontSize: 11.5, color: C.background1, paraSpaceAfter: 5 });
  s.addNotes("Numbers come from tests/benchmark_performance.py on our laptop under WSL. Authorized decryption is slowest because of the pairings plus the integrity check; denied decryption is fast because Charm prunes the policy tree before any pairing, which reveals nothing the user doesn't learn from the denial anyway. Trade-offs: PBKDF2 iterations (security vs login latency), policy size (expressiveness vs decrypt time), and revocation (real security vs re-encryption work). Review findings: open self-registration made the whole policy meaningless because users picked their own attributes; Charm 0.63 raised InvalidCiphertext for forged keys and our code didn't catch it; and the Docker build downloaded PBC without verification, now pinned by SHA-256 with Charm pinned to a tested commit. Full list of implementation hurdles: report section 29.");

  // =========================================================
  // 7. Live demo, limits and questions
  // =========================================================
  pres.addSection({ title: "Demo & close" });
  s = pres.addSlide({ masterName: "CLOSING_DARK", sectionTitle: "Demo & close" });
  s.addText("Live demo, then questions", { placeholder: "title" });
  label(s, "LIVE AT SECUREVAULT-NINE-RHO.VERCEL.APP", 0.5, 1.2, 5.3);
  const demo = [
    ["alice", "opens the confidential file", C.accent4],
    ["david", "same file → Access Denied (Level-2)", C.accent3],
    ["admin", "raises David to Level-3", C.accent5],
    ["david", "logs in again → key v2 → file opens", C.accent4],
    ["anyone", "Attack Lab → Run all → 6 / 6 blocked", C.accent1],
  ];
  demo.forEach(([who, what, col], i) => {
    const y = 1.58 + i * 0.62;
    s.addShape(pres.shapes.OVAL, { x: 0.5, y, w: 0.44, h: 0.44, fill: { color: col }, line: { color: col }, objectName: "Demo step " + (i + 1) });
    T(s, String(i + 1), { x: 0.5, y, w: 0.44, h: 0.44, fontSize: 14, bold: true, color: C.background1, align: "center", valign: "middle" });
    T(s, [{ text: who + "  ", options: { bold: true, color: C.accent1, fontFace: "Courier New" } }, { text: what, options: { color: C.background1 } }],
      { x: 1.1, y, w: 4.8, h: 0.44, fontSize: 14, valign: "middle" });
  });
  T(s, "Questions?", { x: 6.3, y: 1.15, w: 3.2, h: 0.75, fontSize: 36, bold: true, color: C.accent2, fontFace: "Cambria" });
  T(s, "75 automated tests · 6 / 6 attacks blocked", { x: 6.3, y: 1.92, w: 3.2, h: 0.3, fontSize: 12, color: C.background1 });
  T(s, "github.com/i242034-star/securevault", { x: 6.3, y: 2.24, w: 3.25, h: 0.3, fontSize: 11, bold: true, color: C.background1 });
  label(s, "KNOWN LIMITS → NEXT STEP", 6.3, 2.8, 3.2, C.accent5);
  T(s, [
    { text: "Authority in the API → HSM / cloud KMS", options: { bullet: { indent: 12 }, breakLine: true } },
    { text: "BN254 ≈ 100-bit → BLS12-381 (128-bit)", options: { bullet: { indent: 12 }, breakLine: true } },
    { text: "Free hosting resets uploads → persistent DB", options: { bullet: { indent: 12 } } },
  ], { x: 6.3, y: 3.12, w: 3.25, h: 1.1, fontSize: 11.5, color: C.background1, paraSpaceAfter: 4 });
  s.addNotes("Demo on https://securevault-nine-rho.vercel.app (frontend on Vercel, API on Railway). A minute before presenting, open https://securevault-backend-production-8c4610c9.up.railway.app/api/health so the server is awake. Demo passwords: alice Alice@2026!, david David@2026!, admin Admin@2026! (also shown on the login page). Order matters: show David's denial before the attribute change so the flip is visible. If the network fails, use the localhost build (backend in WSL, frontend npm run dev). Finish with the audit log's Verify Chain Integrity button. Then close on the honest limits and open Q&A. Likely questions: why CP-ABE over KP-ABE (the data owner chooses the policy at encryption time); how collusion resistance works (per-user r); what if the server is compromised (stolen storage yes, live authority no); why not decrypt in the browser (pairing cost and key handling on the client).");

  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log("written", OUT);
})().catch((e) => { console.error(e); process.exit(1); });
