/* ==========================================================================
   SHADOWVAULT // SNH-WD-03 — Zero-Trust Personal Data Demo
   Vanilla JavaScript, Web Crypto API (SHA-256), Offline Queue, Animations
   ========================================================================== */

(() => {
  'use strict';

  // --------------------------------------------------------------------------
  // Constants & Sample Data
  // --------------------------------------------------------------------------
  const LOAN_MIN_SALARY_INR = 30000;

  const SAMPLE_DOSSIER = {
    name: 'Aarav Sharma',
    dob: '1998-05-14',
    phone: '9876543210',
    aadhaar: '451289341234',
    salary: '85000',
  };

  const TASK_LABELS = {
    age: 'Verify I am 18+',
    loan: 'Check loan eligibility',
    identity: 'Verify my identity',
  };

  const DECISION_COPY = {
    datashadow: {
      age: 'Computed LOCALLY because Date of Birth is MEDIUM sensitivity — age check (18+) executes on-device; only {"is_adult": boolean} leaves.',
      loan: 'Computed LOCALLY because Monthly Salary is HIGH sensitivity — eligibility rule (>= ₹30,000/mo) executes on-device; raw income never leaves.',
      identity: 'Computed LOCALLY because Aadhaar is HIGH sensitivity — SHA-256 hash is derived on-device via Web Crypto; raw UIDAI number stays sealed.',
    },
    traditional: {
      age: 'Transmitted to SERVER — Traditional app sends all 5 raw dossier fields over the network just to verify 18+ age.',
      loan: 'Transmitted to SERVER — Traditional app sends raw Name, DOB, Phone, Aadhaar, and Salary to the backend for loan underwriting.',
      identity: 'Transmitted to SERVER — Traditional app transmits your unhashed 12-digit Aadhaar and full PII over the wire.',
    },
  };

  // --------------------------------------------------------------------------
  // State
  // --------------------------------------------------------------------------
  const state = {
    mode: 'traditional', // 'traditional' | 'datashadow'
    task: 'age',         // 'age' | 'loan' | 'identity'
    isOffline: false,
    isBusy: false,
    offlineQueue: [],
    typewriterTimer: null,
    activeRunToken: 0,
  };

  // --------------------------------------------------------------------------
  // DOM References
  // --------------------------------------------------------------------------
  const el = {
    nameInput: document.getElementById('nameInput'),
    dobInput: document.getElementById('dobInput'),
    phoneInput: document.getElementById('phoneInput'),
    aadhaarInput: document.getElementById('aadhaarInput'),
    salaryInput: document.getElementById('salaryInput'),

    nameError: document.getElementById('nameError'),
    dobError: document.getElementById('dobError'),
    phoneError: document.getElementById('phoneError'),
    aadhaarError: document.getElementById('aadhaarError'),
    salaryError: document.getElementById('salaryError'),

    aadhaarMasked: document.getElementById('aadhaarMasked'),
    loadSampleBtn: document.getElementById('loadSampleBtn'),
    clearFormBtn: document.getElementById('clearFormBtn'),

    taskBtns: Array.from(document.querySelectorAll('.task-btn')),
    modeTraditionalBtn: document.getElementById('modeTraditionalBtn'),
    modeDataShadowBtn: document.getElementById('modeDataShadowBtn'),
    sendBtn: document.getElementById('sendBtn'),
    sendSubLabel: document.getElementById('sendSubLabel'),

    executionDecision: document.getElementById('executionDecision'),
    decisionBadge: document.getElementById('decisionBadge'),
    decisionText: document.getElementById('decisionText'),

    offlineToggleBtn: document.getElementById('offlineToggleBtn'),
    offlineToggleText: document.getElementById('offlineToggleText'),
    queueBadge: document.getElementById('queueBadge'),
    queueCount: document.getElementById('queueCount'),

    pipeStatusText: document.getElementById('pipeStatusText'),
    userNodeSub: document.getElementById('userNodeSub'),
    hackerNode: document.getElementById('hackerNode'),
    hackerNodeSub: document.getElementById('hackerNodeSub'),
    serverNodeSub: document.getElementById('serverNodeSub'),
    localComputePill: document.getElementById('localComputePill'),
    queuedOutboxPill: document.getElementById('queuedOutboxPill'),
    dataPacket: document.getElementById('dataPacket'),
    packetTag: document.getElementById('packetTag'),

    exposurePercent: document.getElementById('exposurePercent'),
    fieldsLeakedDisplay: document.getElementById('fieldsLeakedDisplay'),
    activeRunLeaked: document.getElementById('activeRunLeaked'),
    exposureProgressBar: document.getElementById('exposureProgressBar'),
    exposureBarFill: document.getElementById('exposureBarFill'),

    hackerTerminalPanel: document.getElementById('hackerTerminalPanel'),
    hackerModePill: document.getElementById('hackerModePill'),
    hackerVerdictBanner: document.getElementById('hackerVerdictBanner'),
    terminalCommand: document.getElementById('terminalCommand'),
    hackerOutput: document.getElementById('hackerOutput'),

    serverHttpBadge: document.getElementById('serverHttpBadge'),
    serverPayloadCode: document.getElementById('serverPayloadCode'),
    serverResponseCode: document.getElementById('serverResponseCode'),

    auditLogBody: document.getElementById('auditLogBody'),
    clearLogBtn: document.getElementById('clearLogBtn'),
  };

  const fieldBoxes = {
    name: document.querySelector('.field-box[data-field="name"]'),
    dob: document.querySelector('.field-box[data-field="dob"]'),
    phone: document.querySelector('.field-box[data-field="phone"]'),
    aadhaar: document.querySelector('.field-box[data-field="aadhaar"]'),
    salary: document.querySelector('.field-box[data-field="salary"]'),
  };

  // --------------------------------------------------------------------------
  // Utility Helpers
  // --------------------------------------------------------------------------
  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function formatTimestamp(date = new Date()) {
    return date.toTimeString().slice(0, 8);
  }

  function stripNonDigits(value) {
    return String(value || '').replace(/\D/g, '');
  }

  function formatMaskedAadhaar(raw) {
    const digits = stripNonDigits(raw);
    if (!digits.length) {
      return 'XXXX-XXXX-XXXX';
    }
    const last4 = digits.slice(-4).padStart(4, 'X');
    return `XXXX-XXXX-${last4}`;
  }

  function calculateAge(dobString) {
    const parts = String(dobString).split('-').map(Number);
    if (parts.length !== 3 || parts.some(Number.isNaN)) return -1;
    const [year, month, day] = parts;
    const today = new Date();
    let age = today.getFullYear() - year;
    const mDiff = (today.getMonth() + 1) - month;
    if (mDiff < 0 || (mDiff === 0 && today.getDate() < day)) {
      age -= 1;
    }
    return age;
  }

  // SHA-256 via Web Crypto API with pure-JS fallback if subtle is unavailable
  async function sha256Hex(message) {
    const encoder = new TextEncoder();
    const data = encoder.encode(message);

    if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function') {
      const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
    }

    return sha256Fallback(data);
  }

  // Pure-JS SHA-256 fallback (for restricted file:// environments without subtle)
  function sha256Fallback(bytes) {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const rotr = (n, x) => (x >>> n) | (x << (32 - n));

    const l = bytes.length;
    const paddedLen = Math.ceil((l + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[l] = 0x80;
    const bitLen = l * 8;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

    const w = new Uint32Array(64);
    for (let i = 0; i < paddedLen; i += 64) {
      for (let t = 0; t < 16; t += 1) {
        w[t] = view.getUint32(i + t * 4, false);
      }
      for (let t = 16; t < 64; t += 1) {
        const s0 = rotr(7, w[t - 15]) ^ rotr(18, w[t - 15]) ^ (w[t - 15] >>> 3);
        const s1 = rotr(17, w[t - 2]) ^ rotr(19, w[t - 2]) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let t = 0; t < 64; t += 1) {
        const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
        const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0;
      H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0;
      H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0;
      H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0;
      H[7] = (H[7] + h) >>> 0;
    }
    return H.map((v) => v.toString(16).padStart(8, '0')).join('');
  }

  // --------------------------------------------------------------------------
  // UI Sync & Validation
  // --------------------------------------------------------------------------
  function syncEmptyStates() {
    const pairs = [
      [fieldBoxes.name, el.nameInput],
      [fieldBoxes.dob, el.dobInput],
      [fieldBoxes.phone, el.phoneInput],
      [fieldBoxes.aadhaar, el.aadhaarInput],
      [fieldBoxes.salary, el.salaryInput],
    ];
    pairs.forEach(([box, input]) => {
      if (!box) return;
      const isEmpty = String(input.value || '').trim() === '';
      box.classList.toggle('is-empty', isEmpty);
    });
    el.aadhaarMasked.textContent = formatMaskedAadhaar(el.aadhaarInput.value);
  }

  function clearFieldErrors() {
    Object.values(fieldBoxes).forEach((box) => box && box.classList.remove('has-error'));
    el.nameError.textContent = '';
    el.dobError.textContent = '';
    el.phoneError.textContent = '';
    el.aadhaarError.textContent = '';
    el.salaryError.textContent = '';
  }

  function validateDossier() {
    clearFieldErrors();
    let valid = true;

    const name = el.nameInput.value.trim();
    const dob = el.dobInput.value.trim();
    const phoneDigits = stripNonDigits(el.phoneInput.value);
    const aadhaarDigits = stripNonDigits(el.aadhaarInput.value);
    const salaryRaw = el.salaryInput.value.trim();
    const salaryNum = Number(salaryRaw);

    if (name.length < 2) {
      el.nameError.textContent = 'Enter full name (min 2 chars)';
      fieldBoxes.name.classList.add('has-error');
      valid = false;
    }

    const age = calculateAge(dob);
    if (!dob || age < 0 || age > 120) {
      el.dobError.textContent = 'Enter a valid past date of birth';
      fieldBoxes.dob.classList.add('has-error');
      valid = false;
    }

    if (!/^\d{10}$/.test(phoneDigits)) {
      el.phoneError.textContent = 'Phone must be 10 digits';
      fieldBoxes.phone.classList.add('has-error');
      valid = false;
    }

    if (!/^\d{12}$/.test(aadhaarDigits)) {
      el.aadhaarError.textContent = 'Aadhaar must be 12 digits';
      fieldBoxes.aadhaar.classList.add('has-error');
      valid = false;
    }

    if (salaryRaw === '' || Number.isNaN(salaryNum) || salaryNum < 0) {
      el.salaryError.textContent = 'Enter valid monthly salary (INR)';
      fieldBoxes.salary.classList.add('has-error');
      valid = false;
    }

    if (!valid) {
      return null;
    }

    return {
      name,
      dob,
      age,
      phone: phoneDigits,
      aadhaar: aadhaarDigits,
      salary: salaryNum,
    };
  }

  function updateExecutionDecision() {
    const isDS = state.mode === 'datashadow';
    el.executionDecision.classList.toggle('decision-datashadow', isDS);
    el.executionDecision.classList.toggle('decision-traditional', !isDS);
    el.decisionBadge.textContent = isDS ? 'LOCAL ZERO-TRUST EXECUTION' : 'SERVER EXECUTION (RAW PII)';
    el.decisionText.textContent = DECISION_COPY[state.mode][state.task];

    el.sendBtn.classList.toggle('is-datashadow', isDS);
    if (state.isOffline) {
      el.sendSubLabel.textContent = isDS ? 'COMPUTE & QUEUE OFFLINE' : 'QUEUE IN OUTBOX (OFFLINE)';
    } else {
      el.sendSubLabel.textContent = isDS ? 'COMPUTE LOCALLY & SEND PROOF' : 'SEND RAW DOSSIER TO SERVER';
    }
  }

  function updateQueueUI() {
    const count = state.offlineQueue.length;
    el.queueCount.textContent = String(count);
    el.queueBadge.classList.toggle('hidden', count === 0);
    el.queuedOutboxPill.classList.toggle('hidden', count === 0);
  }

  // --------------------------------------------------------------------------
  // Local Redaction Peel Animation
  // --------------------------------------------------------------------------
  async function playLocalRedactionPeel() {
    const sensitiveBoxes = [
      fieldBoxes.dob,
      fieldBoxes.phone,
      fieldBoxes.aadhaar,
      fieldBoxes.salary,
    ].filter(Boolean);

    el.localComputePill.classList.remove('hidden');
    el.userNodeSub.textContent = 'Peeling redaction locally...';

    sensitiveBoxes.forEach((box, idx) => {
      setTimeout(() => {
        box.classList.add('is-local-peeling');
      }, idx * 110);
    });

    await sleep(820);

    sensitiveBoxes.forEach((box) => {
      box.classList.remove('is-local-peeling');
    });
    el.userNodeSub.textContent = 'Proof derived, PII re-sealed';
    await sleep(220);
    el.localComputePill.classList.add('hidden');
  }

  // --------------------------------------------------------------------------
  // Payload & Response Builder (Traditional vs DataShadow)
  // --------------------------------------------------------------------------
  async function buildTransmissionJob(dossier, mode, task) {
    const isAdult = dossier.age >= 18;
    const isLoanEligible = isAdult && dossier.salary >= LOAN_MIN_SALARY_INR;

    if (mode === 'traditional') {
      const rawPayload = {
        task,
        name: dossier.name,
        dob: dossier.dob,
        phone: dossier.phone,
        aadhaar: dossier.aadhaar,
        monthly_salary_inr: dossier.salary,
      };

      let serverDecision;
      if (task === 'age') {
        serverDecision = { verified_18_plus: isAdult, computed_age: dossier.age };
      } else if (task === 'loan') {
        serverDecision = {
          loan_eligible: isLoanEligible,
          rule: `salary >= INR ${LOAN_MIN_SALARY_INR} && age >= 18`,
        };
      } else {
        serverDecision = {
          identity_verified: true,
          aadhaar_on_file: formatMaskedAadhaar(dossier.aadhaar),
        };
      }

      const serverResponse = {
        status: '200 OK',
        architecture: 'TRADITIONAL_INGESTION',
        result: serverDecision,
        security_warning: 'Server stored 5 raw PII fields in plaintext memory & logs.',
      };

      return {
        id: `${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
        mode,
        task,
        wirePayload: rawPayload,
        serverResponse,
        leakedFields: 5,
        exposurePct: 100,
        summaryText: `RAW PII: ${dossier.name}, DOB, Phone, Aadhaar, ₹${dossier.salary}`,
      };
    }

    // DataShadow Mode: Local computation + minimal derived proof
    let derivedPayload;
    let serverResult;

    if (task === 'age') {
      derivedPayload = { is_adult: isAdult };
      serverResult = { accepted: true, access_granted: isAdult, pii_stored: 0 };
    } else if (task === 'loan') {
      derivedPayload = { loan_eligible: isLoanEligible };
      serverResult = {
        accepted: true,
        pre_approved: isLoanEligible,
        income_disclosed: false,
      };
    } else {
      const digest = await sha256Hex(`${dossier.aadhaar}|${dossier.name.toLowerCase()}`);
      derivedPayload = { id_hash: digest };
      serverResult = {
        accepted: true,
        identity_matched: true,
        hash_prefix: digest.slice(0, 12),
        raw_aadhaar_seen: false,
      };
    }

    const serverResponse = {
      status: '200 OK',
      architecture: 'DATASHADOW_ZERO_TRUST',
      result: serverResult,
      audit_note: 'Zero sensitive fields received. Minimal proof verified.',
    };

    return {
      id: `${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      mode,
      task,
      wirePayload: derivedPayload,
      serverResponse,
      leakedFields: 0,
      exposurePct: 3, // Under 5% minimal metadata/boolean signal
      summaryText: JSON.stringify(derivedPayload),
    };
  }

  // --------------------------------------------------------------------------
  // Typewriter, Risk Meter, Network Pipe & Panels
  // --------------------------------------------------------------------------
  function stopTypewriter() {
    if (state.typewriterTimer) {
      clearInterval(state.typewriterTimer);
      state.typewriterTimer = null;
    }
  }

  function typeIntoTerminal(text, speedMs = 14) {
    stopTypewriter();
    el.hackerOutput.textContent = '';
    let idx = 0;

    return new Promise((resolve) => {
      state.typewriterTimer = setInterval(() => {
        idx += 2;
        el.hackerOutput.textContent = text.slice(0, idx);
        if (idx >= text.length) {
          stopTypewriter();
          resolve();
        }
      }, speedMs);
    });
  }

  function updateRiskMeter(exposurePct, leakedFields) {
    el.exposureBarFill.style.width = `${exposurePct}%`;
    el.exposureProgressBar.setAttribute('aria-valuenow', String(exposurePct));
    el.exposureBarFill.classList.toggle('is-danger', exposurePct >= 50);
    el.exposureBarFill.classList.toggle('is-safe', exposurePct < 50);

    el.exposurePercent.textContent = `${exposurePct}%`;
    el.activeRunLeaked.textContent = `${leakedFields} / 5`;
    el.fieldsLeakedDisplay.textContent = '5 vs 0';
  }

  function appendAuditRow(job, statusLabel, statusClass) {
    const emptyRow = el.auditLogBody.querySelector('.audit-empty-row');
    if (emptyRow) {
      emptyRow.remove();
    }

    const tr = document.createElement('tr');
    const modeLabel = job.mode === 'traditional' ? 'TRADITIONAL' : 'DATASHADOW';
    const modePillClass = job.mode === 'traditional' ? 'is-trad' : 'is-ds';

    const cells = [
      { text: formatTimestamp() },
      { pill: modeLabel, pillClass: modePillClass },
      { text: TASK_LABELS[job.task] || job.task },
      { pill: statusLabel, pillClass: statusClass },
      { text: `${job.leakedFields} / 5` },
      { text: job.summaryText },
    ];

    cells.forEach((cell) => {
      const td = document.createElement('td');
      if (cell.pill) {
        const span = document.createElement('span');
        span.className = `log-pill ${cell.pillClass}`;
        span.textContent = cell.pill;
        td.appendChild(span);
      } else {
        td.textContent = cell.text;
      }
      tr.appendChild(td);
    });

    el.auditLogBody.prepend(tr);
  }

  async function dispatchJobOverPipe(job, logStatusLabel) {
    const runToken = ++state.activeRunToken;
    const isDS = job.mode === 'datashadow';

    // Reset pipe & terminal visuals cleanly
    el.hackerTerminalPanel.classList.remove('state-breached', 'state-secure');
    el.hackerVerdictBanner.classList.add('hidden');
    el.hackerVerdictBanner.classList.remove('is-breach', 'is-safe');
    el.hackerNode.classList.remove('is-intercepting-bad', 'is-intercepting-safe');

    el.dataPacket.classList.remove('is-flying', 'is-datashadow');
    void el.dataPacket.offsetWidth; // force reflow so animation always restarts
    el.dataPacket.classList.toggle('is-datashadow', isDS);
    el.packetTag.textContent = isDS ? 'PROOF' : 'RAW PII';

    el.pipeStatusText.textContent = isDS
      ? 'TRANSMITTING ZERO-TRUST PROOF...'
      : 'TRANSMITTING UNPROTECTED DOSSIER...';
    el.userNodeSub.textContent = isDS ? 'Sent minimal proof' : 'Sent 5 raw PII fields';
    el.hackerNodeSub.textContent = 'Packet approaching tap...';
    el.serverNodeSub.textContent = 'Receiving...';

    el.hackerModePill.textContent = isDS ? 'ZERO-TRUST TAP' : 'PLAINTEXT TAP';
    el.terminalCommand.textContent = `tcpdump -i eth0 -A "task=${job.task}"`;

    // Start packet animation
    el.dataPacket.classList.add('is-flying');

    // Halfway point: Hacker intercepts at MITM node
    await sleep(740);
    if (runToken !== state.activeRunToken) return;

    el.hackerNode.classList.add(isDS ? 'is-intercepting-safe' : 'is-intercepting-bad');
    el.hackerNodeSub.textContent = isDS ? 'Sniffed opaque proof' : 'CAPTURED 5 PII FIELDS!';

    if (isDS) {
      el.hackerTerminalPanel.classList.add('state-secure');
      el.hackerVerdictBanner.textContent = 'NOTHING USEFUL STOLEN';
      el.hackerVerdictBanner.classList.add('is-safe');
    } else {
      el.hackerTerminalPanel.classList.add('state-breached');
      el.hackerVerdictBanner.textContent = 'BREACHED: 5 sensitive fields stolen';
      el.hackerVerdictBanner.classList.add('is-breach');
    }
    el.hackerVerdictBanner.classList.remove('hidden');

    // Update risk meter and start terminal typewriter
    updateRiskMeter(job.exposurePct, job.leakedFields);
    const interceptedString = JSON.stringify(job.wirePayload, null, 2);
    const typingPromise = typeIntoTerminal(interceptedString, 12);

    // Packet reaches server
    await sleep(910);
    if (runToken !== state.activeRunToken) return;

    el.serverNodeSub.textContent = isDS ? 'Verified minimal proof' : 'Ingested raw dossier';
    el.serverHttpBadge.textContent = '200 OK';
    el.serverHttpBadge.classList.remove('is-ok', 'is-warn');
    el.serverHttpBadge.classList.add(isDS ? 'is-ok' : 'is-warn');

    el.serverPayloadCode.textContent = JSON.stringify(job.wirePayload, null, 2);
    el.serverResponseCode.textContent = JSON.stringify(job.serverResponse, null, 2);

    el.pipeStatusText.textContent = isDS
      ? 'DELIVERED — ZERO SENSITIVE DATA EXPOSED'
      : 'DELIVERED — CRITICAL PII EXPOSURE DETECTED';

    await typingPromise;
    if (runToken !== state.activeRunToken) return;

    el.hackerNode.classList.remove('is-intercepting-bad', 'is-intercepting-safe');
    appendAuditRow(job, logStatusLabel, isDS ? 'is-ds' : 'is-trad');
  }

  // --------------------------------------------------------------------------
  // Primary Action Handlers
  // --------------------------------------------------------------------------
  async function handleSend() {
    if (state.isBusy) return;

    const dossier = validateDossier();
    if (!dossier) {
      el.pipeStatusText.textContent = 'VALIDATION FAILED — CHECK HIGHLIGHTED FIELDS';
      return;
    }

    state.isBusy = true;
    el.sendBtn.disabled = true;

    try {
      if (state.mode === 'datashadow') {
        el.pipeStatusText.textContent = 'RUNNING LOCAL COMPUTATION ON DEVICE...';
        await playLocalRedactionPeel();
      }

      const job = await buildTransmissionJob(dossier, state.mode, state.task);

      if (state.isOffline) {
        state.offlineQueue.push(job);
        updateQueueUI();
        el.pipeStatusText.textContent = 'OFFLINE — PAYLOAD COMPUTED & QUEUED IN OUTBOX';
        el.userNodeSub.textContent = `Queued (${state.offlineQueue.length}) waiting for uplink`;
        el.serverNodeSub.textContent = 'Unreachable (Offline)';
        appendAuditRow(job, 'QUEUED (OFFLINE)', 'is-queued');
      } else {
        await dispatchJobOverPipe(job, 'SENT');
      }
    } finally {
      state.isBusy = false;
      el.sendBtn.disabled = false;
    }
  }

  async function flushOfflineQueue() {
    if (state.isBusy || state.isOffline || state.offlineQueue.length === 0) return;

    state.isBusy = true;
    el.sendBtn.disabled = true;

    try {
      while (state.offlineQueue.length > 0 && !state.isOffline) {
        const nextJob = state.offlineQueue.shift();
        updateQueueUI();
        el.pipeStatusText.textContent = 'UPLINK RESTORED — AUTO-DISPATCHING QUEUED PAYLOAD...';
        await dispatchJobOverPipe(nextJob, 'AUTO-SENT');
        await sleep(300);
      }
    } finally {
      state.isBusy = false;
      el.sendBtn.disabled = false;
    }
  }

  function loadSampleData() {
    el.nameInput.value = SAMPLE_DOSSIER.name;
    el.dobInput.value = SAMPLE_DOSSIER.dob;
    el.phoneInput.value = SAMPLE_DOSSIER.phone;
    el.aadhaarInput.value = SAMPLE_DOSSIER.aadhaar;
    el.salaryInput.value = SAMPLE_DOSSIER.salary;
    clearFieldErrors();
    syncEmptyStates();
    el.pipeStatusText.textContent = 'SAMPLE DOSSIER LOADED — READY TO TRANSMIT';
  }

  function clearForm() {
    el.nameInput.value = '';
    el.dobInput.value = '';
    el.phoneInput.value = '';
    el.aadhaarInput.value = '';
    el.salaryInput.value = '';
    clearFieldErrors();
    syncEmptyStates();
  }

  // --------------------------------------------------------------------------
  // Event Wiring
  // --------------------------------------------------------------------------
  function init() {
    [el.nameInput, el.dobInput, el.phoneInput, el.aadhaarInput, el.salaryInput].forEach((input) => {
      input.addEventListener('input', () => {
        clearFieldErrors();
        syncEmptyStates();
      });
    });

    el.loadSampleBtn.addEventListener('click', loadSampleData);
    el.clearFormBtn.addEventListener('click', clearForm);

    el.taskBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        state.task = btn.dataset.task;
        el.taskBtns.forEach((b) => {
          const active = b === btn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-checked', String(active));
        });
        updateExecutionDecision();
      });
    });

    [el.modeTraditionalBtn, el.modeDataShadowBtn].forEach((btn) => {
      btn.addEventListener('click', () => {
        state.mode = btn.dataset.mode;
        const isTrad = state.mode === 'traditional';
        el.modeTraditionalBtn.classList.toggle('is-active', isTrad);
        el.modeTraditionalBtn.setAttribute('aria-checked', String(isTrad));
        el.modeDataShadowBtn.classList.toggle('is-active', !isTrad);
        el.modeDataShadowBtn.setAttribute('aria-checked', String(!isTrad));
        updateExecutionDecision();
      });
    });

    el.offlineToggleBtn.addEventListener('click', async () => {
      state.isOffline = !state.isOffline;
      el.offlineToggleBtn.classList.toggle('is-offline', state.isOffline);
      el.offlineToggleBtn.classList.toggle('is-online', !state.isOffline);
      el.offlineToggleBtn.setAttribute('aria-pressed', String(state.isOffline));
      el.offlineToggleText.textContent = state.isOffline ? 'OFFLINE' : 'ONLINE';

      updateExecutionDecision();

      if (state.isOffline) {
        el.pipeStatusText.textContent = 'UPLINK OFFLINE — PAYLOADS WILL QUEUE LOCALLY';
      } else {
        el.pipeStatusText.textContent = 'UPLINK ONLINE — READY TO TRANSMIT';
        if (state.offlineQueue.length > 0) {
          await flushOfflineQueue();
        }
      }
    });

    el.sendBtn.addEventListener('click', handleSend);

    el.clearLogBtn.addEventListener('click', () => {
      el.auditLogBody.innerHTML =
        '<tr class="audit-empty-row"><td colspan="6">Audit log cleared.</td></tr>';
    });

    // Initial state sync
    syncEmptyStates();
    updateExecutionDecision();
    updateQueueUI();
  }

  init();
})();
