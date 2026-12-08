# ShadowVault (SNH-WD-03: Zero-Trust Personal Data)

**ShadowVault** is a zero-dependency, single-page interactive demonstration showing **what an attacker steals in transit** when a traditional application sends raw personally identifiable information (PII) to a server versus when a privacy-first **DataShadow** architecture computes proofs locally on the user's device.

Built purely with **HTML, CSS, and vanilla JavaScript** (`index.html`, `style.css`, `script.js`)—no backend, no frameworks, no external APIs or CDNs.

---

## The Core Idea

In typical Indian fintech, UPI, and KYC workflows, apps collect full identity dossiers—**Name, Date of Birth, Mobile Number, Aadhaar, and Monthly Salary**—and ship the entire raw payload over the wire just to answer simple yes/no or identity checks. If an attacker compromises a proxy, TLS termination point, network tap, or server log, **all 5 sensitive fields are exposed**.

**ShadowVault** contrasts two architectures side by side:

1. **TRADITIONAL APP (Legacy Ingestion):** Sends the complete raw JSON dossier over the network pipe. A MITM sniffer captures all 5 fields (`BREACHED: 5 sensitive fields stolen`), driving the Data Exposure Meter to **100%**.
2. **DATASHADOW (Zero-Trust Local Proof):** Keeps raw PII sealed on-device behind redaction bars. During **Local Processing**, the redaction bars peel away on the client, compute only the minimal derived claim, and transmit just that proof:
   - **Verify I am 18+** &rarr; `{"is_adult": true}`
   - **Check loan eligibility** &rarr; `{"loan_eligible": true}`
   - **Verify my identity** &rarr; `{"id_hash": "<64-char SHA-256 hex>"}` (via Web Crypto API)

   Even if intercepted on the wire, the hacker's terminal receives **nothing useful** (`NOTHING USEFUL STOLEN`), keeping data exposure **under 5%** (`Fields leaked: 5 vs 0`).

---

## Mapping to Problem Statement SNH-WD-03 (Zero-Trust Personal Data)

| SNH-WD-03 Principle | ShadowVault Implementation |
| --- | --- |
| **Data Minimization & Purpose Limitation** | Tasks transmit only the minimal boolean/hash proof required (`is_adult`, `loan_eligible`, `id_hash`), never the underlying dossier. |
| **Sensitivity Classification** | Every dossier field carries an automatic sensitivity stamp (`HIGH` for Aadhaar & Salary, `MEDIUM` for DOB & Phone, `LOW` for Name) driving an explicit pre-send **Execution Decision** banner. |
| **Local-First Edge Computation** | Age checks, loan threshold checks (`>= ₹30,000/mo` & `>= 18`), and SHA-256 identity hashing (Web Crypto `crypto.subtle.digest`) execute on the client device. |
| **Zero-Knowledge / Unlinkable Wire Proof** | Masked Aadhaar display (`XXXX-XXXX-1234`) in UI; raw UIDAI digits never leave the browser in DataShadow mode. |
| **Resilient Offline Operation** | **Offline Toggle** computes proofs locally and holds them in a **Queued** outbox, automatically flushing them across the network pipe when connectivity returns. |
| **Verifiable Auditability** | Timestamped **Transmission Audit Log** records mode, task, delivery state, leaked field count, and wire payload summary. |

---

## How to Run

1. Open `index.html` directly in any modern browser (Chrome, Edge, Firefox, Safari)—double-click `index.html` or drag it into a browser tab.
2. *(Optional)* Serve locally with any static server if preferred, e.g. `python -m http.server` inside the project folder.

### Suggested Demo Flow
1. Click **`[ LOAD SAMPLE DATA ]`** to populate the Indian KYC/loan dossier (note the `HIGH`/`MEDIUM`/`LOW` stamps, redaction bars, and masked Aadhaar `XXXX-XXXX-1234`).
2. Keep **`TRADITIONAL APP`** selected, pick a task, and press **`SEND`**. Watch the raw packet get intercepted mid-pipe, flash red in the **Hacker's Terminal**, and push the **Data Exposure** bar to `100%`.
3. Switch to **`DATASHADOW`**, read the updated **Execution Decision** banner, and test all three tasks (**Verify I am 18+**, **Check loan eligibility**, **Verify my identity**). Watch the redaction bars peel away locally and verify the terminal reports **`NOTHING USEFUL STOLEN`** with **`Fields leaked: 5 vs 0`**.
4. Toggle **`ONLINE` &rarr; `OFFLINE`**, press **`SEND`** to watch local computation queue the payload (`QUEUED: 1`), then toggle back to **`ONLINE`** to see automatic queue dispatch.
