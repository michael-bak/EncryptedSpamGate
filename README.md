# SpamGate · FHEVM (Zama)

A brutally minimalist, privacy‑preserving spam filter for L2 messengers built on **Zama FHEVM**.
Users submit **encrypted message features** (links, mentions, length, toxicity, account age). The smart contract evaluates them against **encrypted room rules** and returns an **encrypted verdict** (ALLOW/BLOCK). Only the requester can decrypt the result via EIP‑712 (**`userDecrypt`**).

---

## How It Works

1. **Owner** sets per‑room encrypted rules using the **Relayer SDK** (`createEncryptedInput` → `handles + proof`), or plain values in development.
2. **User** encrypts message features locally and sends them to the contract with the proof.
3. Contract compares features with encrypted rules and emits **`MessageScored`** with a handle to the encrypted verdict.
4. **User decrypts** via `userDecrypt` (EIP‑712) and learns `ALLOW/BLOCK`. No one else can see the verdict unless explicitly made public.

---

## Smart Contract API

> Contract is compiled for Zama FHEVM, using **only** official Zama Solidity libs and patterns.

### Primary functions

* `setRoomRulesEncrypted(uint256 roomId, bytes32 maxLinksExt, bytes32 maxMentionsExt, bytes32 maxAttachmentsExt, bytes32 maxMessageLengthExt, bytes32 maxToxicityScoreExt, bytes32 minAccountAgeDaysExt, bytes32 minPassRulesExt, bytes proof)`
  Owner uploads **encrypted** rule values (each `bytes32` is an external ciphertext handle). All inputs must share the same `proof`.

* `setRoomRulesPlain(uint256 roomId, uint8 maxLinks, uint8 maxMentions, uint8 maxAttachments, uint16 maxMessageLength, uint16 maxToxicityScore, uint16 minAccountAgeDays, uint8 minPassRules)`
  Dev/demo helper converting plain values to encrypted constants **on‑chain**.

* `makeRoomRulesPublic(uint256 roomId)`
  Optional: mark stored ciphertexts as publicly decryptable (for audits/demos).

* `scoreMessage(uint256 roomId, bytes32 messageHash, bytes32 linksExt, bytes32 mentionsExt, bytes32 attachmentsExt, bytes32 lengthExt, bytes32 toxicityExt, bytes32 accountAgeExt, bytes proof) returns (bytes1)`
  Submit encrypted features; returns an encrypted verdict handle via event.

### Events

* `RoomRulesSet(uint256 roomId)`
* `MessageScored(uint256 roomId, bytes32 messageHash, bytes32 verdictHandle)`

> **Verdict semantics**: `ALLOW = 1`, `BLOCK = 0` (interpreted client‑side after `userDecrypt`).

---

## Project Structure

```
frontend/
  public/
    index.html        # Single-file brutalist UI (ESM, no bundler required)
```

---

## Getting Started

### 1) Prerequisites

* Node.js 18+
* A browser wallet (e.g. MetaMask) with **Sepolia** configured
* Access to Zama **Relayer** endpoint (default test URL used in the UI)

### 2) Run a local static server (COOP/COEP)

WASM workers require proper headers. Use a simple static server:

```bash
cd frontend/public
npx serve
# or
python3 -m http.server 8080
```

Open the printed URL in your browser.

> If you see Relayer initialization issues, ensure the page is served over **http(s)** with COOP/COEP headers (the UI sets meta tags). Some servers add these automatically.

---

## Configuration

Inside `frontend/public/index.html` adjust these constants if needed:

```js
const CONTRACT_ADDRESS = "0xfDe3C6d43188b18E87AA1aa66Cc8Be400314e18D"; // deployed on Sepolia
const RELAYER_URL = "https://relayer.testnet.zama.cloud";              // replace if you host your own
```

The UI uses **Relayer SDK 0.2.0** and **Ethers v6** via ESM CDNs.

---

## Usage

### Connect & Session

1. Click **Connect** (switches to Sepolia if needed).
2. The app initializes Relayer SDK (`initSDK` + `createInstance`).

### Owner: Room Rules

* Open **Owner · Room Rules** tab.
* Fill the room id and thresholds.
* **Set Encrypted**: values are encrypted locally and sent as handles + proof to `setRoomRulesEncrypted`.
* **Set Plain (dev)**: converts plain values to encrypted on‑chain (not for production).
* Optionally click **Make Public** to allow global decryption of stored ciphertexts.

### User: Private Check

* Open **User · Check Message** tab.
* Enter room id, a message hash (free text auto‑keccak), and features.
* Click **Submit Private Check**.
* After the tx, the app listens for **`MessageScored`**, then calls **`userDecrypt`** to show **ALLOW/BLOCK**.


---

## License


