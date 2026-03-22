# Diploma

Academic credential vault built on the Stacks blockchain. Universities issue tamper-proof degrees, certificates, and transcripts that employers and third parties can verify in a single on-chain call.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Contract Reference](#contract-reference)
  - [Constants](#constants)
  - [Data Structures](#data-structures)
  - [University Management](#university-management)
  - [Credential Issuance](#credential-issuance)
  - [Verification](#verification)
  - [Read-Only Queries](#read-only-queries)
- [Error Codes](#error-codes)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Access Control](#access-control)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

Diploma is a Clarity smart contract that acts as a decentralized registry for academic credentials. The contract owner (a governance authority or consortium) registers accredited institutions. Each registered institution can issue credentials on-chain, attach official transcripts, and revoke credentials when necessary. Any employer or third party can verify a credential and receive a full snapshot of the record — credential details, status, and graduate identity — in one transaction.

Because all data lives on the Stacks blockchain, no central server can alter or delete a credential. Document hashes stored on-chain allow off-chain PDF verification, giving institutions flexibility without sacrificing integrity.

---

## Features

- **Accredited university registry** — Only the contract owner can register or deactivate institutions, preventing unauthorized issuers.
- **Credential issuance** — Universities issue degrees, certificates, and diplomas with typed metadata, graduation year, honors, and a SHA-256 document hash.
- **Transcript attachment** — A separate transcript record (GPA, credit count, hash) can be attached to any active credential by the issuing university.
- **One-click verification** — Any principal (employer, background-check service) calls `verify-credential` to receive the complete credential snapshot and records an immutable on-chain verification log entry.
- **Credential bundles** — A single read-only call returns the credential, its transcript, and the issuing university's details together.
- **Revocation** — Universities can revoke credentials with a free-text note; revoked credentials are flagged in all query responses.
- **Graduate index** — Each graduate principal has an indexed list of up to 20 credential IDs for fast lookup.
- **University index** — Each university retains an indexed list of up to 500 issued credential IDs.
- **Admin transfer** — The contract owner can reassign a university's admin principal without losing any issued credential history.

---

## Architecture

```
Contract Owner (governance)
        |
        | register-university / set-university-status / transfer-university-admin
        v
  University Registry
        |
        | issue-credential / attach-transcript / revoke-credential
        v
  Credential Store  <----  Transcript Store
        |
        | verify-credential (public)
        v
  Verification Log  -->  Employer / Third Party
```

---

## Contract Reference

### Constants

| Constant | Value | Description |
|---|---|---|
| `CONTRACT-OWNER` | `tx-sender` at deploy | Address with governance rights |
| `CREDENTIAL-TYPE-DEGREE` | `u1` | Four-year or postgraduate degree |
| `CREDENTIAL-TYPE-CERTIFICATE` | `u2` | Professional certificate |
| `CREDENTIAL-TYPE-DIPLOMA` | `u3` | Diploma program credential |
| `CREDENTIAL-TYPE-TRANSCRIPT` | `u4` | Reserved for transcript-typed records |
| `STATUS-ACTIVE` | `u1` | Credential is valid and in good standing |
| `STATUS-REVOKED` | `u2` | Credential has been revoked by the issuer |
| `STATUS-EXPIRED` | `u3` | Reserved for expiry logic |

---

### Data Structures

#### `universities` map

Keyed by `university-id` (auto-incremented uint).

| Field | Type | Description |
|---|---|---|
| `name` | `string-ascii 128` | Full legal name of the institution |
| `country` | `string-ascii 64` | Country of registration |
| `accreditation` | `string-ascii 64` | Accreditation body identifier |
| `admin` | `principal` | Stacks address that can issue credentials |
| `is-active` | `bool` | Whether the university may currently issue |
| `registered-at` | `uint` | Stacks block height at registration |
| `total-issued` | `uint` | Running count of credentials issued |

#### `credentials` map

Keyed by `credential-id` (auto-incremented uint).

| Field | Type | Description |
|---|---|---|
| `university-id` | `uint` | Issuing institution |
| `graduate` | `principal` | Stacks address of the credential holder |
| `credential-type` | `uint` | One of the `CREDENTIAL-TYPE-*` constants |
| `degree-name` | `string-ascii 128` | e.g. "Bachelor of Science" |
| `major` | `string-ascii 128` | Field of study |
| `graduation-year` | `uint` | Year of graduation (must be > 1900) |
| `honors` | `string-ascii 64` | e.g. "Magna Cum Laude" or empty string |
| `document-hash` | `buff 32` | SHA-256 hash of the official PDF document |
| `issued-at` | `uint` | Stacks block height at issuance |
| `status` | `uint` | One of the `STATUS-*` constants |
| `revocation-note` | `string-ascii 256` | Reason for revocation if applicable |

#### `transcripts` map

Keyed by `credential-id`. One transcript per credential.

| Field | Type | Description |
|---|---|---|
| `gpa` | `string-ascii 8` | GPA string, e.g. "3.85" |
| `credits` | `uint` | Total credits earned |
| `transcript-hash` | `buff 32` | SHA-256 hash of the official transcript PDF |
| `added-at` | `uint` | Stacks block height when attached |

#### `verification-log` map

Keyed by `{ credential-id, verifier }`.

| Field | Type | Description |
|---|---|---|
| `verified-at` | `uint` | Block height of the verification call |
| `note` | `string-ascii 256` | Verifier note, e.g. reason for check |

---

### University Management

All functions in this section require the caller to be the `CONTRACT-OWNER`.

---

#### `register-university`

```clarity
(define-public (register-university
    (name          (string-ascii 128))
    (country       (string-ascii 64))
    (accreditation (string-ascii 64))
    (admin         principal))
```

Registers a new accredited university and assigns an admin principal who will have the authority to issue credentials on its behalf.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `name` | `string-ascii 128` | Full legal name of the institution (must be non-empty) |
| `country` | `string-ascii 64` | Country of registration |
| `accreditation` | `string-ascii 64` | Accreditation body or standard |
| `admin` | `principal` | Stacks address designated as the university's admin |

**Returns** `(ok uint)` — the new `university-id`.

**Errors** `ERR-NOT-AUTHORIZED`, `ERR-UNIVERSITY-EXISTS`, `ERR-INVALID-PARAMS`

---

#### `set-university-status`

```clarity
(define-public (set-university-status (university-id uint) (active bool))
```

Activates or deactivates a university. Inactive universities cannot issue new credentials.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `university-id` | `uint` | ID of the university to update |
| `active` | `bool` | `true` to activate, `false` to deactivate |

**Returns** `(ok true)`

**Errors** `ERR-NOT-AUTHORIZED`, `ERR-UNIVERSITY-NOT-FOUND`

---

#### `transfer-university-admin`

```clarity
(define-public (transfer-university-admin (university-id uint) (new-admin principal))
```

Transfers university admin rights to a new Stacks principal. The old admin loses all issuance authority immediately. Existing credentials are not affected.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `university-id` | `uint` | ID of the university |
| `new-admin` | `principal` | New admin Stacks address |

**Returns** `(ok true)`

**Errors** `ERR-NOT-AUTHORIZED`, `ERR-UNIVERSITY-NOT-FOUND`

---

### Credential Issuance

All functions in this section require the caller to be an active university admin.

---

#### `issue-credential`

```clarity
(define-public (issue-credential
    (graduate        principal)
    (credential-type uint)
    (degree-name     (string-ascii 128))
    (major           (string-ascii 128))
    (graduation-year uint)
    (honors          (string-ascii 64))
    (document-hash   (buff 32)))
```

Issues a new credential (degree, certificate, or diploma) to a graduate. The `document-hash` should be the SHA-256 hash of the official credential PDF so verifiers can independently confirm the off-chain document matches the on-chain record.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `graduate` | `principal` | Stacks address of the credential recipient |
| `credential-type` | `uint` | `u1` (degree), `u2` (certificate), or `u3` (diploma) |
| `degree-name` | `string-ascii 128` | Full name of the degree or program |
| `major` | `string-ascii 128` | Field of study |
| `graduation-year` | `uint` | Year of graduation (must be > 1900) |
| `honors` | `string-ascii 64` | Honors distinction, or empty string |
| `document-hash` | `buff 32` | SHA-256 hash of the credential document |

**Returns** `(ok uint)` — the new `credential-id`.

**Errors** `ERR-NOT-AUTHORIZED`, `ERR-UNIVERSITY-NOT-FOUND`, `ERR-UNIVERSITY-INACTIVE`, `ERR-INVALID-PARAMS`

---

#### `attach-transcript`

```clarity
(define-public (attach-transcript
    (credential-id   uint)
    (gpa             (string-ascii 8))
    (credits         uint)
    (transcript-hash (buff 32)))
```

Attaches an official transcript record to an existing active credential. Only the university that issued the credential may call this function. Calling this function again on the same credential overwrites the previous transcript.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `credential-id` | `uint` | ID of the credential to attach the transcript to |
| `gpa` | `string-ascii 8` | GPA string, e.g. `"3.85"` (must be non-empty) |
| `credits` | `uint` | Total credit hours earned |
| `transcript-hash` | `buff 32` | SHA-256 hash of the official transcript document |

**Returns** `(ok true)`

**Errors** `ERR-NOT-AUTHORIZED`, `ERR-CREDENTIAL-NOT-FOUND`, `ERR-CREDENTIAL-REVOKED`, `ERR-INVALID-PARAMS`

---

#### `revoke-credential`

```clarity
(define-public (revoke-credential (credential-id uint) (note (string-ascii 256)))
```

Marks a credential as revoked. Once revoked, `is-credential-valid` returns `false` and the `verify-credential` response includes `is-valid: false`. Revocation is permanent via this interface — reinstatement would require a contract upgrade.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `credential-id` | `uint` | ID of the credential to revoke |
| `note` | `string-ascii 256` | Human-readable reason for revocation |

**Returns** `(ok true)`

**Errors** `ERR-NOT-AUTHORIZED`, `ERR-CREDENTIAL-NOT-FOUND`, `ERR-CREDENTIAL-REVOKED`

---

### Verification

This function is public and may be called by any principal.

---

#### `verify-credential`

```clarity
(define-public (verify-credential (credential-id uint) (note (string-ascii 256)))
```

Verifies a credential and records an immutable log entry on-chain containing the verifier's address, block height, and an optional note. Returns the full credential snapshot so employers receive all relevant information in a single call.

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `credential-id` | `uint` | ID of the credential to verify |
| `note` | `string-ascii 256` | Optional note describing the verification context |

**Returns** `(ok { credential-id, university-id, graduate, credential-type, degree-name, major, graduation-year, honors, document-hash, issued-at, status, is-valid })`

The `is-valid` field is `true` only when `status` equals `STATUS-ACTIVE`.

**Errors** `ERR-CREDENTIAL-NOT-FOUND`

---

### Read-Only Queries

These functions do not modify state and cost no transaction fees.

---

#### `get-university`

```clarity
(define-read-only (get-university (university-id uint))
```

Returns the full university record for a given ID, or `none` if not found.

---

#### `get-university-by-admin`

```clarity
(define-read-only (get-university-by-admin (admin principal))
```

Returns the university record associated with a given admin principal, or `none` if the principal is not a registered admin.

---

#### `get-credential`

```clarity
(define-read-only (get-credential (credential-id uint))
```

Returns the full credential record for a given ID, or `none` if not found.

---

#### `get-transcript`

```clarity
(define-read-only (get-transcript (credential-id uint))
```

Returns the transcript record attached to a credential, or `none` if no transcript has been attached.

---

#### `get-graduate-credential-ids`

```clarity
(define-read-only (get-graduate-credential-ids (graduate principal))
```

Returns a list of up to 20 credential IDs associated with a given graduate principal. Returns an empty list if the graduate has no credentials.

---

#### `get-university-credential-ids`

```clarity
(define-read-only (get-university-credential-ids (university-id uint))
```

Returns a list of up to 500 credential IDs issued by a given university. Returns an empty list if none have been issued.

---

#### `is-credential-valid`

```clarity
(define-read-only (is-credential-valid (credential-id uint))
```

Returns `true` if the credential exists and its status is `STATUS-ACTIVE`. Returns `false` for revoked, expired, or non-existent credentials. Use this for lightweight validity checks without recording a verification log entry.

---

#### `get-verification-log`

```clarity
(define-read-only (get-verification-log (credential-id uint) (verifier principal))
```

Returns the verification log entry for a specific credential and verifier combination, or `none` if that verifier has not called `verify-credential` for this credential.

---

#### `get-credential-bundle`

```clarity
(define-read-only (get-credential-bundle (credential-id uint))
```

Returns a combined record containing the credential, its transcript (if any), and the issuing university's details — all in a single call. Returns `none` if the credential does not exist.

**Return shape:**

```
(some {
  credential:  <credential record>,
  transcript:  (optional <transcript record>),
  university:  (optional <university record>)
})
```

---

#### `get-total-credentials`

```clarity
(define-read-only (get-total-credentials)
```

Returns the total number of credentials ever issued on the platform (including revoked ones).

---

#### `get-total-universities`

```clarity
(define-read-only (get-total-universities)
```

Returns the total number of universities ever registered (including inactive ones).

---

## Error Codes

| Code | Constant | Description |
|---|---|---|
| `u100` | `ERR-NOT-AUTHORIZED` | Caller does not have permission for this operation |
| `u101` | `ERR-UNIVERSITY-NOT-FOUND` | No university exists with the given ID |
| `u102` | `ERR-UNIVERSITY-EXISTS` | An admin with this principal is already registered |
| `u103` | `ERR-UNIVERSITY-INACTIVE` | University is deactivated and cannot issue credentials |
| `u104` | `ERR-CREDENTIAL-NOT-FOUND` | No credential exists with the given ID |
| `u105` | `ERR-CREDENTIAL-EXISTS` | Reserved for future duplicate-prevention logic |
| `u106` | `ERR-CREDENTIAL-REVOKED` | Credential is already revoked |
| `u107` | `ERR-INVALID-PARAMS` | One or more parameters failed validation |
| `u108` | `ERR-NOT-GRADUATE` | Reserved for graduate-only access patterns |
| `u109` | `ERR-TRANSCRIPT-NOT-FOUND` | Reserved for future transcript-specific checks |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.x or later
- [Node.js](https://nodejs.org/) v18 or later (for test scripts, optional)
- A Stacks wallet with STX for mainnet or testnet deployment

### Install Clarinet

**macOS (Homebrew)**

```bash
brew install clarinet
```

**Linux / Windows (via cargo)**

```bash
cargo install clarinet
```

**Verify installation**

```bash
clarinet --version
```

### Clone the Repository

```bash
git clone https://github.com/your-org/diploma.git
cd diploma
```

### Project Structure

```
diploma/
  contracts/
    diploma.clar          # Main contract
  tests/
    diploma_test.ts       # Clarinet test suite
  Clarinet.toml           # Project configuration
  settings/
    Devnet.toml           # Local devnet configuration
    Testnet.toml          # Testnet deployment settings
    Mainnet.toml          # Mainnet deployment settings
```

### Initialize (if starting fresh)

```bash
clarinet new diploma
cd diploma
# Copy diploma.clar into contracts/
```

---

## Running Tests

Clarinet provides an integrated testing environment using a simulated Stacks blockchain.

**Check the contract for syntax and type errors:**

```bash
clarinet check
```

**Launch the interactive Clarinet console:**

```bash
clarinet console
```

Inside the console you can call contract functions directly:

```clarity
;; Register a university (you are CONTRACT-OWNER in the console)
(contract-call? .diploma register-university
  "State University"
  "United States"
  "SACSCOC"
  'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5)

;; Issue a degree
(contract-call? .diploma issue-credential
  'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG
  u1
  "Bachelor of Science in Computer Science"
  "Computer Science"
  u2024
  "Cum Laude"
  0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08)
```

**Run the automated test suite:**

```bash
clarinet test
```

**Run tests with verbose output:**

```bash
clarinet test --reporter verbose
```

---

## Deployment

### Step 1 — Configure Network Settings

Edit `settings/Testnet.toml` or `settings/Mainnet.toml` with your deployer wallet mnemonic and the appropriate node URL.

```toml
[network]
name = "testnet"
node_rpc_address = "https://stacks-node-api.testnet.stacks.co"

[accounts.deployer]
mnemonic = "your twelve word mnemonic phrase goes here replace this text now"
balance = 100_000_000
```

### Step 2 — Fund Your Deployer Wallet

**Testnet** — Use the Stacks testnet faucet:

```
https://explorer.hiro.so/sandbox/faucet?chain=testnet
```

**Mainnet** — Transfer STX to your deployer address before proceeding.

### Step 3 — Deploy to Testnet

```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

Clarinet will output the deployed contract address in the format:

```
ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM.diploma
```

### Step 4 — Verify Deployment

Visit the Hiro Explorer and search for your contract address:

```
https://explorer.hiro.so/txid/<deployment-txid>?chain=testnet
```

Confirm the contract source matches the expected Clarity code.

### Step 5 — Deploy to Mainnet

```bash
clarinet deployments generate --mainnet
clarinet deployments apply --mainnet
```

Review the generated deployment plan carefully before confirming. Mainnet deployments are irreversible.

### Step 6 — Post-Deployment Setup

After deployment, the deployer wallet address becomes `CONTRACT-OWNER`. Register your first university:

```bash
clarinet console --testnet
```

```clarity
(contract-call? 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM.diploma
  register-university
  "First University"
  "United States"
  "HLC"
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)
```

---

## Access Control

| Role | Address | Capabilities |
|---|---|---|
| Contract Owner | Deployer address (set at deploy time) | Register universities, activate/deactivate universities, transfer admin rights |
| University Admin | Assigned per university | Issue credentials, attach transcripts, revoke credentials for their institution only |
| Any Principal | Any Stacks address | Call `verify-credential` and all read-only query functions |

Key access control rules:

- A principal can only be admin of one university at a time.
- University admins can only issue or revoke credentials belonging to their own institution.
- The contract owner cannot issue credentials directly; they must operate through a registered university admin.
- Read-only functions are completely permissionless and cost no gas.

---

## Security Considerations

**Document hash integrity** — The `document-hash` field stores a SHA-256 hash of the official PDF. The contract cannot verify this hash matches the actual document; that responsibility lies with the issuing university's off-chain workflow. Verifiers should always re-hash the provided PDF and compare it to the on-chain value.

**Graduate identity** — The `graduate` field is a Stacks principal. There is no on-chain link between a principal and a real-world identity. Institutions should maintain off-chain KYC records mapping graduate principals to verified identities.

**List size limits** — Each graduate is limited to 20 credential IDs and each university to 500 credential IDs in the on-chain indexes. These limits are enforced by `as-max-len?`. Institutions expecting more than 500 graduates should plan for multiple deployments or an upgraded indexing strategy.

**Revocation is one-way** — There is no `reinstate-credential` function. Revoking a credential is permanent in the current contract version. If reinstatement is needed, a new credential must be issued.

**Contract owner key security** — The deployer address holds irreversible governance authority. Use a multisig wallet or hardware wallet for the deployer key in production.

**No upgrade mechanism** — Clarity contracts are not upgradeable by default. Any bug fixes or feature additions require deploying a new contract and migrating data or references accordingly.

---

## License

MIT License. See `LICENSE` for details.