# Decentralized Audit Trail System (DATS)

## Overview

**DATS** is a Web3 project built on the Stacks blockchain using Clarity smart contracts. It provides automated, tamper-proof logging of all transactions across various real-world applications, ensuring immutability, transparency, and verifiability. By leveraging blockchain's distributed ledger, DATS solves critical problems in industries requiring audit trails, such as:

- **Supply Chain Management**: Tracks goods movement, preventing fraud like counterfeit products or falsified deliveries.
- **Financial Compliance**: Logs transactions for regulatory reporting (e.g., AML/KYC), reducing disputes and enabling automated audits.
- **Healthcare Records**: Securely logs patient data accesses or treatment histories, ensuring HIPAA-like compliance without central points of failure.
- **Legal and Corporate Governance**: Immutable logs for contracts, votes, or decisions to prevent tampering in disputes.

The system automates logging via on-chain events and off-chain integrations (e.g., oracles for real-time data), with hashes linking to detailed off-chain storage (e.g., IPFS) for scalability. All logs are timestamped, hashed, and chained, making tampering computationally infeasible due to Stacks' Bitcoin-anchored finality.

Key Features:
- **Automated Logging**: Triggers logs on transaction events (e.g., via smart contract calls).
- **Tamper-Proof**: Cryptographic hashes and blockchain immutability.
- **Access Controls**: Role-based permissions (e.g., logger, auditor).
- **Query & Verification**: Searchable logs with integrity checks.
- **Scalability**: On-chain metadata, off-chain data.
- **Integration**: Compatible with Stacks ecosystem tools like Hiro's wallet and Clarinet for testing.

The project involves **6 solid smart contracts** in Clarity, designed for modularity and security. Contracts are deployed on Stacks mainnet/testnet.

## Architecture

- **Core Flow**: A transaction (e.g., supply chain handover) emits an event or calls `LogEntry` to store a hashed log. `LogRegistry` indexes it. Auditors use `Verification` to check chains. Reports are generated via `Reporting`.
- **Security**: Uses Clarity's traits for composability, principal-based access, and STX for fees.
- **Off-Chain**: Integrates with oracles (e.g., Chainlink on Stacks) for external data; logs point to IPFS for large payloads.
- **Tech Stack**: Clarity (smart contracts), Stacks blockchain, Clarinet (local dev), Hiro SDK (frontend integration).

## Smart Contracts

### 1. AccessControl
Manages roles and permissions for users (e.g., admins, loggers, auditors). Uses a mapping of principals to roles.

Key Functions:
- `define-public-fun add-role (role: (string-ascii 32), user: principal)`
- `define-public-fun has-role (role: (string-ascii 32), user: principal) -> bool`
- `define-public-fun revoke-role (role: (string-ascii 32), user: principal)`

Traits: Implements a simple RBAC trait for inheritance in other contracts.

Example Clarity Snippet:
```clarity
(define-map roles { user: principal, role: (string-ascii 32) } bool)

(define-public (add-role (role (string-ascii 32)) (user principal))
  (asserts! (is-eq tx-sender (var-get admin)) (err u403))
  (map-insert roles {user: user, role: role} true)
  (ok true))
```

### 2. LogEntry
Creates individual log entries with metadata (timestamp, hash, description, linked data URI). Automates hashing for tamper-proofing.

Key Functions:
- `define-public-fun create-log (description: (string-ascii 256), data-hash: (string-ascii 64), uri: (string-ascii 256)) -> (response uint uint)`
- Emits a `LogCreated` event for automation.

Stores entry ID, ensures only authorized loggers can write.

Example Clarity Snippet:
```clarity
(define-map logs uint {
  timestamp: uint,
  description: (string-ascii 256),
  data-hash: (string-ascii 64),
  uri: (string-ascii 256),
  creator: principal
})

(define-public (create-log (description (string-ascii 256)) (data-hash (string-ascii 64)) (uri (string-ascii 256)))
  (let ((next-id (+ (var-get log-count) u1)))
    (asserts! (contract-call? .access-control has-role "logger" tx-sender) (err u401))
    (map-insert logs next-id {
      timestamp: block-height,
      description: description,
      data-hash: data-hash,
      uri: uri,
      creator: tx-sender
    })
    (var-set log-count next-id)
    (print { event: "LogCreated", id: next-id })
    (ok next-id)))
```

### 3. LogRegistry
Central registry indexing all logs for querying and chaining (links entries via parent-child for audit trails).

Key Functions:
- `define-public-fun register-log (entry-id: uint, parent-id: (option uint))`
- `define-read-only-fun get-log-chain (start-id: uint) -> (list 200 uint)` (traverses chain)
- `define-public-fun search-logs (filter: (string-ascii 32)) -> (list 50 uint)`

Ensures logs form immutable chains for verification.

### 4. Verification
Verifies log integrity by recomputing hashes and checking blockchain state.

Key Functions:
- `define-public-fun verify-hash (entry-id: uint, expected-hash: (string-ascii 64)) -> bool`
- `define-public-fun audit-chain (start-id: uint) -> (response bool { valid: bool, breaks: uint })`
- Integrates with AccessControl for auditor roles.

Uses cryptographic primitives in Clarity (e.g., sha256).

Example Clarity Snippet:
```clarity
(define-read-only (verify-hash (entry-id uint) (expected-hash (string-ascii 64)))
  (match (map-get? logs entry-id)
    log-entry (and? (is-eq (sha256 (concat log-entry.description log-entry.uri)) expected-hash)
                   (is-eq log-entry.data-hash expected-hash))
    false))
```

### 5. Reporting
Generates aggregated reports from logs (e.g., summary stats, filtered exports).

Key Functions:
- `define-public-fun generate-report (filter: (string-ascii 32), from-height: uint, to-height: uint) -> (response (string-ascii 1024) uint)`
- `define-public-fun export-logs (ids: (list 100 uint)) -> (response (buff 1024) uint)` (serialized data)

For auditors/regulators; outputs JSON-like strings for off-chain processing.

### 6. DisputeResolution
Handles challenges to logs (e.g., if tampering suspected), with voting or oracle resolution.

Key Functions:
- `define-public-fun raise-dispute (entry-id: uint, reason: (string-ascii 256))`
- `define-public-fun resolve-dispute (entry-id: uint, valid: bool)` (by admins/oracles)
- Tracks dispute status and emits events.

Provides a mechanism for real-world recourse while maintaining base immutability.

## Deployment & Usage

### Prerequisites
- Stacks wallet (e.g., Hiro Wallet)
- Clarinet for local testing: `npm install -g clarinet`
- Node.js for scripts

### Local Development
1. Clone repo: `git clone <repo-url>`
2. Install: `npm install`
3. Test: `clarinet test`
4. Deploy locally: `clarinet integrate`

### Deployment to Stacks
- Use Clarinet to generate deploy scripts.
- Deploy each contract sequentially, starting with AccessControl.
- Example: `clarinet deploy --network testnet`
- Set admin principal in AccessControl post-deployment.

### Integration Example (Supply Chain)
- Off-chain app calls `LogEntry.create-log` on shipment events.
- Auditor queries `Reporting.generate-report` for compliance checks.
- Frontend: Use @stacks/connect for wallet integration.

### API/Frontend
- Build a dApp with React + @stacks/transactions.
- Query logs via Stacks API: `https://stacks-node-api.testnet.stacks.co/extended/v1/tx/<txid>`

## Security Considerations
- **Audits**: Recommend third-party audit before mainnet.
- **Gas/Fees**: Clarity's predictable costs; use STX for tx fees.
- **Upgrades**: Use traits for proxy patterns if needed.
- **Off-Chain Risks**: Secure IPFS pinning; use oracles judiciously.
- **Common Attacks**: Mitigated by Clarity's safety (no reentrancy, checked errors).

## Contributing
- Fork, PR with tests.
- Issues: Report bugs or feature requests.

## License
MIT License. See LICENSE file.