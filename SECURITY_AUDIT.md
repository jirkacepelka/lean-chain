# LeanChain pre-production security review

**Decision — keep the system on testnet with disposable accounts.** The current evidence supports selected Lean invariants and a signer-authorized settlement model. It does not establish private, censorship-resistant, fully collateralized execution across all implementations.

This is a defensive source and assurance review of the working tree. Severity ranks release decisions by potential impact. References use the files after the dashboard edits. No live deployment, private keys, public endpoints or funded wallets were tested. The review excludes exploit development, offensive vulnerability discovery and cryptanalysis. It makes no claim of exhaustive coverage.

## Critical

### C1 · Settlement depends on an authorized signer

**Evidence** — `contracts/LeanChainVerifier.sol:15–24,50–84`, `contracts/LeanChainL3Rollup.sol:182–228,304–327`, `dashboard/l3_relayer.js:320–336`, `L3Proofs.lean:95–121,299–317`.

The verifier compares an ECDSA recovery result with a single immutable signer. This establishes authorization over the batch digest. The chain does not independently execute the Lean transition or check a succinct execution proof here. The monotonic-height theorem covers a model property. A signing or operational error can therefore affect the roots used for asset settlement. Verifier replacement adds a governance dependency.

**Release gate** — Publish the precise custody and trust model. Require independent replay and approval of every batch, separate deployment and signing authority, enforce a reviewed threshold policy and rehearse rotation and emergency stops. A validity claim requires an independently reviewed on-chain transition verifier and tests binding all public inputs to canonical execution. Threshold signatures alone still represent trust in signers.

### C2 · Wallet custody and administration share a network boundary

**Evidence** — `dashboard/server.py:115–143,178–228,253–264,1392–1487,1686–1729,1857–1863,2180`, `dashboard/ui/index.html:3560–3599`.

The HTTP listener binds all interfaces. Wallet summaries include a master viewing key. The server handles recovery words and stores wallet data in JSON. A confirmation in the browser reduces accidental disclosure but cannot establish caller identity, transport confidentiality or account authorization. Treat the host, filesystem, backups and every permitted client as inside the custody boundary. Do not expose this service on a shared LAN with real secrets.

**Release gate** — Separate public read APIs, wallet custody and operator administration. Default administration to loopback, require authenticated encrypted sessions, per-account authorization, origin and CSRF checks and fresh authentication for export. Remove secret fields from routine responses in a versioned migration. Move key handling to a protected client or vault, protect backups and verify redaction. Require independent tests showing that ordinary status reads and public clients receive no wallet secrets.

### C3 · Escrow accounting requires end-to-end reconciliation

**Evidence** — `dashboard/server.py:1392–1444,1870–1900,1944–1973`, `contracts/LeanChainL3Rollup.sol:132–181,229–299`, `dashboard/l3_relayer.js:200–236,350–398`, `L3Proofs.lean:199–260,357–399`.

Dashboard balances are maintained separately from contract balances. The wallet read path includes reconciliation against aggregate escrow. An aggregate change alone does not establish the beneficiary. Local unbonding credits the available balance immediately even though the history label refers to ten epochs. A displayed amount cannot serve as evidence of a redeemable claim. The modeled solvency and duplicate-claim results do not span these file updates, token callbacks or remote receipts.

**Release gate** — Use integer micro-USDC throughout. Build an append-only, idempotent journal keyed by finalized events and account commitments. Reconcile all available, bonded, pending, reserved and paid amounts against independently observed token balances at a defined checkpoint. Enforce the unbonding schedule in the authoritative transition. Halt settlement on unexplained differences. Demonstrate conservation after restarts, duplicate events, partial completion and reorganization.

## High

### H1 · Privacy claims exceed the evidence

**Evidence** — `dashboard/server.py:57–112,299–365,1497–1500,1686–1729,1887–1899`, `Crypto.lean:15–51`, `c/crypto_ffi.c:69–199`, `State.lean:147–185`.

Wallet history, peer delivery data and public index records serve different purposes. The application processes amounts, recipients, times and memos outside the Lean transition. Signatures, sealed boxes and a viewing-key UI do not by themselves establish zero knowledge or unlinkability. The review establishes no such property for the composed service.

**Release gate** — Define what the node, peer, relayer, storage operator and observer can learn. Minimize metadata, separate disclosure capabilities, adopt independently reviewed standard authenticated encryption and document key lifetimes. Require independent protocol review and privacy acceptance tests before making anonymity claims.

### H2 · Production consensus and durable storage need separate assurance

**Evidence** — `Consensus.lean:282–329,368–394,415–486`, `Main.lean:444–542,625–628`, `State.lean:117–126,284–316`, `Storage.lean:10–28`, `c/storage_ffi.c:112–175,181–279,298–336`, `Proofs.lean:101–123,318–402,403–417`.

The proofs cover specific stake, nullifier and checkpoint operations. They do not establish network-wide agreement, validator independence, crash consistency or equivalence of the stateless IO path with pure transitions. A restart during persistence must leave the canonical state, exact nullifier set and archive at one consistent checkpoint.

**Release gate** — Establish validator admission and rotation rules, quorum intersection, leader recovery and accountable slashing requirements. Compare identical block histories across the pure and IO paths. Verify recovery against clean checkpoints, including storage errors and restart boundaries. Treat Bloom filters as an optimization and retain authoritative exact membership.

### H3 · Peer provenance and availability need explicit controls

**Evidence** — `Network.lean:10–25`, `c/net_ffi.c:12,138–245`, `Main.lean:297–315,465–542,560–570`, `dashboard/server.py:330–365,430–462,1488–1501,1730–1750`.

Native framing has a 4 MiB limit. This bounds individual frames only. Snapshot checksum, chain-root comparison, note delivery and checkpoint signatures each establish different facts. A service can remain responsive while serving stale state. Availability and freshness therefore need independent monitoring.

**Release gate** — Authenticate peer identities and delivery envelopes, bind network and epoch, require finalized checkpoint provenance and deduplicate credited events. Set time, connection, queue, disk and request budgets across both transports. Test partition recovery and snapshot restoration against multiple independent sources.

### H4 · Withdrawals, external calls and bridge completion cross trust domains

**Evidence** — `contracts/LeanChainL3Rollup.sol:229–299,329–345`, `dashboard/l3_relayer.js:115–120,200–278,350–398`, `L3Proofs.lean:239–260,318–338,357–399`.

Both withdrawal paths consult claim state and Merkle membership. Hooks add approvals and an external call. The escape path covers eligible unprocessed deposits after inactivity. This is narrower than a general exit for processed balances. Circle message delivery, destination execution and final credit are separate milestones. A submitted transaction alone cannot justify a delivered status.

**Release gate** — Require independent Solidity review of claim uniqueness across paths, recipient binding, ordering independence, callback isolation, allowance reset, token balance deltas and rollback. Validate configured domains, token and recipient against finalized source and destination events. Persist each state transition and reconcile retries. Demonstrate exits during operator downtime and publish the exact limitations of forced inclusion and data availability.

### H5 · Release authenticity must cover every installed artifact

**Evidence** — `.github/workflows/docker.yml:19–47`, `dashboard/server.py:383–400,736–808,2147–2165`, `dashboard/entrypoint.sh:112–149`.

The workflow produces checksums. The installer conditionally checks a binary digest and extracts a separate UI archive into the dashboard directory. Checksums alone do not authenticate the publisher. Extraction behavior also depends on the deployed Python runtime. Configuration enters subprocess execution and needs a strict data-only boundary.

**Release gate** — Require a signed manifest covering every artifact, pinned trust roots and rollback protection. Pin CI actions to reviewed commits, isolate signing and verify provenance. Reject missing signatures, unsafe archive members, links and out-of-tree destinations. Stage in an empty directory, validate the inventory and atomically activate a complete version with tested rollback. Pass validated configuration as structured data to fixed executables.

## Medium

### M1 · Account recovery has multiple generations

**Evidence** — `dashboard/server.py:115–143,151–184,1797–1820,1857–1863`, `dashboard/ui/index.html:3560–3599`.

New phrases use the English BIP-39 list and checksum. Address and viewing-key derivation remain LeanChain-specific. Existing accounts can have independent words and credentials. The reveal response now reports whether derivation reproduces both values. Even a match does not prove that importing the words reconstructs balances or transaction history.

**Release gate** — Preserve existing keys, version the wallet format and verify recovery on an isolated copy. Require address, viewing-key and ledger reconciliation before acknowledging a backup. Never silently replace a funded identity.

### M2 · Explorer evidence is limited by node retention and indexing

**Evidence** — `Main.lean:268–283,560–570,627–628`, `Types.lean:441–488`, `dashboard/server.py:61–112,847–889,1315–1362`.

The node uses a bounded block buffer and monotonic timestamps. The dashboard index assigns its own transaction IDs. Matching a height is informational. A historical block, wall-clock timestamp or complete inclusion list may be unavailable.

**Release gate** — Persist canonical block and transaction identifiers, signed proposer identity mappings, archival queries and verifiable inclusion data. Label the clock source and distinguish configured cadence, observation time, BFT finality and Arbitrum settlement.

## Low / Informational

### I1 · Formal claim and reproducibility

**Evidence** — `Proofs.lean:16–26,54–89,124–317,318–417`, `L3Proofs.lean:15–18,74–181,199–399`, `State.lean:41–104`, `Types.lean:441–488`.

The local build of Proofs, L3Proofs and Main succeeded. Source inspection found no project proof placeholders or custom axiom declarations in the project Lean files. Lean's axiom reports for all 30 named theorems listed only propext, Classical.choice and Quot.sound. The accurate claim is **zero custom axioms**. The project imports Lean and Std modules. No Mathlib dependency was observed.

Theorems include supply bounds, a no-underflow result, replay rejection, slashing accounting, modeled escrow solvency and verifier timelock behavior. These results apply to the stated functions and hypotheses. They do not certify every fixed-width conversion, serialization round trip, FFI implementation, deployed bytecode, relayer action or UI statement.

**Release gate** — Archive toolchain and source revisions, theorem dependency reports, reproducible build hashes and implementation correspondence tests. Fail CI on proof placeholders or unexpected dependencies.

## Mainnet readiness checklist

1. [ ] **P0 · Custody** — Isolate operator and wallet services, remove routine secret export and complete a recovery drill.
2. [ ] **P0 · Settlement** — Approve the trust model, independent batch validation, signing policy, key rotation and emergency governance.
3. [ ] **P0 · Accounting** — Reconcile every liability through deposit, delegation, unbonding, withdrawal, refund and CCTP completion.
4. [ ] **P1 · Protocol** — Sign off consensus, storage recovery, peer provenance, bounded resource use and availability under partitions.
5. [ ] **P1 · Contracts and privacy** — Obtain independent protocol and Solidity reviews against the release commit and deployed bytecode. Close all critical and high findings.
6. [ ] **P1 · Distribution** — Exercise signed upgrades, rejection of unauthenticated artifacts and rollback on a clean host.
7. [ ] **P2 · Operations** — Publish metrics, exit procedures, incident owners, disclosure policy and precise proof and privacy claims. Rehearse a capped testnet launch before approving any funded deployment.

