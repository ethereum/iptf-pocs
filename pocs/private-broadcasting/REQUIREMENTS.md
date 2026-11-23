---
title: "Private Transaction Broadcasting Requirements"
use_cases:
  - "https://github.com/ethsystems/map/blob/master/use-cases/private-stablecoins.md"
  - "https://github.com/ethsystems/map/blob/master/use-cases/private-stocks.md"
approach: "https://github.com/ethsystems/map/blob/master/approaches/approach-private-broadcasting.md"
---

# Private Transaction Broadcasting Requirements

## 1. Core Problem

A transaction is visible before it is ordered, and whoever sees it pending can act first. On public Ethereum, a transaction in the public mempool is visible to anyone, builders included. On a permissioned chain, the validators that order transactions see every pending one. A private relay, the option in production today, hides a transaction from everyone else, but not from the relay or from the builders or validators it hands the transaction to.

An encrypted mempool keeps a transaction sealed until its place in the order is fixed, and only then can it be opened. Whoever orders the transaction does so without reading it, so it can't reorder or censor the transaction by its content. It hides content before ordering only. Once opened, the transaction is as visible as any other. Part of a sealed transaction isn't encrypted, for example who pays its fee, the fee and its size. That part is visible to everyone from the moment it is submitted, and each SPEC lists it ([3.3](#33-what-leaks-before-opening)).

The requirements assume a sealed transaction with a readable part and an encrypted part, as in LUCID ([EIP-8184](https://eips.ethereum.org/EIPS/eip-8184)). A PoC whose design has no such split states in its SPEC which requirements it departs from, and why. Each PoC answers two questions for its design and setting:
1. What does it guarantee beyond a private relay, against whom, and at what cost in latency, bandwidth and liveness?
2. How do those costs grow with the size of the committee that orders transactions or holds keys?

Terms used below:
- **Sealed transaction:** a signed transaction encrypted before submission. It travels as a **ticket**, the part that stays readable and carries what ordering needs, and an **envelope**, the ciphertext. Each SPEC states its format.
- **Orderer:** whoever puts transactions in order: the validators on a permissioned chain, or the builders and proposers on Ethereum.
- **Key publisher:** whoever releases the key that opens a sealed transaction.
- **Ordering fixed:** the point after which no party can change a transaction's position. Each SPEC states that point for its setting, for example a final block on a BFT chain.
- **Configuration:** one of a PoC's key publishers, or one of the two baselines ([2.5](#25-baselines)). Each SPEC lists its configurations.

The requirements are of two kinds:
- **hard invariants**, which every configuration MUST keep ([section 4](#4-security-requirements-must));
- **costs measured per configuration**, with no fixed target ([section 6](#6-flows-and-measurements)), compared with the baselines by the decision rule in [6.4](#64-decision-rule).

## 2. Functional Requirements (MUST)

### 2.1 Submission

- The sender seals a signed transaction into a ticket and an envelope, and submits it.
- The ticket need not reveal which account the transaction acts for. Where the ticket is signed, the transaction inside the envelope may be signed by a different account.
- Before opening, the orderer checks only the ticket, which holds enough to reject spam without opening the envelope, for example a signature, a nonce, a fee and a size.

### 2.2 Ordering

- The orderer orders sealed transactions without reading them, by fee or by arrival.
- The order is fixed before any sealed transaction in it can be opened ([4.2](#42-order-before-opening)).

### 2.3 Key release

- A key publisher releases the key once the order is fixed. Each SPEC states its key publishers, and each one is a configuration.
- The sender, releasing its own key, is a configuration in every PoC.

### 2.4 Execution

- Opened transactions execute in their committed order, at a point after the key's release that the SPEC defines.
- Each opened transaction is checked against its ticket before it executes ([4.5](#45-binding)).
- A sealed transaction whose envelope doesn't open, or opens to an invalid transaction, is dropped by the rule in [4.3](#43-two-outcomes).
- The execution layer supports at least balances, transfers and a blacklist that only the issuer can change, which the front-running flow ([6.1](#61-front-running-attempt)) needs. A blacklisted account can't send.

### 2.5 Baselines

Each PoC runs both in the same harness, with the same load and committee sizes as its configurations:
- **Plaintext mempool:** transactions gossiped unsealed. The reference for bandwidth.
- **Private relay:** the sender hands the unsealed transaction to one party, which passes it to the orderer without gossiping it. The reference for latency, and for who sees content.

## 3. Privacy Requirements (MUST)

### 3.1 Content hidden until ordering

The content of a sealed transaction (recipient, amount, call) is hidden until its ordering is fixed from every party but the sender, and from every coalition below the configuration's threshold ([3.2](#32-who-can-open-early)). That includes the orderer and other senders.

### 3.2 Who can open early

Each SPEC gives a table of its configurations and the two baselines: who sees a transaction's content before ordering, and who can open a sealed transaction early, with how many parties colluding.

### 3.3 What leaks before opening

Each configuration lists what leaks before opening, for example the ticket signer, nonce, fee, gas limit, size, timing and submission path.

The ticket signer, where a design has one, matters in the front-running flow: a ticket signed by the issuer's admin address announces a compliance action without being opened. The flow takes the ticket signer as a variable ([6.1](#61-front-running-attempt)).

### 3.4 Transactions that don't execute

Each configuration states when a sealed transaction can be opened without being executed. For example, a key that opens a whole round also opens transactions left out of that round's block, and transactions sealed to a round that produced no block. These count as leaks, and their rate is measured ([6.3](#63-measurements)).

### 3.5 After opening

An opened transaction is visible to the orderer, and on a public chain to everyone. Keeping it confidential after opening is out of scope ([section 7](#7-out-of-scope-all-pocs-in-this-group)).

## 4. Security Requirements (MUST)

Hard invariants: every configuration keeps these.

### 4.1 No early opening below the threshold

No coalition below the configuration's threshold can open a sealed transaction before its ordering is fixed. That includes a coalition with the party that proposes or builds the block ordering it.

### 4.2 Order before opening

The order is fixed before any sealed transaction in it can be opened, and opening can't change it. Where a key is released, the order is fixed before the release.

### 4.3 Two outcomes

Every ordered sealed transaction either executes at its committed position or is dropped by a stated rule, such as expiry or refund. There is no third outcome.

### 4.4 No replay

A sealed transaction can't be replayed, whether or not its envelope opens. One way is a ticket that consumes its signer's nonce when it is ordered. Each configuration states who pays for an envelope that doesn't open.

### 4.5 Binding

The opened transaction is the one the sender sealed, bound to its ticket. A ticket can't be paired with another envelope.

### 4.6 Liveness and withholding

Each configuration states what happens when a key isn't released, and who bears the cost. A key may be missing because key holders are offline, or because one withholds after seeing the order. Each configuration also states how that option to see the order and then withhold is bounded. In the sender configuration, the sender holds this option over its own transactions.

## 5. Operational Requirements (MUST)

### 5.1 Harness

- Each PoC runs its configurations and both baselines in one harness, at the same load, so the results can be compared.
- Each simulated run can be reproduced exactly. Runs on real machines can be repeated from a config file. The SPEC states the harness, its network profile and the parameters that vary.
- Costs the harness doesn't charge, such as CPU time in a simulator, are benchmarked separately and added to the results.

### 5.2 Keys

- A key held by a threshold committee comes from a DKG with no trusted dealer.
- The sender's key is fresh for each transaction.
- Each SPEC records whether its scheme is post-quantum secure.

## 6. Flows and Measurements

### 6.1 Front-running attempt

The issuer adds a holder to the blacklist. The holder tries to move its funds before the blacklist executes, alone or with the orderer, an operator or the relay.

The flow runs under every configuration. Where the ticket shows a signer or a fee payer, called the ticket signer here, the flow runs with it set first to the issuer's admin address and then to an unlinked account. The same flow also runs with the orderer trying to keep the blacklist transaction out, with the same two ticket signers. For each, the result says whether the attempt can succeed, and who has to collude for it to.

### 6.2 Liveness and withholding

Each configuration runs with fewer than the threshold of key holders online, and with one key holder that withholds after seeing the order. The result says what happens to the sealed transactions already ordered, and who bears the cost ([4.6](#46-liveness-and-withholding)).

### 6.3 Measurements

For each configuration and each committee size the PoC runs, at the same load:
- latency from submission to execution, in blocks and in time;
- bandwidth per node;
- bytes added per transaction;
- the time to produce a key, and to open a transaction, per transaction and per block;
- the rate of sealed transactions that leak without executing ([3.4](#34-transactions-that-dont-execute)).

### 6.4 Decision rule

The comparison with the private relay has two parts:
1. **Pass or fail, with no numbers:** in the front-running flow with an unlinked ticket signer, the attempt fails against every coalition below the configuration's threshold ([3.2](#32-who-can-open-early)). The run with the issuer's admin address as ticket signer is reported as a leak ([3.3](#33-what-leaks-before-opening)), not as part of the pass.
2. **Costs against the baselines,** at each committee size: latency in blocks against the private relay, and bandwidth per node against the plaintext mempool. The SPEC states the design's expected costs, the added latency in blocks and the bytes each ciphertext adds, and those are the reference.

An encrypted mempool beats the relay at a committee size if it passes part 1 and its measured costs stay within a tolerance of the expected ones, fixed in the SPEC before the runs. Where it doesn't, the relay is enough at that size. Where a deployment has a known latency limit, results are also compared with it.

## 7. Out of Scope (all PoCs in this group)

- Confidentiality after opening, including composition with a shielded pool.
- Network-level metadata: whoever receives a sealed transaction can link it to the connection it arrives on.

Each SPEC lists what its own PoC leaves out.
