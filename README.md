# qVault

qVault is Sherwood's quantum-resistant shielded vault on Robinhood Chain. It is in **beta**.

Sherwood's main vault proves transactions with Groth16 on BN254. Groth16 relies on elliptic-curve
pairings, which Shor's algorithm breaks: a large quantum computer could forge proofs and drain such a
vault. qVault proves the same kind of private transaction with a **Plonky3 STARK**. Its soundness rests
on hash functions only (FRI, Merkle commitments, Fiat–Shamir with Keccak-256), so a quantum computer
only gains a square-root speed-up (Grover), which the parameters are sized for.

This repository contains the Solidity contracts deployed on Robinhood Chain.

## Contracts

| File | What it does |
|---|---|
| `contracts/SherwoodVaultPQ.sol` | The vault: per-(asset, epoch) depth-26 Merkle trees of note commitments, a global nullifier set, deposits, private transfers and withdrawals. It builds the 54 public inputs of the proof itself from the call data. UUPS upgradeable (beta). |
| `contracts/PlonkyVerifierKeccakCompact.sol` | On-chain verifier of the Plonky3 proofs (uni-stark, KoalaBear field, degree-8 extension, hiding FRI with a Keccak-256 MMCS and transcript), `compact` profile. Its large constant tables live in two data contracts whose hash is checked in the constructor. |
| `contracts/PlonkyKeccakConsts.sol` | Generated constants (trace shape, table layout) used by the verifier. |
| `contracts/Poseidon2KoalaBear.sol` | Poseidon2 (width 16) over KoalaBear in Solidity: the 2-to-1 compression used for the Merkle trees. |

The interfaces `IPoseidon2` and `IPQVerifier` in `SherwoodVaultPQ.sol` mention Stylus programs: a Rust
verifier for Arbitrum Stylus exists too, but new Stylus activations are paused on Arbitrum chains, so
the deployed vault uses the Solidity verifier above.

Dependencies: OpenZeppelin Contracts and Contracts Upgradeable 5.6.1, Solidity 0.8.24.

## The statement

Each transaction spends two notes and creates two (as in Sherwood's main vault). The proof shows,
without revealing which notes are spent:

- each spent note is a commitment `H(amount, pubkey, blinding, assetId)` in a known Merkle root, and
  the spender knows its private key (`pubkey = H(privkey)`); the root is only enforced for non-zero
  notes;
- each nullifier is `H(commitment, pathIndex, H(privkey, commitment, pathIndex))`, and the two differ;
- each new note is well formed, every amount is below 2^120 (four 30-bit limbs, range-checked);
- inputs + public amount = outputs, checked on 15-bit half limbs so nothing wraps around the 31-bit field;
- the proof is bound to the transaction's external data (recipient, amount, relayer, fee, encrypted
  outputs, chain id and vault address).

`H` is Poseidon2 over KoalaBear (p = 2^31 − 2^24 + 1) with a domain tag per hash type; digests are
8 field elements, written on chain as a `bytes32` of 8 big-endian u32 words, each below p.

## Security level (`compact` profile)

| | |
|---|---|
| FRI | blowup 2^8, 18 queries, 20-bit proof of work, degree-128 final polynomial, degree-8 extension field |
| Classical | 128 bits (conjectured; capped by Keccak-256 collisions) |
| Against a quantum prover | ~81 bits (estimate: query and challenge bits halved in the quantum random-oracle model) |
| Proven bounds | 37 bits (unique decoding) / 91 bits (list decoding) |
| Zero-knowledge | hiding FRI: two proofs of the same transaction look unrelated |

The profile is sized to fit Robinhood Chain's transaction size limit (~90 KB raw): a proof is ~76 KB
and a full transaction ~78 KB. Gas measured on Robinhood Chain: about 18.9 M for a deposit and
18.4 M for a withdrawal, of which ~15.4 M is the proof check (per-transaction limit: 32 M).

## Deployment (Robinhood Chain, chain id 4663)

| Contract | Address |
|---|---|
| qVault (ERC1967 proxy) | `0x3f1Cc50ee664e82608E9Bb1fAA4c77daF72c0743` |
| Implementation | `0x2ab39e8588df7a7a270aBEc0ce444764E75AF46f` |
| Verifier (`compact`) | `0xAC778568779651DfCFF032ed9f906771DF441E37` |
| Verifier tables | `0xA2Ec10B5400c3e2E8cC32bFd68EE92Bc1Be6fefB`, `0x1F92eDde0367Bd8DD18877bFA76Cb5Be3CB47ce5` |
| Poseidon2 hasher | `0xD719bDf366FBafe9abDF610AE50171f467956eC0` |
| Assets | ETH (asset 1), USDG `0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168` (asset 2) |

Deploy block: 133302816. Merkle depth: 26. Empty root:
`0x1b39184c64dcf58342028dd8242b09421cabb8747d8b0f1b1eb01c2b4dd3b2d5`.

## Trust and limits (beta)

- **Upgradeable.** The proxy owner, `0x93080bdF26050307d410d372640D4398397E0A6E`, can replace the
  implementation and with it the verifier, so it could move every asset. It is an ECDSA key, so it is
  not quantum-safe, but there is no immediate quantum risk to it: the upgrade path exists only for
  the beta, and once the product is tested the owner role will be renounced (immutable code).
- **Wallets are not quantum-safe.** Deposits come from, and withdrawals go to, ordinary Ethereum
  accounts (ECDSA on secp256k1).
- **Keys.** qVault keys are derived with HKDF-SHA256 from a 24-word seed phrase made in the user's
  browser, not from a wallet signature. Whoever has the 24 words can spend the notes.
- **Reviews.** The underlying Plonky3 library was audited by Least Authority (2024). qVault's own
  contracts and verifier have had an internal AI-assisted review and differential testing of the
  Solidity verifier against the Rust verifier, but **no external audit yet**.

More: [sherwood.cash/docs/qvault](https://sherwood.cash/docs/qvault)
