import { createHash } from 'node:crypto';
import {
  Bool,
  Field,
  MerkleMap,
  MerkleMapWitness,
  Poseidon,
  PublicKey,
  Struct,
  UInt64,
} from 'o1js';

/**
 * Domain separation tags for Mina Pasta-curve Schnorr signatures.
 * Ensures a signature created for one zkApp transition can never be replayed on another.
 */
export const DOMAIN_TAGS = {
  INIT_POLICY: Field(101),
  AGENT_SPEND: Field(102),
  ROLLOVER_EPOCH: Field(103),
  UPDATE_ALLOWLIST: Field(104),
  FREEZE_POLICY: Field(105),
  ESCROW_FUND: Field(201),
  ESCROW_SUBMIT: Field(202),
  ESCROW_APPROVE: Field(203),
  ESCROW_DISPUTE: Field(204),
  ESCROW_RESOLVE: Field(205),
  ESCROW_REFUND: Field(206),
} as const;

export const ESCROW_STATUS = {
  UNINITIALIZED: Field(0),
  FUNDED: Field(1),
  DELIVERED: Field(2),
  DISPUTED: Field(3),
  SETTLED: Field(4),
  REFUNDED: Field(5),
} as const;

export const FIREWALL_PASS = Field(1);
export const VENDOR_ACTIVE = Field(1);

/**
 * Hash a Mina PublicKey into a single Field element via Poseidon.
 * Saves 1 on-chain state slot vs storing raw PublicKey (2 fields) and preserves privacy.
 */
export function hashPublicKey(pubKey: PublicKey): Field {
  return Poseidon.hash(pubKey.toFields());
}

/**
 * Commit private policy parameters (agent key, per-tx cap, epoch cap) into a single Field.
 * Enterprises keep spend limits confidential on-chain while proving strict enforcement in ZK.
 */
export function computePolicyCommitment(
  agentPubKey: PublicKey,
  perTxCap: UInt64,
  epochCap: UInt64
): Field {
  return Poseidon.hash([
    ...agentPubKey.toFields(),
    perTxCap.value,
    epochCap.value,
  ]);
}

/**
 * Commit the 3 escrow participants (buyer, vendor, arbiter) into a single on-chain Field.
 */
export function computePartiesHash(
  buyerKeyHash: Field,
  vendorKeyHash: Field,
  arbiterKeyHash: Field
): Field {
  return Poseidon.hash([buyerKeyHash, vendorKeyHash, arbiterKeyHash]);
}

/**
 * Compute the next rolling Poseidon audit commitment linking all authorized spends.
 */
export function computeNextAuditRoot(
  prevAuditRoot: Field,
  nonce: UInt64,
  promptDigestHash: Field,
  deliverableCommitment: Field,
  vendorKeyHash: Field,
  paymentAmount: UInt64
): Field {
  return Poseidon.hash([
    prevAuditRoot,
    nonce.value,
    promptDigestHash,
    deliverableCommitment,
    vendorKeyHash,
    paymentAmount.value,
  ]);
}

/**
 * Losslessly map any 256-bit SHA-256 hex digest (64 hex chars) into a Pasta Field via
 * two 128-bit unsigned limbs hashed with Poseidon (zero bit truncation).
 */
export function sha256HexToPoseidonField(sha256Hex: string): Field {
  const clean = sha256Hex.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`Expected 64-char SHA-256 hex string, got length ${clean.length}`);
  }
  const hi = Field(BigInt('0x' + clean.slice(0, 32)));
  const lo = Field(BigInt('0x' + clean.slice(32, 64)));
  return Poseidon.hash([hi, lo]);
}

/**
 * Compute both SHA-256 hex and its corresponding Poseidon Field commitment for arbitrary payload bytes/text.
 */
export function commitDeliverable(payload: string | Buffer): {
  sha256Hex: string;
  poseidonCommitment: Field;
} {
  const sha256Hex = createHash('sha256').update(payload).digest('hex');
  return {
    sha256Hex,
    poseidonCommitment: sha256HexToPoseidonField(sha256Hex),
  };
}

/**
 * Off-chain private vendor allowlist backed by o1js MerkleMap (256-level sparse Merkle tree).
 * Only the single 1-Field root is published on Mina; vendor identities stay private.
 */
export class VendorAllowlistBook {
  private readonly map: MerkleMap;
  private readonly vendors: Map<string, { label: string; keyHash: Field; active: boolean }>;

  constructor() {
    this.map = new MerkleMap();
    this.vendors = new Map();
  }

  addVendor(vendorPubKey: PublicKey, label = 'approved-vendor'): Field {
    const keyHash = hashPublicKey(vendorPubKey);
    this.map.set(keyHash, VENDOR_ACTIVE);
    this.vendors.set(vendorPubKey.toBase58(), { label, keyHash, active: true });
    return keyHash;
  }

  revokeVendor(vendorPubKey: PublicKey): Field {
    const keyHash = hashPublicKey(vendorPubKey);
    this.map.set(keyHash, Field(0));
    const existing = this.vendors.get(vendorPubKey.toBase58());
    if (existing) {
      existing.active = false;
    }
    return keyHash;
  }

  hasVendor(vendorPubKey: PublicKey): boolean {
    const keyHash = hashPublicKey(vendorPubKey);
    return this.map.get(keyHash).equals(VENDOR_ACTIVE).toBoolean();
  }

  getRoot(): Field {
    return this.map.getRoot();
  }

  getWitness(vendorPubKey: PublicKey): MerkleMapWitness {
    return this.map.getWitness(hashPublicKey(vendorPubKey));
  }

  getWitnessByHash(vendorKeyHash: Field): MerkleMapWitness {
    return this.map.getWitness(vendorKeyHash);
  }

  listActiveAddresses(): string[] {
    return [...this.vendors.entries()]
      .filter(([, meta]) => meta.active)
      .map(([addr]) => addr);
  }
}

/**
 * Public input to the off-chain ZkProgram (AgentPolicyProgram).
 * Contains ONLY privacy-preserving commitments & counters — zero vendor addresses, zero spend caps.
 */
export class PolicyCheckPublicInput extends Struct({
  policyCommitment: Field,
  vendorAllowlistRoot: Field,
  currentEpochSpent: UInt64,
  expectedNonce: UInt64,
  prevAuditRoot: Field,
  expectedDeliverableCommitment: Field,
  frozen: Bool,
}) {}

/**
 * Public output verified by x402 payment gateways, enterprise auditors, or Mina SmartContracts.
 */
export class PolicyCheckPublicOutput extends Struct({
  newEpochSpent: UInt64,
  nextNonce: UInt64,
  newAuditRoot: Field,
  verifiedDeliverableCommitment: Field,
}) {}
