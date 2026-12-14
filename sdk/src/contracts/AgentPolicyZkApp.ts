import {
  Bool,
  Field,
  MerkleMapWitness,
  PublicKey,
  Signature,
  SmartContract,
  State,
  UInt64,
  method,
  state,
} from 'o1js';
import {
  DOMAIN_TAGS,
  FIREWALL_PASS,
  VENDOR_ACTIVE,
  computeNextAuditRoot,
  computePolicyCommitment,
  hashPublicKey,
} from './types.js';

/**
 * AgentPolicyZkApp — Privacy-Preserving AI Agent Spend-Policy & Allowlist Guard on Mina.
 *
 * Strictly uses Mina's 8-Field on-chain state budget (8 / 8 slots):
 *   1. ownerKeyHash        (Field)  — Poseidon commitment of policy admin public key
 *   2. policyCommitment    (Field)  — Poseidon(agentPubKey, perTxCap, epochCap) — budgets stay private!
 *   3. vendorAllowlistRoot (Field)  — MerkleMap root of private approved vendors
 *   4. epochId             (UInt64) — Active spending window identifier (e.g. YYYYMMDD)
 *   5. epochSpent          (UInt64) — Cumulative spend within active epoch
 *   6. nonce               (UInt64) — Strictly monotonic anti-replay counter
 *   7. auditChainRoot      (Field)  — Rolling Poseidon commitment of verified spends & firewall verdicts
 *   8. frozen              (Bool)   — Emergency circuit breaker controlled by owner Schnorr signature
 */
export class AgentPolicyZkApp extends SmartContract {
  @state(Field) ownerKeyHash = State<Field>();
  @state(Field) policyCommitment = State<Field>();
  @state(Field) vendorAllowlistRoot = State<Field>();
  @state(UInt64) epochId = State<UInt64>();
  @state(UInt64) epochSpent = State<UInt64>();
  @state(UInt64) nonce = State<UInt64>();
  @state(Field) auditChainRoot = State<Field>();
  @state(Bool) frozen = State<Bool>();

  init() {
    super.init();
    this.ownerKeyHash.set(Field(0));
    this.policyCommitment.set(Field(0));
    this.vendorAllowlistRoot.set(Field(0));
    this.epochId.set(UInt64.zero);
    this.epochSpent.set(UInt64.zero);
    this.nonce.set(UInt64.zero);
    this.auditChainRoot.set(Field(0));
    this.frozen.set(Bool(false));
  }

  /**
   * Initialize the agent's zero-knowledge spend policy once.
   * Exact per-tx cap and daily/epoch cap are never stored in plaintext on-chain.
   */
  @method async initializePolicy(
    ownerPubKey: PublicKey,
    agentPubKey: PublicKey,
    perTxCap: UInt64,
    epochCap: UInt64,
    vendorAllowlistRoot: Field,
    initialEpochId: UInt64,
    ownerSig: Signature
  ) {
    const existingOwner = this.ownerKeyHash.getAndRequireEquals();
    existingOwner.assertEquals(Field(0), 'Policy already initialized');

    perTxCap.assertGreaterThan(UInt64.zero, 'perTxCap must be > 0');
    perTxCap.assertLessThanOrEqual(epochCap, 'perTxCap cannot exceed epochCap');
    initialEpochId.assertGreaterThan(UInt64.zero, 'initialEpochId must be > 0');

    const ownerHash = hashPublicKey(ownerPubKey);
    const commitment = computePolicyCommitment(agentPubKey, perTxCap, epochCap);

    const sigValid = ownerSig.verify(ownerPubKey, [
      DOMAIN_TAGS.INIT_POLICY,
      ownerHash,
      commitment,
      vendorAllowlistRoot,
      initialEpochId.value,
    ]);
    sigValid.assertTrue('Invalid owner initialization signature');

    this.ownerKeyHash.set(ownerHash);
    this.policyCommitment.set(commitment);
    this.vendorAllowlistRoot.set(vendorAllowlistRoot);
    this.epochId.set(initialEpochId);
    this.epochSpent.set(UInt64.zero);
    this.nonce.set(UInt64.zero);
    this.auditChainRoot.set(commitment);
    this.frozen.set(Bool(false));
  }

  /**
   * Authorize an AI agent payment in zero knowledge:
   *   1. Policy is initialized and not frozen
   *   2. Private (agentPubKey, perTxCap, epochCap) matches on-chain policyCommitment
   *   3. Agent's Pasta-curve Schnorr signature authenticates the spend request
   *   4. Prompt firewall passed (firewallVerdict == 1)
   *   5. 0 < paymentAmount <= perTxCap AND epochSpent + paymentAmount <= epochCap
   *   6. vendorKeyHash ∈ private MerkleMap allowlist (via MerkleMapWitness)
   *   7. expectedNonce === on-chain nonce (strictly monotonic anti-replay)
   *   8. Deliverable commitment is bound into rolling Poseidon auditChainRoot
   */
  @method async authorizeAgentSpend(
    agentPubKey: PublicKey,
    perTxCap: UInt64,
    epochCap: UInt64,
    paymentAmount: UInt64,
    vendorKeyHash: Field,
    vendorWitness: MerkleMapWitness,
    expectedNonce: UInt64,
    firewallVerdict: Field,
    promptDigestHash: Field,
    deliverableCommitment: Field,
    agentSig: Signature
  ) {
    const ownerHash = this.ownerKeyHash.getAndRequireEquals();
    ownerHash.assertNotEquals(Field(0), 'Policy not initialized');

    const isFrozen = this.frozen.getAndRequireEquals();
    isFrozen.assertFalse('Policy is frozen by owner circuit breaker');

    const onChainCommitment = this.policyCommitment.getAndRequireEquals();
    const recomputedCommitment = computePolicyCommitment(agentPubKey, perTxCap, epochCap);
    recomputedCommitment.assertEquals(
      onChainCommitment,
      'Private spend caps or agent key do not match on-chain policyCommitment'
    );

    const currentNonce = this.nonce.getAndRequireEquals();
    expectedNonce.value.assertEquals(
      currentNonce.value,
      'Nonce mismatch / replay blocked'
    );

    const sigValid = agentSig.verify(agentPubKey, [
      DOMAIN_TAGS.AGENT_SPEND,
      onChainCommitment,
      paymentAmount.value,
      vendorKeyHash,
      expectedNonce.value,
      promptDigestHash,
      deliverableCommitment,
    ]);
    sigValid.assertTrue('Invalid agent Schnorr signature');

    firewallVerdict.assertEquals(
      FIREWALL_PASS,
      'Prompt firewall rejected payment authorization'
    );
    deliverableCommitment.assertNotEquals(
      Field(0),
      'Deliverable commitment must be non-zero'
    );

    paymentAmount.assertGreaterThan(UInt64.zero, 'Payment amount must be > 0');
    paymentAmount.assertLessThanOrEqual(
      perTxCap,
      'Payment exceeds per-transaction cap'
    );

    const currentSpent = this.epochSpent.getAndRequireEquals();
    const nextSpent = currentSpent.add(paymentAmount);
    nextSpent.assertLessThanOrEqual(
      epochCap,
      'Payment exceeds daily/epoch spend cap'
    );

    const onChainAllowlistRoot = this.vendorAllowlistRoot.getAndRequireEquals();
    const [computedRoot, computedKey] = vendorWitness.computeRootAndKey(VENDOR_ACTIVE);
    computedRoot.assertEquals(
      onChainAllowlistRoot,
      'Vendor is not in private MerkleMap allowlist'
    );
    computedKey.assertEquals(
      vendorKeyHash,
      'MerkleMapWitness key mismatch for vendor'
    );

    const prevAuditRoot = this.auditChainRoot.getAndRequireEquals();
    const nextAuditRoot = computeNextAuditRoot(
      prevAuditRoot,
      expectedNonce,
      promptDigestHash,
      deliverableCommitment,
      vendorKeyHash,
      paymentAmount
    );

    this.epochSpent.set(nextSpent);
    this.nonce.set(currentNonce.add(UInt64.one));
    this.auditChainRoot.set(nextAuditRoot);
  }

  /**
   * Owner-signed epoch rollover resetting cumulative epochSpent to zero.
   */
  @method async rolloverEpoch(
    ownerPubKey: PublicKey,
    newEpochId: UInt64,
    ownerSig: Signature
  ) {
    const onChainOwner = this.ownerKeyHash.getAndRequireEquals();
    const ownerHash = hashPublicKey(ownerPubKey);
    ownerHash.assertEquals(onChainOwner, 'Caller is not policy owner');

    const currentEpoch = this.epochId.getAndRequireEquals();
    newEpochId.assertGreaterThan(currentEpoch, 'newEpochId must strictly increase');

    const sigValid = ownerSig.verify(ownerPubKey, [
      DOMAIN_TAGS.ROLLOVER_EPOCH,
      ownerHash,
      newEpochId.value,
    ]);
    sigValid.assertTrue('Invalid owner rollover signature');

    this.epochId.set(newEpochId);
    this.epochSpent.set(UInt64.zero);
  }

  /**
   * Owner-signed private vendor allowlist root rotation without leaking individual vendors.
   */
  @method async updateVendorAllowlist(
    ownerPubKey: PublicKey,
    newAllowlistRoot: Field,
    ownerSig: Signature
  ) {
    const onChainOwner = this.ownerKeyHash.getAndRequireEquals();
    const ownerHash = hashPublicKey(ownerPubKey);
    ownerHash.assertEquals(onChainOwner, 'Caller is not policy owner');

    const currentNonce = this.nonce.getAndRequireEquals();
    const sigValid = ownerSig.verify(ownerPubKey, [
      DOMAIN_TAGS.UPDATE_ALLOWLIST,
      ownerHash,
      newAllowlistRoot,
      currentNonce.value,
    ]);
    sigValid.assertTrue('Invalid owner allowlist rotation signature');

    this.vendorAllowlistRoot.set(newAllowlistRoot);
    this.nonce.set(currentNonce.add(UInt64.one));
  }

  /**
   * Emergency kill-switch: freeze or unfreeze all autonomous agent spending immediately.
   */
  @method async freezePolicy(
    ownerPubKey: PublicKey,
    shouldFreeze: Bool,
    ownerSig: Signature
  ) {
    const onChainOwner = this.ownerKeyHash.getAndRequireEquals();
    const ownerHash = hashPublicKey(ownerPubKey);
    ownerHash.assertEquals(onChainOwner, 'Caller is not policy owner');

    const currentNonce = this.nonce.getAndRequireEquals();
    const sigValid = ownerSig.verify(ownerPubKey, [
      DOMAIN_TAGS.FREEZE_POLICY,
      ownerHash,
      shouldFreeze.toField(),
      currentNonce.value,
    ]);
    sigValid.assertTrue('Invalid owner freeze signature');

    this.frozen.set(shouldFreeze);
    this.nonce.set(currentNonce.add(UInt64.one));
  }
}
