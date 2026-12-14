import {
  AccountUpdate,
  Field,
  Provable,
  PublicKey,
  Signature,
  SmartContract,
  State,
  UInt32,
  UInt64,
  method,
  state,
} from 'o1js';
import {
  DOMAIN_TAGS,
  ESCROW_STATUS,
  computePartiesHash,
  hashPublicKey,
} from './types.js';

/**
 * DeliverableEscrowZkApp — Zero-Dust Milestone Escrow & Poseidon Deliverable Attestation on Mina.
 *
 * Strictly uses Mina's 8-Field on-chain state budget (8 / 8 slots):
 *   1. partiesHash                   (Field)  — Poseidon(buyerHash, vendorHash, arbiterHash)
 *   2. totalAmount                   (UInt64) — Total escrowed nanomina principal
 *   3. releasedAmount                (UInt64) — Exact nanomina released so far (0-dust invariant)
 *   4. remainingMilestones           (UInt64) — Countdown to final 0-dust sweep
 *   5. deadlineSlot                  (UInt32) — Protocol global slot timeout for refund safety
 *   6. expectedDeliverableCommitment (Field)  — Agreed SHA-256 -> Poseidon commitment for active milestone
 *   7. submittedDeliverableCommitment(Field)  — Vendor-submitted deliverable commitment
 *   8. escrowStatus                  (Field)  — 0=UNINIT, 1=FUNDED, 2=DELIVERED, 3=DISPUTED, 4=SETTLED, 5=REFUNDED
 */
export class DeliverableEscrowZkApp extends SmartContract {
  @state(Field) partiesHash = State<Field>();
  @state(UInt64) totalAmount = State<UInt64>();
  @state(UInt64) releasedAmount = State<UInt64>();
  @state(UInt64) remainingMilestones = State<UInt64>();
  @state(UInt32) deadlineSlot = State<UInt32>();
  @state(Field) expectedDeliverableCommitment = State<Field>();
  @state(Field) submittedDeliverableCommitment = State<Field>();
  @state(Field) escrowStatus = State<Field>();

  init() {
    super.init();
    this.partiesHash.set(Field(0));
    this.totalAmount.set(UInt64.zero);
    this.releasedAmount.set(UInt64.zero);
    this.remainingMilestones.set(UInt64.zero);
    this.deadlineSlot.set(UInt32.zero);
    this.expectedDeliverableCommitment.set(Field(0));
    this.submittedDeliverableCommitment.set(Field(0));
    this.escrowStatus.set(ESCROW_STATUS.UNINITIALIZED);
  }

  /**
   * Lock native MINA principal into the zkApp account and commit first milestone deliverable hash.
   */
  @method async createAndFundEscrow(
    buyerPubKey: PublicKey,
    vendorPubKey: PublicKey,
    arbiterPubKey: PublicKey,
    totalAmount: UInt64,
    milestoneCount: UInt64,
    deadlineSlot: UInt32,
    expectedDeliverableCommitment: Field,
    buyerSig: Signature
  ) {
    const status = this.escrowStatus.getAndRequireEquals();
    status.assertEquals(ESCROW_STATUS.UNINITIALIZED, 'Escrow already funded');

    totalAmount.assertGreaterThan(UInt64.zero, 'Escrow amount must be > 0');
    milestoneCount.assertGreaterThan(UInt64.zero, 'milestoneCount must be >= 1');
    expectedDeliverableCommitment.assertNotEquals(
      Field(0),
      'Expected deliverable commitment cannot be zero'
    );

    const buyerHash = hashPublicKey(buyerPubKey);
    const vendorHash = hashPublicKey(vendorPubKey);
    const arbiterHash = hashPublicKey(arbiterPubKey);
    const parties = computePartiesHash(buyerHash, vendorHash, arbiterHash);

    const sigValid = buyerSig.verify(buyerPubKey, [
      DOMAIN_TAGS.ESCROW_FUND,
      parties,
      totalAmount.value,
      milestoneCount.value,
      deadlineSlot.value,
      expectedDeliverableCommitment,
    ]);
    sigValid.assertTrue('Invalid buyer funding signature');

    const buyerUpdate = AccountUpdate.createSigned(buyerPubKey);
    buyerUpdate.send({ to: this.address, amount: totalAmount });

    this.partiesHash.set(parties);
    this.totalAmount.set(totalAmount);
    this.releasedAmount.set(UInt64.zero);
    this.remainingMilestones.set(milestoneCount);
    this.deadlineSlot.set(deadlineSlot);
    this.expectedDeliverableCommitment.set(expectedDeliverableCommitment);
    this.submittedDeliverableCommitment.set(Field(0));
    this.escrowStatus.set(ESCROW_STATUS.FUNDED);
  }

  /**
   * Vendor / AI agent submits the Poseidon commitment of its completed milestone deliverable.
   */
  @method async submitDeliverable(
    vendorPubKey: PublicKey,
    buyerKeyHash: Field,
    arbiterKeyHash: Field,
    deliverableCommitment: Field,
    vendorSig: Signature
  ) {
    const status = this.escrowStatus.getAndRequireEquals();
    status.assertEquals(ESCROW_STATUS.FUNDED, 'Escrow must be in FUNDED state');

    const onChainParties = this.partiesHash.getAndRequireEquals();
    const vendorHash = hashPublicKey(vendorPubKey);
    computePartiesHash(buyerKeyHash, vendorHash, arbiterKeyHash).assertEquals(
      onChainParties,
      'Caller is not registered escrow vendor'
    );

    deliverableCommitment.assertNotEquals(Field(0), 'Deliverable commitment cannot be zero');

    const remaining = this.remainingMilestones.getAndRequireEquals();
    const sigValid = vendorSig.verify(vendorPubKey, [
      DOMAIN_TAGS.ESCROW_SUBMIT,
      onChainParties,
      deliverableCommitment,
      remaining.value,
    ]);
    sigValid.assertTrue('Invalid vendor deliverable signature');

    this.submittedDeliverableCommitment.set(deliverableCommitment);
    this.escrowStatus.set(ESCROW_STATUS.DELIVERED);
  }

  /**
   * Buyer verifies submitted deliverable commitment === expected commitment and releases milestone MINA.
   * On the final milestone (remainingMilestones === 1), strictly enforces payout === remainingBalance
   * so 0 nanomina dust can ever remain trapped in the zkApp!
   */
  @method async approveAndReleaseMilestone(
    buyerPubKey: PublicKey,
    vendorPubKey: PublicKey,
    arbiterKeyHash: Field,
    payoutAmount: UInt64,
    nextExpectedCommitment: Field,
    buyerSig: Signature
  ) {
    const status = this.escrowStatus.getAndRequireEquals();
    status.assertEquals(ESCROW_STATUS.DELIVERED, 'Deliverable not yet submitted');

    const onChainParties = this.partiesHash.getAndRequireEquals();
    const buyerHash = hashPublicKey(buyerPubKey);
    const vendorHash = hashPublicKey(vendorPubKey);
    computePartiesHash(buyerHash, vendorHash, arbiterKeyHash).assertEquals(
      onChainParties,
      'Parties mismatch'
    );

    const expectedCommit = this.expectedDeliverableCommitment.getAndRequireEquals();
    const submittedCommit = this.submittedDeliverableCommitment.getAndRequireEquals();
    submittedCommit.assertEquals(
      expectedCommit,
      'Submitted deliverable commitment does not match agreed milestone hash'
    );

    const total = this.totalAmount.getAndRequireEquals();
    const released = this.releasedAmount.getAndRequireEquals();
    const remainingBalance = total.sub(released);
    const remainingMilestones = this.remainingMilestones.getAndRequireEquals();

    remainingMilestones.assertGreaterThan(UInt64.zero, 'No milestones left');
    payoutAmount.assertGreaterThan(UInt64.zero, 'Milestone payout must be > 0');
    payoutAmount.assertLessThanOrEqual(
      remainingBalance,
      'Milestone payout exceeds remaining escrow balance'
    );

    const isFinalMilestone = remainingMilestones.equals(UInt64.one);
    const exactFinalCheck = payoutAmount.equals(remainingBalance);
    // If final milestone, payoutAmount MUST equal remainingBalance (provably 0-dust!)
    isFinalMilestone.implies(exactFinalCheck).assertTrue(
      'Final milestone must release exact remaining balance (0-dust invariant)'
    );
    // If not final milestone, nextExpectedCommitment must be non-zero
    isFinalMilestone
      .not()
      .implies(nextExpectedCommitment.equals(Field(0)).not())
      .assertTrue('Next milestone commitment required before settlement');

    const sigValid = buyerSig.verify(buyerPubKey, [
      DOMAIN_TAGS.ESCROW_APPROVE,
      onChainParties,
      payoutAmount.value,
      submittedCommit,
      nextExpectedCommitment,
    ]);
    sigValid.assertTrue('Invalid buyer approval signature');

    this.send({ to: vendorPubKey, amount: payoutAmount });

    const newReleased = released.add(payoutAmount);
    const newRemainingMilestones = remainingMilestones.sub(UInt64.one);
    const nextStatus = Provable.if(
      isFinalMilestone,
      ESCROW_STATUS.SETTLED,
      ESCROW_STATUS.FUNDED
    );
    const nextCommitment = Provable.if(
      isFinalMilestone,
      Field(0),
      nextExpectedCommitment
    );

    this.releasedAmount.set(newReleased);
    this.remainingMilestones.set(newRemainingMilestones);
    this.expectedDeliverableCommitment.set(nextCommitment);
    this.submittedDeliverableCommitment.set(Field(0));
    this.escrowStatus.set(nextStatus);
  }

  /**
   * Either buyer or vendor can freeze settlement into DISPUTED state for arbiter resolution.
   */
  @method async raiseDispute(
    callerPubKey: PublicKey,
    buyerKeyHash: Field,
    vendorKeyHash: Field,
    arbiterKeyHash: Field,
    callerSig: Signature
  ) {
    const status = this.escrowStatus.getAndRequireEquals();
    const isDisputable = status
      .equals(ESCROW_STATUS.FUNDED)
      .or(status.equals(ESCROW_STATUS.DELIVERED));
    isDisputable.assertTrue('Escrow cannot be disputed in current state');

    const onChainParties = this.partiesHash.getAndRequireEquals();
    computePartiesHash(buyerKeyHash, vendorKeyHash, arbiterKeyHash).assertEquals(
      onChainParties,
      'Parties mismatch'
    );

    const callerHash = hashPublicKey(callerPubKey);
    callerHash
      .equals(buyerKeyHash)
      .or(callerHash.equals(vendorKeyHash))
      .assertTrue('Only buyer or vendor may raise dispute');

    const sigValid = callerSig.verify(callerPubKey, [
      DOMAIN_TAGS.ESCROW_DISPUTE,
      onChainParties,
      status,
    ]);
    sigValid.assertTrue('Invalid dispute signature');

    this.escrowStatus.set(ESCROW_STATUS.DISPUTED);
  }

  /**
   * Arbiter resolves a disputed escrow with exact 0-dust split between vendor and buyer.
   */
  @method async resolveDispute(
    arbiterPubKey: PublicKey,
    buyerPubKey: PublicKey,
    vendorPubKey: PublicKey,
    vendorShare: UInt64,
    arbiterSig: Signature
  ) {
    const status = this.escrowStatus.getAndRequireEquals();
    status.assertEquals(ESCROW_STATUS.DISPUTED, 'Escrow is not in DISPUTED state');

    const onChainParties = this.partiesHash.getAndRequireEquals();
    const buyerHash = hashPublicKey(buyerPubKey);
    const vendorHash = hashPublicKey(vendorPubKey);
    const arbiterHash = hashPublicKey(arbiterPubKey);
    computePartiesHash(buyerHash, vendorHash, arbiterHash).assertEquals(
      onChainParties,
      'Invalid arbiter or party public keys'
    );

    const total = this.totalAmount.getAndRequireEquals();
    const released = this.releasedAmount.getAndRequireEquals();
    const remainingBalance = total.sub(released);

    vendorShare.assertLessThanOrEqual(
      remainingBalance,
      'vendorShare exceeds remaining escrow balance'
    );
    const buyerRefund = remainingBalance.sub(vendorShare);

    const sigValid = arbiterSig.verify(arbiterPubKey, [
      DOMAIN_TAGS.ESCROW_RESOLVE,
      onChainParties,
      vendorShare.value,
      buyerRefund.value,
    ]);
    sigValid.assertTrue('Invalid arbiter resolution signature');

    this.send({ to: vendorPubKey, amount: vendorShare });
    this.send({ to: buyerPubKey, amount: buyerRefund });

    this.releasedAmount.set(total);
    this.remainingMilestones.set(UInt64.zero);
    this.escrowStatus.set(ESCROW_STATUS.SETTLED);
  }

  /**
   * Protocol-enforced timeout refund: if globalSlotSinceGenesis >= deadlineSlot and
   * vendor failed to deliver (status === FUNDED), buyer reclaims exact remaining MINA balance.
   */
  @method async claimTimeoutRefund(
    buyerPubKey: PublicKey,
    vendorKeyHash: Field,
    arbiterKeyHash: Field,
    buyerSig: Signature
  ) {
    const status = this.escrowStatus.getAndRequireEquals();
    status.assertEquals(
      ESCROW_STATUS.FUNDED,
      'Timeout refund only allowed when FUNDED and undelivered'
    );

    const onChainParties = this.partiesHash.getAndRequireEquals();
    const buyerHash = hashPublicKey(buyerPubKey);
    computePartiesHash(buyerHash, vendorKeyHash, arbiterKeyHash).assertEquals(
      onChainParties,
      'Caller is not escrow buyer'
    );

    const deadline = this.deadlineSlot.getAndRequireEquals();
    this.network.globalSlotSinceGenesis.requireBetween(deadline, UInt32.MAXINT());

    const total = this.totalAmount.getAndRequireEquals();
    const released = this.releasedAmount.getAndRequireEquals();
    const remainingBalance = total.sub(released);

    const sigValid = buyerSig.verify(buyerPubKey, [
      DOMAIN_TAGS.ESCROW_REFUND,
      onChainParties,
      deadline.value,
      remainingBalance.value,
    ]);
    sigValid.assertTrue('Invalid buyer timeout refund signature');

    this.send({ to: buyerPubKey, amount: remainingBalance });

    this.releasedAmount.set(total);
    this.remainingMilestones.set(UInt64.zero);
    this.escrowStatus.set(ESCROW_STATUS.REFUNDED);
  }
}
