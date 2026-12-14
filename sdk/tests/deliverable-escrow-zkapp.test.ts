import { beforeEach, describe, expect, it } from 'vitest';
import {
  AccountUpdate,
  Field,
  Mina,
  PrivateKey,
  Signature,
  UInt32,
  UInt64,
} from 'o1js';
import {
  DOMAIN_TAGS,
  DeliverableEscrowZkApp,
  ESCROW_STATUS,
  commitDeliverable,
  computePartiesHash,
  hashPublicKey,
} from '../src/contracts/index.js';

describe('DeliverableEscrowZkApp (Mina.LocalBlockchain Native MINA Escrow)', () => {
  let Local: Awaited<ReturnType<typeof Mina.LocalBlockchain>>;
  let deployer: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let buyer: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let vendor: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let arbiter: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let escrowKey: PrivateKey;
  let escrow: DeliverableEscrowZkApp;
  let partiesHash: Field;

  const totalAmount = UInt64.from(4_000_000_000); // 4 MINA
  const deadlineSlot = UInt32.from(50);
  const m1Commit = commitDeliverable('milestone-1-zk-circuits.tar.gz').poseidonCommitment;
  const m2Commit = commitDeliverable('milestone-2-sdk-release.tar.gz').poseidonCommitment;

  beforeEach(async () => {
    Local = await Mina.LocalBlockchain({ proofsEnabled: false });
    Mina.setActiveInstance(Local);
    Local.setGlobalSlot(10);
    [deployer, buyer, vendor, arbiter] = Local.testAccounts;

    escrowKey = PrivateKey.random();
    escrow = new DeliverableEscrowZkApp(escrowKey.toPublicKey());

    const deployTx = await Mina.transaction(deployer, async () => {
      AccountUpdate.fundNewAccount(deployer);
      await escrow.deploy();
    });
    await deployTx.prove();
    await deployTx.sign([deployer.key, escrowKey]).send();

    partiesHash = computePartiesHash(
      hashPublicKey(buyer),
      hashPublicKey(vendor),
      hashPublicKey(arbiter)
    );

    const fundSig = Signature.create(buyer.key, [
      DOMAIN_TAGS.ESCROW_FUND,
      partiesHash,
      totalAmount.value,
      UInt64.from(2).value,
      deadlineSlot.value,
      m1Commit,
    ]);
    const fundTx = await Mina.transaction(buyer, async () => {
      await escrow.createAndFundEscrow(
        buyer,
        vendor,
        arbiter,
        totalAmount,
        UInt64.from(2),
        deadlineSlot,
        m1Commit,
        fundSig
      );
    });
    await fundTx.prove();
    await fundTx.sign([buyer.key]).send();
  });

  async function submitDeliv(commitment: Field) {
    const remaining = escrow.remainingMilestones.get();
    const sig = Signature.create(vendor.key, [
      DOMAIN_TAGS.ESCROW_SUBMIT,
      partiesHash,
      commitment,
      remaining.value,
    ]);
    const tx = await Mina.transaction(vendor, async () => {
      await escrow.submitDeliverable(
        vendor,
        hashPublicKey(buyer),
        hashPublicKey(arbiter),
        commitment,
        sig
      );
    });
    await tx.prove();
    await tx.sign([vendor.key]).send();
  }

  async function approveMilestone(payout: UInt64, submittedCommit: Field, nextCommit: Field) {
    const sig = Signature.create(buyer.key, [
      DOMAIN_TAGS.ESCROW_APPROVE,
      partiesHash,
      payout.value,
      submittedCommit,
      nextCommit,
    ]);
    const tx = await Mina.transaction(buyer, async () => {
      await escrow.approveAndReleaseMilestone(
        buyer,
        vendor,
        hashPublicKey(arbiter),
        payout,
        nextCommit,
        sig
      );
    });
    await tx.prove();
    await tx.sign([buyer.key]).send();
  }

  it('settles 2 milestones with real MINA payouts and mathematically exact 0-dust balance', async () => {
    const vendorBalBefore = Mina.getBalance(vendor);
    expect(Mina.getBalance(escrow.address).toString()).toBe('4000000000');

    // Milestone 1: 1.5 MINA
    await submitDeliv(m1Commit);
    await approveMilestone(UInt64.from(1_500_000_000), m1Commit, m2Commit);
    expect(escrow.remainingMilestones.get().toString()).toBe('1');
    expect(Mina.getBalance(escrow.address).toString()).toBe('2500000000');

    // Milestone 2 (final): exact remaining 2.5 MINA -> 0 dust left!
    await submitDeliv(m2Commit);
    await approveMilestone(UInt64.from(2_500_000_000), m2Commit, Field(0));

    expect(escrow.escrowStatus.get().equals(ESCROW_STATUS.SETTLED).toBoolean()).toBe(true);
    expect(escrow.remainingMilestones.get().toString()).toBe('0');
    expect(escrow.releasedAmount.get().toString()).toBe('4000000000');
    expect(Mina.getBalance(escrow.address).toString()).toBe('0');
    expect(Mina.getBalance(vendor).sub(vendorBalBefore).toString()).toBe('4000000000');
  });

  it('rejects milestone release when submitted deliverable Poseidon commitment mismatches expected hash', async () => {
    const wrongCommit = commitDeliverable('tampered-artifact.bin').poseidonCommitment;
    await submitDeliv(wrongCommit);
    await expect(
      approveMilestone(UInt64.from(1_500_000_000), wrongCommit, m2Commit)
    ).rejects.toThrow(/deliverable commitment/i);
  });

  it('enforces 0-dust invariant by rejecting under-release on the final milestone', async () => {
    await submitDeliv(m1Commit);
    await approveMilestone(UInt64.from(1_500_000_000), m1Commit, m2Commit);

    // Remaining balance is 2.5 MINA; trying to release 2.499999999 MINA leaves 1 nanomina dust -> MUST FAIL!
    await submitDeliv(m2Commit);
    await expect(
      approveMilestone(UInt64.from(2_499_999_999), m2Commit, Field(0))
    ).rejects.toThrow(/0-dust invariant/i);
  });

  it('supports buyer/vendor dispute freeze and arbiter exact 0-dust split resolution', async () => {
    await submitDeliv(m1Commit);
    const buyerBalBefore = Mina.getBalance(buyer);
    const vendorBalBefore = Mina.getBalance(vendor);

    const dispSig = Signature.create(buyer.key, [
      DOMAIN_TAGS.ESCROW_DISPUTE,
      partiesHash,
      ESCROW_STATUS.DELIVERED,
    ]);
    const dispTx = await Mina.transaction(buyer, async () => {
      await escrow.raiseDispute(
        buyer,
        hashPublicKey(buyer),
        hashPublicKey(vendor),
        hashPublicKey(arbiter),
        dispSig
      );
    });
    await dispTx.prove();
    await dispTx.sign([buyer.key]).send();
    expect(escrow.escrowStatus.get().equals(ESCROW_STATUS.DISPUTED).toBoolean()).toBe(true);

    // Arbiter awards 1.2 MINA to vendor and refunds exact 2.8 MINA to buyer
    const vendorShare = UInt64.from(1_200_000_000);
    const buyerRefund = UInt64.from(2_800_000_000);
    const resSig = Signature.create(arbiter.key, [
      DOMAIN_TAGS.ESCROW_RESOLVE,
      partiesHash,
      vendorShare.value,
      buyerRefund.value,
    ]);
    const resTx = await Mina.transaction(arbiter, async () => {
      await escrow.resolveDispute(arbiter, buyer, vendor, vendorShare, resSig);
    });
    await resTx.prove();
    await resTx.sign([arbiter.key]).send();

    expect(escrow.escrowStatus.get().equals(ESCROW_STATUS.SETTLED).toBoolean()).toBe(true);
    expect(Mina.getBalance(escrow.address).toString()).toBe('0');
    expect(Mina.getBalance(vendor).sub(vendorBalBefore).toString()).toBe('1200000000');
    expect(Mina.getBalance(buyer).sub(buyerBalBefore).toString()).toBe('2800000000');
  });

  it('enforces Mina protocol globalSlot timeout refund (rejects early, refunds exact balance after deadlineSlot)', async () => {
    const refundSig = Signature.create(buyer.key, [
      DOMAIN_TAGS.ESCROW_REFUND,
      partiesHash,
      deadlineSlot.value,
      totalAmount.value,
    ]);

    // Global slot is 10 < deadlineSlot 50 -> MUST REJECT!
    await expect(
      (async () => {
        const earlyTx = await Mina.transaction(buyer, async () => {
          await escrow.claimTimeoutRefund(
            buyer,
            hashPublicKey(vendor),
            hashPublicKey(arbiter),
            refundSig
          );
        });
        await earlyTx.prove();
        await earlyTx.sign([buyer.key]).send();
      })()
    ).rejects.toThrow();

    // Advance Mina globalSlotSinceGenesis to 55 >= deadlineSlot 50 -> exact 4 MINA refunded!
    Local.setGlobalSlot(55);
    const buyerBalBefore = Mina.getBalance(buyer);
    const refundTx = await Mina.transaction(buyer, async () => {
      await escrow.claimTimeoutRefund(
        buyer,
        hashPublicKey(vendor),
        hashPublicKey(arbiter),
        refundSig
      );
    });
    await refundTx.prove();
    await refundTx.sign([buyer.key]).send();

    expect(escrow.escrowStatus.get().equals(ESCROW_STATUS.REFUNDED).toBoolean()).toBe(true);
    expect(Mina.getBalance(escrow.address).toString()).toBe('0');
    expect(Mina.getBalance(buyer).sub(buyerBalBefore).toString()).toBe('4000000000');
  });
});
