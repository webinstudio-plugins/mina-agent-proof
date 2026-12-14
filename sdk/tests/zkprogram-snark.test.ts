import { describe, expect, it } from 'vitest';
import {
  Bool,
  PrivateKey,
  Signature,
  UInt64,
  setNumberOfWorkers,
} from 'o1js';
import {
  AgentPolicyProgram,
  DOMAIN_TAGS,
  PolicyCheckPublicInput,
  VendorAllowlistBook,
  commitDeliverable,
  computePolicyCommitment,
  hashPublicKey,
  verifyAgentPolicyProof,
} from '../src/contracts/index.js';
import { scanPromptAndPayment } from '../src/security/firewall.js';

describe('AgentPolicyProgram — Real Pickles/Kimchi zk-SNARK Proof & Verification', () => {
  it('compiles, generates a real Pickles/Kimchi zk-SNARK proof, and cryptographically verifies all 4 invariants under 2-worker CPU guard', async () => {
    if (typeof setNumberOfWorkers === 'function') setNumberOfWorkers(2);

    const agentKey = PrivateKey.random();
    const agentPub = agentKey.toPublicKey();
    const vendorKey = PrivateKey.random();
    const vendorPub = vendorKey.toPublicKey();
    const roguePub = PrivateKey.random().toPublicKey();

    const allowlist = new VendorAllowlistBook();
    allowlist.addVendor(vendorPub, 'Private-Enterprise-Vendor-1');

    const perTxCap = UInt64.from(2_000_000_000);
    const epochCap = UInt64.from(5_000_000_000);
    const paymentAmount = UInt64.from(1_250_000_000);
    const policyCommitment = computePolicyCommitment(agentPub, perTxCap, epochCap);
    const deliverable = commitDeliverable('verified-milestone-bundle-v1').poseidonCommitment;
    const fw = scanPromptAndPayment('Authorize compliant vendor settlement for Q4.');
    expect(fw.allowed).toBe(true);

    const vendorHash = hashPublicKey(vendorPub);
    const sig = Signature.create(agentKey, [
      DOMAIN_TAGS.AGENT_SPEND,
      policyCommitment,
      paymentAmount.value,
      vendorHash,
      UInt64.from(7).value,
      fw.poseidonPromptDigest,
      deliverable,
    ]);

    const pubInput = new PolicyCheckPublicInput({
      policyCommitment,
      vendorAllowlistRoot: allowlist.getRoot(),
      currentEpochSpent: UInt64.from(1_000_000_000),
      expectedNonce: UInt64.from(7),
      prevAuditRoot: policyCommitment,
      expectedDeliverableCommitment: deliverable,
      frozen: Bool(false),
    });

    // Compile real Pickles/Kimchi circuit
    const { verificationKey } = await AgentPolicyProgram.compile();
    expect(verificationKey.data.length).toBeGreaterThan(100);

    // Generate real zk-SNARK proof
    const { proof } = await AgentPolicyProgram.proveSpendCompliance(
      pubInput,
      agentPub,
      perTxCap,
      epochCap,
      paymentAmount,
      vendorHash,
      allowlist.getWitness(vendorPub),
      fw.verdictField,
      fw.poseidonPromptDigest,
      deliverable,
      sig
    );

    // Verify real zk-SNARK cryptographically
    const isValid = await verifyAgentPolicyProof(proof, verificationKey);
    expect(isValid).toBe(true);
    expect(proof.publicOutput.newEpochSpent.toString()).toBe('2250000000');
    expect(proof.publicOutput.nextNonce.toString()).toBe('8');
    expect(
      proof.publicOutput.verifiedDeliverableCommitment.equals(deliverable).toBoolean()
    ).toBe(true);

    // Proving with a non-allowlisted vendor MUST fail circuit constraints!
    const rogueHash = hashPublicKey(roguePub);
    const rogueSig = Signature.create(agentKey, [
      DOMAIN_TAGS.AGENT_SPEND,
      policyCommitment,
      paymentAmount.value,
      rogueHash,
      UInt64.from(7).value,
      fw.poseidonPromptDigest,
      deliverable,
    ]);
    await expect(
      AgentPolicyProgram.proveSpendCompliance(
        pubInput,
        agentPub,
        perTxCap,
        epochCap,
        paymentAmount,
        rogueHash,
        allowlist.getWitness(roguePub),
        fw.verdictField,
        fw.poseidonPromptDigest,
        deliverable,
        rogueSig
      )
    ).rejects.toThrow(/allowlist/i);

    const rssMB = process.memoryUsage().rss / (1024 * 1024);
    expect(rssMB).toBeLessThan(1800);
  });
});
