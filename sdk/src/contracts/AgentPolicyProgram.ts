import {
  Field,
  MerkleMapWitness,
  PublicKey,
  Signature,
  UInt64,
  ZkProgram,
  verify,
} from 'o1js';
import {
  DOMAIN_TAGS,
  FIREWALL_PASS,
  PolicyCheckPublicInput,
  PolicyCheckPublicOutput,
  VENDOR_ACTIVE,
  computeNextAuditRoot,
  computePolicyCommitment,
} from './types.js';

/**
 * AgentPolicyProgram — Off-Chain Client-Side Pickles/Kimchi zk-SNARK Program.
 *
 * Proves all 4 zero-knowledge invariants in a single portable Mina proof without
 * revealing vendor addresses, spend caps, payment amounts, or prompt payloads:
 *   1. payment <= perTxCap AND currentEpochSpent + payment <= epochCap
 *   2. vendorKeyHash ∈ private MerkleMap vendor allowlist
 *   3. nonce is strictly matched, Pasta Schnorr signature verifies, firewallVerdict == PASS
 *   4. deliverableCommitment matches expectedDeliverableCommitment for milestone escrow
 */
export const AgentPolicyProgram = ZkProgram({
  name: 'mina-agent-proof-policy-v1',
  publicInput: PolicyCheckPublicInput,
  publicOutput: PolicyCheckPublicOutput,

  methods: {
    proveSpendCompliance: {
      privateInputs: [
        PublicKey,
        UInt64,
        UInt64,
        UInt64,
        Field,
        MerkleMapWitness,
        Field,
        Field,
        Field,
        Signature,
      ],

      async method(
        publicInput: PolicyCheckPublicInput,
        agentPubKey: PublicKey,
        perTxCap: UInt64,
        epochCap: UInt64,
        paymentAmount: UInt64,
        vendorKeyHash: Field,
        vendorWitness: MerkleMapWitness,
        firewallVerdict: Field,
        promptDigestHash: Field,
        deliverableCommitment: Field,
        agentSig: Signature
      ): Promise<{ publicOutput: PolicyCheckPublicOutput }> {
        publicInput.frozen.assertFalse('Agent policy is frozen');

        // 1. Bind private policy caps & agent key to public policyCommitment
        const recomputedCommitment = computePolicyCommitment(
          agentPubKey,
          perTxCap,
          epochCap
        );
        recomputedCommitment.assertEquals(
          publicInput.policyCommitment,
          'Policy commitment mismatch'
        );

        // 2. Verify Schnorr signature over Pasta curve
        const sigValid = agentSig.verify(agentPubKey, [
          DOMAIN_TAGS.AGENT_SPEND,
          publicInput.policyCommitment,
          paymentAmount.value,
          vendorKeyHash,
          publicInput.expectedNonce.value,
          promptDigestHash,
          deliverableCommitment,
        ]);
        sigValid.assertTrue('Invalid agent Schnorr signature');

        // 3. Enforce prompt firewall pass + deliverable commitment binding
        firewallVerdict.assertEquals(FIREWALL_PASS, 'Prompt firewall verdict failed');
        deliverableCommitment.assertNotEquals(
          Field(0),
          'Deliverable commitment cannot be zero'
        );
        deliverableCommitment.assertEquals(
          publicInput.expectedDeliverableCommitment,
          'Deliverable commitment does not match expected milestone escrow hash'
        );

        // 4. Enforce spend caps with checked UInt64 arithmetic
        paymentAmount.assertGreaterThan(UInt64.zero, 'Payment must be > 0');
        paymentAmount.assertLessThanOrEqual(
          perTxCap,
          'Payment exceeds per-tx cap'
        );
        const newEpochSpent = publicInput.currentEpochSpent.add(paymentAmount);
        newEpochSpent.assertLessThanOrEqual(
          epochCap,
          'Cumulative epoch spend exceeds daily cap'
        );

        // 5. Prove private vendor membership in MerkleMap allowlist
        const [computedRoot, computedKey] =
          vendorWitness.computeRootAndKey(VENDOR_ACTIVE);
        computedRoot.assertEquals(
          publicInput.vendorAllowlistRoot,
          'Vendor not in private MerkleMap allowlist'
        );
        computedKey.assertEquals(
          vendorKeyHash,
          'Vendor witness key mismatch'
        );

        // 6. Advance rolling Poseidon audit chain & monotonic nonce
        const newAuditRoot = computeNextAuditRoot(
          publicInput.prevAuditRoot,
          publicInput.expectedNonce,
          promptDigestHash,
          deliverableCommitment,
          vendorKeyHash,
          paymentAmount
        );

        return {
          publicOutput: new PolicyCheckPublicOutput({
            newEpochSpent,
            nextNonce: publicInput.expectedNonce.add(UInt64.one),
            newAuditRoot,
            verifiedDeliverableCommitment: deliverableCommitment,
          }),
        };
      },
    },
  },
});

export class AgentPolicyProof extends ZkProgram.Proof(AgentPolicyProgram) {}

export async function verifyAgentPolicyProof(
  proof: AgentPolicyProof,
  verificationKey: { data: string; hash: Field }
): Promise<boolean> {
  return verify(proof, verificationKey);
}
