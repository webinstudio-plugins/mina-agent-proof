import { beforeEach, describe, expect, it } from 'vitest';
import {
  AccountUpdate,
  Bool,
  Field,
  Mina,
  PrivateKey,
  Signature,
  UInt64,
} from 'o1js';
import {
  AgentPolicyZkApp,
  DOMAIN_TAGS,
  FIREWALL_PASS,
  VendorAllowlistBook,
  commitDeliverable,
  computePolicyCommitment,
  hashPublicKey,
} from '../src/contracts/index.js';
import { scanPromptAndPayment } from '../src/security/firewall.js';

describe('AgentPolicyZkApp (Mina.LocalBlockchain)', () => {
  let Local: Awaited<ReturnType<typeof Mina.LocalBlockchain>>;
  let deployer: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let owner: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let agent: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let vendorA: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let vendorB: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let rogueVendor: Awaited<ReturnType<typeof Mina.LocalBlockchain>>['testAccounts'][number];
  let zkAppKey: PrivateKey;
  let zkApp: AgentPolicyZkApp;
  let allowlist: VendorAllowlistBook;

  const perTxCap = UInt64.from(2_000_000_000); // 2 MINA
  const epochCap = UInt64.from(3_500_000_000); // 3.5 MINA
  const epochId = UInt64.from(20261214);
  let policyCommitment: Field;

  beforeEach(async () => {
    Local = await Mina.LocalBlockchain({ proofsEnabled: false });
    Mina.setActiveInstance(Local);
    [deployer, owner, agent, vendorA, vendorB, rogueVendor] = Local.testAccounts;

    zkAppKey = PrivateKey.random();
    zkApp = new AgentPolicyZkApp(zkAppKey.toPublicKey());

    const deployTx = await Mina.transaction(deployer, async () => {
      AccountUpdate.fundNewAccount(deployer);
      await zkApp.deploy();
    });
    await deployTx.prove();
    await deployTx.sign([deployer.key, zkAppKey]).send();

    allowlist = new VendorAllowlistBook();
    allowlist.addVendor(vendorA, 'Approved-API-Vendor-A');
    allowlist.addVendor(vendorB, 'Approved-Oracle-Vendor-B');

    policyCommitment = computePolicyCommitment(agent, perTxCap, epochCap);
    const initSig = Signature.create(owner.key, [
      DOMAIN_TAGS.INIT_POLICY,
      hashPublicKey(owner),
      policyCommitment,
      allowlist.getRoot(),
      epochId.value,
    ]);

    const initTx = await Mina.transaction(owner, async () => {
      await zkApp.initializePolicy(
        owner,
        agent,
        perTxCap,
        epochCap,
        allowlist.getRoot(),
        epochId,
        initSig
      );
    });
    await initTx.prove();
    await initTx.sign([owner.key]).send();
  });

  async function submitSpend(opts: {
    amount: UInt64;
    vendor: typeof vendorA;
    nonce?: UInt64;
    firewallVerdict?: Field;
    deliverableText?: string;
    signerKey?: PrivateKey;
    overridePerTxCap?: UInt64;
  }) {
    const nonce = opts.nonce ?? zkApp.nonce.get();
    const fw = scanPromptAndPayment('Authorize approved vendor API settlement.');
    const deliverable = commitDeliverable(
      opts.deliverableText ?? 'deliverable-report-v1'
    ).poseidonCommitment;
    const vendorHash = hashPublicKey(opts.vendor);
    const witness = allowlist.getWitness(opts.vendor);
    const sig = Signature.create(opts.signerKey ?? agent.key, [
      DOMAIN_TAGS.AGENT_SPEND,
      policyCommitment,
      opts.amount.value,
      vendorHash,
      nonce.value,
      fw.poseidonPromptDigest,
      deliverable,
    ]);

    const tx = await Mina.transaction(owner, async () => {
      await zkApp.authorizeAgentSpend(
        agent,
        opts.overridePerTxCap ?? perTxCap,
        epochCap,
        opts.amount,
        vendorHash,
        witness,
        nonce,
        opts.firewallVerdict ?? FIREWALL_PASS,
        fw.poseidonPromptDigest,
        deliverable,
        sig
      );
    });
    await tx.prove();
    await tx.sign([owner.key]).send();
  }

  it('initializes all 8 Mina state fields privately without leaking budgets or vendor list', () => {
    expect(zkApp.ownerKeyHash.get().equals(hashPublicKey(owner)).toBoolean()).toBe(true);
    expect(zkApp.policyCommitment.get().equals(policyCommitment).toBoolean()).toBe(true);
    expect(zkApp.vendorAllowlistRoot.get().equals(allowlist.getRoot()).toBoolean()).toBe(true);
    expect(zkApp.epochId.get().toString()).toBe('20261214');
    expect(zkApp.epochSpent.get().toString()).toBe('0');
    expect(zkApp.nonce.get().toString()).toBe('0');
    expect(zkApp.frozen.get().toBoolean()).toBe(false);
  });

  it('authorizes compliant agent spend, advances monotonic nonce & rolling Poseidon auditChainRoot', async () => {
    const prevAudit = zkApp.auditChainRoot.get();
    await submitSpend({ amount: UInt64.from(1_500_000_000), vendor: vendorA });

    expect(zkApp.epochSpent.get().toString()).toBe('1500000000');
    expect(zkApp.nonce.get().toString()).toBe('1');
    expect(zkApp.auditChainRoot.get().equals(prevAudit).toBoolean()).toBe(false);
  });

  it('rejects single payment exceeding private perTxCap (and rejects forged perTxCap witness)', async () => {
    await expect(
      submitSpend({ amount: UInt64.from(2_500_000_000), vendor: vendorA })
    ).rejects.toThrow(/per-transaction cap/i);

    await expect(
      submitSpend({
        amount: UInt64.from(2_500_000_000),
        vendor: vendorA,
        overridePerTxCap: UInt64.from(3_000_000_000),
      })
    ).rejects.toThrow(/policyCommitment/i);
  });

  it('enforces cumulative daily/epochCap and restores budget after owner-signed rolloverEpoch', async () => {
    await submitSpend({ amount: UInt64.from(2_000_000_000), vendor: vendorA });
    await submitSpend({ amount: UInt64.from(1_500_000_000), vendor: vendorB });
    expect(zkApp.epochSpent.get().toString()).toBe('3500000000');

    // Next 1 nanomina violates 3.5 MINA epochCap
    await expect(
      submitSpend({ amount: UInt64.from(1), vendor: vendorA })
    ).rejects.toThrow(/epoch spend cap/i);

    // Owner rolls over epoch -> resets epochSpent to 0
    const nextEpoch = UInt64.from(20261215);
    const rollSig = Signature.create(owner.key, [
      DOMAIN_TAGS.ROLLOVER_EPOCH,
      hashPublicKey(owner),
      nextEpoch.value,
    ]);
    const rollTx = await Mina.transaction(owner, async () => {
      await zkApp.rolloverEpoch(owner, nextEpoch, rollSig);
    });
    await rollTx.prove();
    await rollTx.sign([owner.key]).send();

    expect(zkApp.epochId.get().toString()).toBe('20261215');
    expect(zkApp.epochSpent.get().toString()).toBe('0');

    await submitSpend({ amount: UInt64.from(1_000_000_000), vendor: vendorA });
    expect(zkApp.epochSpent.get().toString()).toBe('1000000000');
  });

  it('rejects non-allowlisted vendor and blocks revoked vendor after private MerkleMap root rotation', async () => {
    await expect(
      submitSpend({ amount: UInt64.from(500_000_000), vendor: rogueVendor })
    ).rejects.toThrow(/allowlist/i);

    // Revoke vendorB privately and publish ONLY the new MerkleMap root
    allowlist.revokeVendor(vendorB);
    const newRoot = allowlist.getRoot();
    const currentNonce = zkApp.nonce.get();
    const rotSig = Signature.create(owner.key, [
      DOMAIN_TAGS.UPDATE_ALLOWLIST,
      hashPublicKey(owner),
      newRoot,
      currentNonce.value,
    ]);
    const rotTx = await Mina.transaction(owner, async () => {
      await zkApp.updateVendorAllowlist(owner, newRoot, rotSig);
    });
    await rotTx.prove();
    await rotTx.sign([owner.key]).send();

    await expect(
      submitSpend({ amount: UInt64.from(500_000_000), vendor: vendorB })
    ).rejects.toThrow(/allowlist/i);
  });

  it('blocks nonce replay attacks strictly', async () => {
    await submitSpend({ amount: UInt64.from(500_000_000), vendor: vendorA, nonce: UInt64.from(0) });
    await expect(
      submitSpend({ amount: UInt64.from(500_000_000), vendor: vendorA, nonce: UInt64.from(0) })
    ).rejects.toThrow(/replay/i);
  });

  it('rejects blocked firewall verdict and forged Pasta Schnorr signatures', async () => {
    await expect(
      submitSpend({
        amount: UInt64.from(500_000_000),
        vendor: vendorA,
        firewallVerdict: Field(0),
      })
    ).rejects.toThrow(/firewall/i);

    await expect(
      submitSpend({
        amount: UInt64.from(500_000_000),
        vendor: vendorA,
        signerKey: rogueVendor.key,
      })
    ).rejects.toThrow(/Schnorr signature/i);
  });

  it('enforces owner emergency freezePolicy kill-switch and unfreeze', async () => {
    const n0 = zkApp.nonce.get();
    const freezeSig = Signature.create(owner.key, [
      DOMAIN_TAGS.FREEZE_POLICY,
      hashPublicKey(owner),
      Bool(true).toField(),
      n0.value,
    ]);
    const freezeTx = await Mina.transaction(owner, async () => {
      await zkApp.freezePolicy(owner, Bool(true), freezeSig);
    });
    await freezeTx.prove();
    await freezeTx.sign([owner.key]).send();

    expect(zkApp.frozen.get().toBoolean()).toBe(true);
    await expect(
      submitSpend({ amount: UInt64.from(500_000_000), vendor: vendorA })
    ).rejects.toThrow(/frozen/i);

    const n1 = zkApp.nonce.get();
    const unfreezeSig = Signature.create(owner.key, [
      DOMAIN_TAGS.FREEZE_POLICY,
      hashPublicKey(owner),
      Bool(false).toField(),
      n1.value,
    ]);
    const unfreezeTx = await Mina.transaction(owner, async () => {
      await zkApp.freezePolicy(owner, Bool(false), unfreezeSig);
    });
    await unfreezeTx.prove();
    await unfreezeTx.sign([owner.key]).send();

    await submitSpend({ amount: UInt64.from(500_000_000), vendor: vendorA });
    expect(zkApp.epochSpent.get().toString()).toBe('500000000');
  });
});
