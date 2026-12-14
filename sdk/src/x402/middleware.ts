import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  Field,
  Mina,
  PrivateKey,
  PublicKey,
  Signature,
  UInt64,
} from 'o1js';
import { AgentPolicyZkApp } from '../contracts/AgentPolicyZkApp.js';
import {
  DOMAIN_TAGS,
  VendorAllowlistBook,
  commitDeliverable,
  hashPublicKey,
} from '../contracts/types.js';
import {
  Ed25519AuditChain,
  SignedAuditEntry,
} from '../audit/auditChain.js';
import {
  FirewallScanResult,
  scanPromptAndPayment,
} from '../security/firewall.js';

export interface X402PaymentHeader {
  /** Base58 Mina public key of the AI agent */
  agentPublicKey: string;
  /** Private spend caps proved locally against on-chain policyCommitment */
  perTxCapNanomina: string;
  epochCapNanomina: string;
  /** Requested payment in nanomina */
  paymentNanomina: string;
  /** Recipient vendor Mina public key (never leaked on-chain — proven via MerkleMapWitness!) */
  vendorPublicKey: string;
  /** Monotonic nonce matching on-chain AgentPolicyZkApp.nonce */
  nonce: string;
  /** Expected deliverable SHA-256 hex (mapped to Poseidon commitment) */
  deliverableSha256: string;
  /** Pasta-curve Schnorr signature base58 over DOMAIN_TAGS.AGENT_SPEND payload */
  agentSignatureBase58: string;
}

export interface X402Request {
  method: string;
  path: string;
  prompt: string;
  deliverablePayload?: string;
  headers: Record<string, string | undefined>;
}

export interface X402Response {
  status: 200 | 402 | 403;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  firewall: FirewallScanResult;
  auditEntry: SignedAuditEntry;
}

export interface X402MinaGuardConfig {
  zkApp: AgentPolicyZkApp;
  feePayerPublicKey: PublicKey;
  feePayerPrivateKey: PrivateKey;
  allowlistBook: VendorAllowlistBook;
  auditChain: Ed25519AuditChain;
  requiredPriceNanomina: UInt64;
  defaultDeliverableLabel?: string;
}

/**
 * Helper to construct a valid signed X-Payment-Proof JSON header for an AI agent.
 */
export function buildSignedX402Header(params: {
  agentPrivateKey: PrivateKey;
  policyCommitment: Field;
  perTxCap: UInt64;
  epochCap: UInt64;
  paymentAmount: UInt64;
  vendorPublicKey: PublicKey;
  nonce: UInt64;
  prompt: string;
  deliverablePayload: string;
}): { headerJson: string; parsed: X402PaymentHeader; promptDigest: Field; deliverableCommitment: Field } {
  const agentPubKey = params.agentPrivateKey.toPublicKey();
  const fw = scanPromptAndPayment(params.prompt);
  const { sha256Hex, poseidonCommitment } = commitDeliverable(params.deliverablePayload);
  const vendorKeyHash = hashPublicKey(params.vendorPublicKey);

  const sig = Signature.create(params.agentPrivateKey, [
    DOMAIN_TAGS.AGENT_SPEND,
    params.policyCommitment,
    params.paymentAmount.value,
    vendorKeyHash,
    params.nonce.value,
    fw.poseidonPromptDigest,
    poseidonCommitment,
  ]);

  const parsed: X402PaymentHeader = {
    agentPublicKey: agentPubKey.toBase58(),
    perTxCapNanomina: params.perTxCap.toString(),
    epochCapNanomina: params.epochCap.toString(),
    paymentNanomina: params.paymentAmount.toString(),
    vendorPublicKey: params.vendorPublicKey.toBase58(),
    nonce: params.nonce.toString(),
    deliverableSha256: sha256Hex,
    agentSignatureBase58: sig.toBase58(),
  };

  return {
    headerJson: JSON.stringify(parsed),
    parsed,
    promptDigest: fw.poseidonPromptDigest,
    deliverableCommitment: poseidonCommitment,
  };
}

/**
 * X402MinaGuard — Private HTTP 402 -> 200 / 403 Payment Guard backed by Mina o1js zkApp.
 *
 * Flow:
 *   1. Always runs deterministic EN/KR/Base64/URL/Zero-Width/Homoglyph/Poisoning firewall first.
 *      Malicious requests get HTTP 403 Forbidden immediately before touching Mina state.
 *   2. Missing X-Payment-Proof header -> returns HTTP 402 Payment Required with minimal
 *      zkApp commitments (policyCommitment + vendorAllowlistRoot + nonce) — zero vendor leakage!
 *   3. Present X-Payment-Proof header -> executes real AgentPolicyZkApp.authorizeAgentSpend()
 *      on Mina, enforcing spend caps, private MerkleMap allowlist, Pasta Schnorr signature,
 *      monotonic nonce, and rolling Poseidon audit root -> returns HTTP 200 OK + Ed25519 receipt!
 */
export class X402MinaGuard {
  private readonly cfg: X402MinaGuardConfig;

  constructor(cfg: X402MinaGuardConfig) {
    this.cfg = cfg;
  }

  async handle(req: X402Request): Promise<X402Response> {
    const proofHeaderRaw =
      req.headers['x-payment-proof'] ?? req.headers['X-Payment-Proof'];

    let declaredRecipient: string | undefined;
    let parsedProof: X402PaymentHeader | null = null;
    if (proofHeaderRaw) {
      try {
        parsedProof = JSON.parse(proofHeaderRaw) as X402PaymentHeader;
        declaredRecipient = parsedProof.vendorPublicKey;
      } catch {
        parsedProof = null;
      }
    }

    const firewall = scanPromptAndPayment(req.prompt, {
      allowlistedAddresses: this.cfg.allowlistBook.listActiveAddresses(),
      recipientAddress: declaredRecipient,
    });

    const currentNonce = this.cfg.zkApp.nonce.get();
    const currentAuditRoot = this.cfg.zkApp.auditChainRoot.get();
    const policyCommitment = this.cfg.zkApp.policyCommitment.get();
    const allowlistRoot = this.cfg.zkApp.vendorAllowlistRoot.get();

    // 1. Firewall hard block -> HTTP 403 Forbidden
    if (!firewall.allowed) {
      const auditEntry = this.cfg.auditChain.append({
        eventType: 'X402_FIREWALL_BLOCKED',
        httpStatus: 403,
        promptDigestSha256: firewall.normalizedDigestSha256,
        deliverableCommitment: '0',
        minaAuditChainRoot: currentAuditRoot.toString(),
        nonce: currentNonce.toString(),
        firewallAllowed: false,
        riskScore: firewall.riskScore,
        reason: firewall.findings.map((f) => `${f.code}: ${f.detail}`).join('; '),
      });
      return {
        status: 403,
        headers: {
          'content-type': 'application/json',
          'x-firewall-status': 'BLOCKED',
          'x-firewall-risk-score': String(firewall.riskScore),
          'x-audit-sha256': auditEntry.entrySha256,
        },
        body: {
          error: 'Prompt or payment payload blocked by MinaAgentProof Firewall',
          riskScore: firewall.riskScore,
          findings: firewall.findings,
          auditSha256: auditEntry.entrySha256,
        },
        firewall,
        auditEntry,
      };
    }

    // 2. No payment proof -> HTTP 402 Payment Required challenge
    if (!proofHeaderRaw) {
      const expectedDeliverable = commitDeliverable(
        req.deliverablePayload ?? `${req.method}:${req.path}:${this.cfg.defaultDeliverableLabel ?? 'resource'}`
      );
      const auditEntry = this.cfg.auditChain.append({
        eventType: 'X402_CHALLENGE_ISSUED',
        httpStatus: 402,
        promptDigestSha256: firewall.normalizedDigestSha256,
        deliverableCommitment: expectedDeliverable.poseidonCommitment.toString(),
        minaAuditChainRoot: currentAuditRoot.toString(),
        nonce: currentNonce.toString(),
        firewallAllowed: true,
        riskScore: firewall.riskScore,
        reason: 'Issued Mina x402 zero-knowledge payment challenge',
      });
      return {
        status: 402,
        headers: {
          'content-type': 'application/json',
          'x-payment-required': 'true',
          'x-payment-scheme': 'mina-zk-x402-v1',
          'x-mina-zkapp': this.cfg.zkApp.address.toBase58(),
          'x-mina-policy-commitment': policyCommitment.toString(),
          'x-mina-allowlist-root': allowlistRoot.toString(),
          'x-mina-challenge-nonce': currentNonce.toString(),
          'x-mina-price-nanomina': this.cfg.requiredPriceNanomina.toString(),
          'x-deliverable-commitment': expectedDeliverable.poseidonCommitment.toString(),
          'x-audit-sha256': auditEntry.entrySha256,
        },
        body: {
          status: 402,
          scheme: 'mina-zk-x402-v1',
          zkAppAddress: this.cfg.zkApp.address.toBase58(),
          policyCommitment: policyCommitment.toString(),
          vendorAllowlistRoot: allowlistRoot.toString(),
          challengeNonce: currentNonce.toString(),
          requiredPriceNanomina: this.cfg.requiredPriceNanomina.toString(),
          expectedDeliverableCommitment: expectedDeliverable.poseidonCommitment.toString(),
          note: 'Submit private MerkleMap vendor witness & Pasta Schnorr proof via X-Payment-Proof header',
        },
        firewall,
        auditEntry,
      };
    }

    // 3. Verify & execute real AgentPolicyZkApp.authorizeAgentSpend() on Mina
    if (!parsedProof) {
      const auditEntry = this.cfg.auditChain.append({
        eventType: 'X402_POLICY_REJECTED',
        httpStatus: 403,
        promptDigestSha256: firewall.normalizedDigestSha256,
        deliverableCommitment: '0',
        minaAuditChainRoot: currentAuditRoot.toString(),
        nonce: currentNonce.toString(),
        firewallAllowed: true,
        riskScore: firewall.riskScore,
        reason: 'Malformed JSON in X-Payment-Proof header',
      });
      return {
        status: 403,
        headers: {
          'content-type': 'application/json',
          'x-payment-verified': 'false',
          'x-audit-sha256': auditEntry.entrySha256,
        },
        body: { error: 'Malformed X-Payment-Proof JSON' },
        firewall,
        auditEntry,
      };
    }

    try {
      const agentPubKey = PublicKey.fromBase58(parsedProof.agentPublicKey);
      const vendorPubKey = PublicKey.fromBase58(parsedProof.vendorPublicKey);
      const perTxCap = UInt64.from(parsedProof.perTxCapNanomina);
      const epochCap = UInt64.from(parsedProof.epochCapNanomina);
      const paymentAmount = UInt64.from(parsedProof.paymentNanomina);
      const expectedNonce = UInt64.from(parsedProof.nonce);
      const agentSig = Signature.fromBase58(parsedProof.agentSignatureBase58);
      const vendorKeyHash = hashPublicKey(vendorPubKey);
      const vendorWitness = this.cfg.allowlistBook.getWitness(vendorPubKey);

      if (paymentAmount.lessThan(this.cfg.requiredPriceNanomina).toBoolean()) {
        throw new Error(
          `Underpayment: offered ${paymentAmount.toString()} < required ${this.cfg.requiredPriceNanomina.toString()}`
        );
      }

      const deliverableCommitment = commitDeliverable(
        req.deliverablePayload ?? ''
      );
      const headerCommitment = Field(
        // Use exact deliverableSha256 from header via lossless 128-bit limb hash
        (await import('../contracts/types.js')).sha256HexToPoseidonField(
          parsedProof.deliverableSha256
        )
      );
      if (
        req.deliverablePayload !== undefined &&
        !deliverableCommitment.poseidonCommitment.equals(headerCommitment).toBoolean()
      ) {
        throw new Error('Header deliverableSha256 does not match request deliverable payload');
      }

      const tx = await Mina.transaction(this.cfg.feePayerPublicKey, async () => {
        await this.cfg.zkApp.authorizeAgentSpend(
          agentPubKey,
          perTxCap,
          epochCap,
          paymentAmount,
          vendorKeyHash,
          vendorWitness,
          expectedNonce,
          firewall.verdictField,
          firewall.poseidonPromptDigest,
          headerCommitment,
          agentSig
        );
      });
      await tx.prove();
      await tx.sign([this.cfg.feePayerPrivateKey]).send();

      const updatedAuditRoot = this.cfg.zkApp.auditChainRoot.get();
      const updatedNonce = this.cfg.zkApp.nonce.get();
      const updatedEpochSpent = this.cfg.zkApp.epochSpent.get();

      const auditEntry = this.cfg.auditChain.append({
        eventType: 'X402_PAYMENT_APPROVED',
        httpStatus: 200,
        promptDigestSha256: firewall.normalizedDigestSha256,
        deliverableCommitment: headerCommitment.toString(),
        minaAuditChainRoot: updatedAuditRoot.toString(),
        nonce: expectedNonce.toString(),
        firewallAllowed: true,
        riskScore: firewall.riskScore,
        reason: 'Verified on Mina AgentPolicyZkApp (caps, private MerkleMap allowlist, Pasta sig, monotonic nonce)',
      });

      return {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-payment-verified': 'true',
          'x-payment-scheme': 'mina-zk-x402-v1',
          'x-mina-audit-root': updatedAuditRoot.toString(),
          'x-mina-next-nonce': updatedNonce.toString(),
          'x-audit-sha256': auditEntry.entrySha256,
          'x-audit-ed25519-sig': auditEntry.ed25519SignatureBase64,
        },
        body: {
          status: 200,
          verified: true,
          minaAuditChainRoot: updatedAuditRoot.toString(),
          nextNonce: updatedNonce.toString(),
          epochSpentNanomina: updatedEpochSpent.toString(),
          deliverableCommitment: headerCommitment.toString(),
          auditEntry,
        },
        firewall,
        auditEntry,
      };
    } catch (err) {
      const reason = (err as Error).message || 'Mina zkApp policy verification failed';
      const auditEntry = this.cfg.auditChain.append({
        eventType: 'X402_POLICY_REJECTED',
        httpStatus: 403,
        promptDigestSha256: firewall.normalizedDigestSha256,
        deliverableCommitment: '0',
        minaAuditChainRoot: currentAuditRoot.toString(),
        nonce: currentNonce.toString(),
        firewallAllowed: true,
        riskScore: firewall.riskScore,
        reason,
      });

      return {
        status: 403,
        headers: {
          'content-type': 'application/json',
          'x-payment-verified': 'false',
          'x-audit-sha256': auditEntry.entrySha256,
        },
        body: {
          status: 403,
          verified: false,
          error: reason,
          auditSha256: auditEntry.entrySha256,
        },
        firewall,
        auditEntry,
      };
    }
  }
}

/**
 * Drop-in Node.js `http.createServer` handler adapter for `X402MinaGuard`.
 */
export function createNodeHttpX402Handler(guard: X402MinaGuard) {
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let prompt = '';
    let deliverablePayload: string | undefined;
    if (rawBody.trim().length > 0) {
      try {
        const parsed = JSON.parse(rawBody) as {
          prompt?: string;
          deliverablePayload?: string;
        };
        prompt = parsed.prompt ?? '';
        deliverablePayload = parsed.deliverablePayload;
      } catch {
        prompt = rawBody;
      }
    }
    const headers: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      headers[k.toLowerCase()] = Array.isArray(v) ? v[0] : v;
    }

    const result = await guard.handle({
      method: req.method ?? 'POST',
      path: req.url ?? '/',
      prompt,
      deliverablePayload,
      headers,
    });

    res.writeHead(result.status, result.headers);
    res.end(JSON.stringify(result.body, null, 2));
  };
}
