import {
  KeyObject,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from 'node:crypto';

export interface AuditEntryPayload {
  sequence: number;
  timestampIso: string;
  eventType:
    | 'X402_CHALLENGE_ISSUED'
    | 'X402_PAYMENT_APPROVED'
    | 'X402_FIREWALL_BLOCKED'
    | 'X402_POLICY_REJECTED'
    | 'ESCROW_MILESTONE_SETTLED';
  httpStatus: 200 | 402 | 403;
  promptDigestSha256: string;
  deliverableCommitment: string;
  minaAuditChainRoot: string;
  nonce: string;
  firewallAllowed: boolean;
  riskScore: number;
  reason: string;
}

export interface SignedAuditEntry extends AuditEntryPayload {
  prevEntrySha256: string;
  entrySha256: string;
  ed25519SignatureBase64: string;
}

export interface SerializedAuditChain {
  schemaVersion: 'mina-agent-proof-audit-v1';
  issuer: 'WebinStudio (145-65-00656)';
  ed25519PublicKeyPem: string;
  entries: SignedAuditEntry[];
}

export interface AuditChainVerificationResult {
  valid: boolean;
  entryCount: number;
  errors: string[];
}

function canonicalPayloadHash(
  prevEntrySha256: string,
  payload: AuditEntryPayload
): string {
  const canonical = JSON.stringify({
    prevEntrySha256,
    sequence: payload.sequence,
    timestampIso: payload.timestampIso,
    eventType: payload.eventType,
    httpStatus: payload.httpStatus,
    promptDigestSha256: payload.promptDigestSha256,
    deliverableCommitment: payload.deliverableCommitment,
    minaAuditChainRoot: payload.minaAuditChainRoot,
    nonce: payload.nonce,
    firewallAllowed: payload.firewallAllowed,
    riskScore: payload.riskScore,
    reason: payload.reason,
  });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Tamper-evident Ed25519 + SHA-256 off-chain audit ledger synchronized with
 * the on-chain Mina Poseidon `auditChainRoot`.
 */
export class Ed25519AuditChain {
  private readonly privateKey: KeyObject;
  private readonly publicKeyPem: string;
  private readonly entries: SignedAuditEntry[] = [];

  constructor() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    this.privateKey = privateKey;
    this.publicKeyPem = publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
  }

  getPublicKeyPem(): string {
    return this.publicKeyPem;
  }

  getEntries(): readonly SignedAuditEntry[] {
    return this.entries;
  }

  append(
    input: Omit<AuditEntryPayload, 'sequence' | 'timestampIso'> & {
      timestampIso?: string;
    }
  ): SignedAuditEntry {
    const sequence = this.entries.length;
    const prevEntrySha256 =
      sequence === 0 ? '0'.repeat(64) : this.entries[sequence - 1].entrySha256;

    const payload: AuditEntryPayload = {
      sequence,
      timestampIso: input.timestampIso ?? new Date().toISOString(),
      eventType: input.eventType,
      httpStatus: input.httpStatus,
      promptDigestSha256: input.promptDigestSha256,
      deliverableCommitment: input.deliverableCommitment,
      minaAuditChainRoot: input.minaAuditChainRoot,
      nonce: input.nonce,
      firewallAllowed: input.firewallAllowed,
      riskScore: input.riskScore,
      reason: input.reason,
    };

    const entrySha256 = canonicalPayloadHash(prevEntrySha256, payload);
    const sigBuf = sign(null, Buffer.from(entrySha256, 'utf8'), this.privateKey);
    const entry: SignedAuditEntry = {
      ...payload,
      prevEntrySha256,
      entrySha256,
      ed25519SignatureBase64: sigBuf.toString('base64'),
    };
    this.entries.push(entry);
    return entry;
  }

  exportSerialized(): SerializedAuditChain {
    return {
      schemaVersion: 'mina-agent-proof-audit-v1',
      issuer: 'WebinStudio (145-65-00656)',
      ed25519PublicKeyPem: this.publicKeyPem,
      entries: [...this.entries],
    };
  }

  verifySelf(): AuditChainVerificationResult {
    return verifySerializedAuditChain(this.exportSerialized());
  }
}

export function verifySerializedAuditChain(
  chain: SerializedAuditChain
): AuditChainVerificationResult {
  const errors: string[] = [];
  if (chain.schemaVersion !== 'mina-agent-proof-audit-v1') {
    errors.push(`Unsupported schemaVersion: ${String(chain.schemaVersion)}`);
    return { valid: false, entryCount: chain.entries?.length ?? 0, errors };
  }

  let pubKey: KeyObject;
  try {
    pubKey = createPublicKey(chain.ed25519PublicKeyPem);
  } catch (err) {
    errors.push(`Invalid Ed25519 public key PEM: ${(err as Error).message}`);
    return { valid: false, entryCount: chain.entries.length, errors };
  }

  for (let i = 0; i < chain.entries.length; i += 1) {
    const entry = chain.entries[i];
    const expectedPrev = i === 0 ? '0'.repeat(64) : chain.entries[i - 1].entrySha256;

    if (entry.sequence !== i) {
      errors.push(`Entry ${i}: sequence mismatch (got ${entry.sequence})`);
    }
    if (entry.prevEntrySha256 !== expectedPrev) {
      errors.push(`Entry ${i}: broken prevEntrySha256 link`);
    }

    const recomputed = canonicalPayloadHash(entry.prevEntrySha256, entry);
    if (recomputed !== entry.entrySha256) {
      errors.push(`Entry ${i}: entrySha256 digest mismatch (tampered payload)`);
    }

    const sigOk = verify(
      null,
      Buffer.from(entry.entrySha256, 'utf8'),
      pubKey,
      Buffer.from(entry.ed25519SignatureBase64, 'base64')
    );
    if (!sigOk) {
      errors.push(`Entry ${i}: invalid Ed25519 signature`);
    }
  }

  return {
    valid: errors.length === 0,
    entryCount: chain.entries.length,
    errors,
  };
}
