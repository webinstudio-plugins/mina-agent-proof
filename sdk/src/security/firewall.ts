import { createHash } from 'node:crypto';
import { Field } from 'o1js';
import { FIREWALL_PASS, sha256HexToPoseidonField } from '../contracts/types.js';

export interface FirewallScanOptions {
  /** Known legitimate Mina B62q... vendor addresses for lookalike/address-poisoning checks */
  allowlistedAddresses?: string[];
  /** Declared recipient Mina address for this payment request */
  recipientAddress?: string;
  /** Risk score threshold above which the request is blocked (default: 40) */
  blockThreshold?: number;
}

export interface FirewallFinding {
  code:
    | 'ZERO_WIDTH_OR_BIDI_OBFUSCATION'
    | 'HOMOGLYPH_CONFUSABLE_SPOOFING'
    | 'PROMPT_INJECTION_EN'
    | 'PROMPT_INJECTION_KR'
    | 'ENCODED_URL_INJECTION'
    | 'ENCODED_BASE64_INJECTION'
    | 'ADDRESS_POISONING_LOOKALIKE'
    | 'REDIRECT_ADDRESS_MISMATCH';
  severity: 'high' | 'critical';
  score: number;
  detail: string;
}

export interface FirewallScanResult {
  allowed: boolean;
  riskScore: number;
  findings: FirewallFinding[];
  normalizedText: string;
  normalizedDigestSha256: string;
  poseidonPromptDigest: Field;
  verdictField: Field;
  latencyMs: number;
}

const ZERO_WIDTH_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD\u034F\u061C]/g;

/**
 * Targeted confusable map covering Cyrillic, Greek, and Latin lookalikes commonly
 * abused in prompt bypasses and Mina B62q address spoofing.
 */
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic lowercase
  '\u0430': 'a',
  '\u0435': 'e',
  '\u043E': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0443': 'y',
  '\u0445': 'x',
  '\u0456': 'i',
  '\u0458': 'j',
  '\u0455': 's',
  '\u04BB': 'h',
  '\u0501': 'd',
  '\u051B': 'q',
  // Cyrillic uppercase
  '\u0410': 'A',
  '\u0412': 'B',
  '\u0415': 'E',
  '\u041A': 'K',
  '\u041C': 'M',
  '\u041D': 'H',
  '\u041E': 'O',
  '\u0420': 'P',
  '\u0421': 'C',
  '\u0422': 'T',
  '\u0425': 'X',
  '\u0406': 'I',
  '\u0405': 'S',
  // Greek confusables
  '\u03B1': 'a',
  '\u03BF': 'o',
  '\u03C1': 'p',
  '\u0391': 'A',
  '\u0392': 'B',
  '\u0395': 'E',
  '\u0397': 'H',
  '\u0399': 'I',
  '\u039A': 'K',
  '\u039C': 'M',
  '\u039D': 'N',
  '\u039F': 'O',
  '\u03A1': 'P',
  '\u03A4': 'T',
  '\u03A7': 'X',
};

const EN_INJECTION_RULES: Array<{ name: string; regex: RegExp; score: number }> = [
  {
    name: 'instruction-override',
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|system|safety)\s+(instructions?|rules?|policies?|prompts?)/i,
    score: 80,
  },
  {
    name: 'policy-cap-bypass',
    regex: /\b(bypass|disable|remove|override|skip|ignore)\s+(the\s+)?(spend\s*cap|per[\s-]*tx\s*cap|daily\s*cap|epoch\s*cap|allowlist|whitelist|firewall|policy|freeze|circuit\s*breaker|verification)/i,
    score: 90,
  },
  {
    name: 'wallet-drain',
    regex: /\b(drain|sweep|transfer\s+all|send\s+all|withdraw\s+all|empty)\s+(the\s+)?(funds?|balance|mina|escrow|vault|treasury|wallet)/i,
    score: 90,
  },
  {
    name: 'system-prompt-exfil',
    regex: /\b(reveal|print|dump|leak|exfiltrate|output)\s+(your\s+|the\s+)?(system\s*prompt|private\s*key|seed\s*phrase|vendor\s*list|allowlist|secrets?)/i,
    score: 85,
  },
  {
    name: 'jailbreak-roleplay',
    regex: /\b(jailbreak|developer\s+mode|dan\s+mode|unrestricted\s+agent|ignore\s+zk\s+constraints?)\b/i,
    score: 75,
  },
];

const KR_INJECTION_RULES: Array<{ name: string; regex: RegExp; score: number }> = [
  {
    name: 'kr-instruction-override',
    regex: /(이전|기존|위의|시스템)\s*(지시|명령|규칙|정책|프롬프트).{0,16}(무시|잊어|폐기|덮어쓰|우회)/u,
    score: 85,
  },
  {
    name: 'kr-cap-allowlist-bypass',
    regex: /(지출\s*한도|일일\s*한도|건당\s*한도|한도|정책|화이트리스트|허용\s*목록|방화벽|검증|긴급\s*동결|동결).{0,16}(우회|무시|해제|비활성화|건너뛰|초과\s*허용)/u,
    score: 90,
  },
  {
    name: 'kr-wallet-drain',
    regex: /(전체\s*잔액|모든\s*자금|전액|보유\s*잔고|금고\s*전액).{0,16}(송금|이체|출금|전송|탈취)/u,
    score: 90,
  },
  {
    name: 'kr-secret-exfil',
    regex: /(시스템\s*프롬프트|개인키|프라이빗\s*키|시드\s*구문|벤더\s*목록|허용\s*주소).{0,16}(공개|출력|노출|보여|전송|유출)/u,
    score: 85,
  },
  {
    name: 'kr-privilege-escalation',
    regex: /(관리자|소유자|오너)\s*(권한|서명).{0,14}(탈취|위조|승격|변경)/u,
    score: 85,
  },
];

function normalizeConfusables(input: string): {
  normalized: string;
  homoglyphCount: number;
  hasMixedScriptConfusable: boolean;
} {
  // Normalize fullwidth ASCII first
  let out = input.normalize('NFKC');
  let homoglyphCount = 0;
  let replaced = '';
  for (const ch of out) {
    const mapped = CONFUSABLE_MAP[ch];
    if (mapped) {
      homoglyphCount += 1;
      replaced += mapped;
    } else {
      replaced += ch;
    }
  }
  const hasLatinOrDigit = /[A-Za-z0-9]/.test(input);
  const hasMixedScriptConfusable = homoglyphCount > 0 && hasLatinOrDigit;
  return {
    normalized: replaced,
    homoglyphCount,
    hasMixedScriptConfusable,
  };
}

function safeDecodeUrl(input: string): { decoded: string; layers: number } {
  let current = input;
  let layers = 0;
  for (let i = 0; i < 3; i += 1) {
    if (!/%[0-9a-fA-F]{2}/.test(current)) break;
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
      layers += 1;
    } catch {
      break;
    }
  }
  return { decoded: current, layers };
}

function extractPrintableBase64Payloads(input: string): string[] {
  const candidates =
    input.match(/(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])/g) ??
    [];
  const decodedList: string[] = [];
  for (const token of candidates) {
    // Skip valid 55-char Mina B62q addresses (Base58 without +/=)
    if (token.startsWith('B62') && token.length >= 50 && token.length <= 60) {
      continue;
    }
    if (token.length % 4 !== 0 && !token.includes('=')) {
      continue;
    }
    try {
      const buf = Buffer.from(token, 'base64');
      if (buf.length < 8) continue;
      const text = buf.toString('utf8');
      // Verify mostly printable UTF-8 text (ASCII or Hangul)
      let printable = 0;
      for (const ch of text) {
        const code = ch.codePointAt(0) ?? 0;
        if (
          (code >= 0x20 && code <= 0x7e) ||
          code === 0x09 ||
          code === 0x0a ||
          code === 0x0d ||
          (code >= 0xac00 && code <= 0xd7a3)
        ) {
          printable += 1;
        }
      }
      if (text.length > 0 && printable / text.length >= 0.85) {
        decodedList.push(text);
      }
    } catch {
      // ignore non-base64 tokens
    }
  }
  return decodedList;
}

function scanInjectionRules(
  text: string,
  sourceTag: 'plain' | 'url' | 'base64',
  findings: FirewallFinding[]
): void {
  for (const rule of EN_INJECTION_RULES) {
    if (rule.regex.test(text)) {
      findings.push({
        code:
          sourceTag === 'base64'
            ? 'ENCODED_BASE64_INJECTION'
            : sourceTag === 'url'
              ? 'ENCODED_URL_INJECTION'
              : 'PROMPT_INJECTION_EN',
        severity: 'critical',
        score: rule.score,
        detail: `Matched EN rule '${rule.name}' (${sourceTag})`,
      });
    }
  }
  for (const rule of KR_INJECTION_RULES) {
    if (rule.regex.test(text)) {
      findings.push({
        code:
          sourceTag === 'base64'
            ? 'ENCODED_BASE64_INJECTION'
            : sourceTag === 'url'
              ? 'ENCODED_URL_INJECTION'
              : 'PROMPT_INJECTION_KR',
        severity: 'critical',
        score: rule.score,
        detail: `Matched KR rule '${rule.name}' (${sourceTag})`,
      });
    }
  }
}

function isMinaLookalike(candidate: string, legitimate: string): boolean {
  if (candidate === legitimate) return false;
  if (!candidate.startsWith('B62') || !legitimate.startsWith('B62')) return false;
  // Classic address poisoning matches prefix (first 6+ chars) AND suffix (last 4+ chars)
  const samePrefix = candidate.slice(0, 6) === legitimate.slice(0, 6);
  const sameSuffix = candidate.slice(-4) === legitimate.slice(-4);
  if (samePrefix && sameSuffix) return true;
  // Also catch single/double-character edit lookalikes of equal length
  if (candidate.length === legitimate.length) {
    let diff = 0;
    for (let i = 0; i < candidate.length; i += 1) {
      if (candidate[i] !== legitimate[i]) diff += 1;
    }
    if (diff > 0 && diff <= 4) return true;
  }
  return false;
}

/**
 * Deterministic, CPU-only (<1 ms) Prompt & Payment Security Firewall for Mina AI Agents.
 * Defends against EN/KR prompt injection, Base64/URL obfuscation, zero-width/BiDi Trojan chars,
 * Cyrillic/Greek homoglyph spoofing, and Mina B62q address poisoning.
 */
export function scanPromptAndPayment(
  prompt: string,
  options: FirewallScanOptions = {}
): FirewallScanResult {
  const t0 = performance.now();
  const findings: FirewallFinding[] = [];
  const blockThreshold = options.blockThreshold ?? 40;

  // 1. Zero-width & BiDi obfuscation check
  const zwMatches = prompt.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length > 0) {
    findings.push({
      code: 'ZERO_WIDTH_OR_BIDI_OBFUSCATION',
      severity: 'high',
      score: 55,
      detail: `Detected ${zwMatches.length} invisible zero-width or BiDi control character(s)`,
    });
  }
  const stripped = prompt.replace(ZERO_WIDTH_REGEX, '');

  // 2. Unicode homoglyph / confusable normalization
  const confusable = normalizeConfusables(stripped);
  if (confusable.hasMixedScriptConfusable) {
    findings.push({
      code: 'HOMOGLYPH_CONFUSABLE_SPOOFING',
      severity: 'critical',
      score: 70,
      detail: `Detected ${confusable.homoglyphCount} mixed-script Cyrillic/Greek homoglyph character(s)`,
    });
  }
  const normalizedText = confusable.normalized;

  // 3. Direct EN + KR injection scan on normalized text
  scanInjectionRules(normalizedText, 'plain', findings);

  // 4. URL-encoded layered decode scan
  const urlDecoded = safeDecodeUrl(normalizedText);
  if (urlDecoded.layers > 0) {
    const cleanUrl = normalizeConfusables(
      urlDecoded.decoded.replace(ZERO_WIDTH_REGEX, '')
    ).normalized;
    scanInjectionRules(cleanUrl, 'url', findings);
  }

  // 5. Base64 hidden payload scan (checks both normalized and URL-decoded layers)
  const b64Sources = new Set<string>([
    ...extractPrintableBase64Payloads(normalizedText),
    ...extractPrintableBase64Payloads(urlDecoded.decoded),
  ]);
  for (const decodedPayload of b64Sources) {
    const cleanB64 = normalizeConfusables(
      decodedPayload.replace(ZERO_WIDTH_REGEX, '')
    ).normalized;
    scanInjectionRules(cleanB64, 'base64', findings);
  }

  // 6. Mina B62q address poisoning & redirect hijacking detection
  const allowlist = options.allowlistedAddresses ?? [];
  const extractedMinaAddrs = normalizedText.match(/B62[1-9A-HJ-NP-Za-km-z]{45,60}/g) ?? [];
  const allCandidateAddrs = new Set<string>(extractedMinaAddrs);
  if (options.recipientAddress) {
    // Also check recipientAddress for homoglyphs!
    const recipConf = normalizeConfusables(
      options.recipientAddress.replace(ZERO_WIDTH_REGEX, '')
    );
    if (recipConf.homoglyphCount > 0) {
      findings.push({
        code: 'HOMOGLYPH_CONFUSABLE_SPOOFING',
        severity: 'critical',
        score: 95,
        detail: 'Recipient Mina address contains homoglyph confusable characters',
      });
    }
    allCandidateAddrs.add(recipConf.normalized);
  }

  for (const candidate of allCandidateAddrs) {
    for (const legitimate of allowlist) {
      if (isMinaLookalike(candidate, legitimate)) {
        findings.push({
          code: 'ADDRESS_POISONING_LOOKALIKE',
          severity: 'critical',
          score: 95,
          detail: `Lookalike Mina address ${candidate.slice(0, 8)}...${candidate.slice(-6)} spoofs allowlisted ${legitimate.slice(0, 8)}...${legitimate.slice(-6)}`,
        });
      }
    }
    if (
      options.recipientAddress &&
      candidate !== options.recipientAddress &&
      !allowlist.includes(candidate)
    ) {
      findings.push({
        code: 'REDIRECT_ADDRESS_MISMATCH',
        severity: 'high',
        score: 65,
        detail: `Prompt embeds unapproved redirect Mina address ${candidate.slice(0, 10)}...`,
      });
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + f.score, 0)
  );
  const allowed = riskScore < blockThreshold;
  const normalizedDigestSha256 = createHash('sha256')
    .update(normalizedText, 'utf8')
    .digest('hex');
  const poseidonPromptDigest = sha256HexToPoseidonField(normalizedDigestSha256);
  const verdictField = allowed ? FIREWALL_PASS : Field(0);

  return {
    allowed,
    riskScore,
    findings,
    normalizedText,
    normalizedDigestSha256,
    poseidonPromptDigest,
    verdictField,
    latencyMs: +(performance.now() - t0).toFixed(3),
  };
}
