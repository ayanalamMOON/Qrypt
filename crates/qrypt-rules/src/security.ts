import { sha256, stableId, type SecurityFinding, type Severity } from "@qrypt/core";
import { maskCommentsPreserveStrings, type ParsedSource } from "@qrypt/parsers";

export interface SecurityRuleContext {
  readonly repositoryId: string;
  readonly filePath: string;
  readonly source: string;
  readonly parsed: ParsedSource;
}

interface SecurityPattern {
  readonly pattern: RegExp;
  readonly includeStrings?: boolean;
}

export interface SecurityRule {
  readonly id: string;
  readonly version: string;
  readonly title: string;
  readonly category: SecurityFinding["category"];
  readonly severity: Severity;
  readonly confidence: number;
  readonly cwe: readonly string[];
  readonly owasp: readonly string[];
  readonly patterns: readonly SecurityPattern[];
  readonly attackPath: string;
  readonly impact: string;
  readonly mitigation: readonly string[];
  readonly references: readonly string[];
  readonly rationale: string;
}

const cwe = (id: number) => `https://cwe.mitre.org/data/definitions/${id}.html`;
const rule = (definition: Omit<SecurityRule, "version">): SecurityRule => ({ ...definition, version: "1.0.0" });

export const BUILTIN_SECURITY_RULES: readonly SecurityRule[] = Object.freeze([
  rule({
    id: "security.sql-injection", title: "Potential SQL injection", category: "injection", severity: "high", confidence: 0.74, cwe: ["CWE-89"], owasp: ["A03:2021 Injection"],
    patterns: [{ pattern: /\b(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*["']\s*\+)/iu, includeStrings: true }],
    attackPath: "If an untrusted request value reaches this dynamically assembled database statement without parameter binding, an attacker may change the query structure. Verify the input source, database driver, authorization checks, and caller path; the pattern alone does not establish reachability.",
    impact: "Depending on the database account and exposed operation, impact can include unauthorized data access or modification.",
    mitigation: ["Use prepared statements or the database driver's parameter binding for every external value.", "Give the application database account only the permissions its routes require.", "Trace the query's callers and add an authorization check before sensitive records are accessed."],
    references: [cwe(89)], rationale: "A database query API appears to receive a concatenated or interpolated statement. Static matching cannot confirm that attacker-controlled data reaches it.",
  }),
  rule({
    id: "security.command-injection", title: "Potential shell command injection", category: "injection", severity: "high", confidence: 0.68, cwe: ["CWE-78"], owasp: ["A03:2021 Injection"],
    patterns: [{ pattern: /\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)/iu, includeStrings: true }],
    attackPath: "If external input is incorporated into this command and a shell interprets the resulting string, crafted input may cause unintended commands to run with the application's operating-system privileges. Confirm whether a shell is used and trace the value's origin.",
    impact: "Successful abuse can expose or alter data available to the service account and may disrupt the host or application.",
    mitigation: ["Avoid shell command construction; call a fixed executable with a separate argument array and shell execution disabled.", "Validate each argument against a narrow allowlist and reject unexpected values.", "Run the service with minimal operating-system permissions and apply execution timeouts."],
    references: [cwe(78)], rationale: "A shell-oriented process API appears to receive a dynamically constructed command string. Reachability and shell behavior require review.",
  }),
  rule({
    id: "security.dynamic-code-execution", title: "Dynamic code execution", category: "injection", severity: "high", confidence: 0.82, cwe: ["CWE-95"], owasp: ["A03:2021 Injection"],
    patterns: [{ pattern: /\b(?:eval|Function)\s*\(/u }],
    attackPath: "If data controlled by a user or remote service reaches this dynamic evaluator, that data may execute as code inside the application process. Check all callers and data sources before deciding whether the path is reachable.",
    impact: "Execution can inherit the process's file, network, and credential access.",
    mitigation: ["Replace dynamic evaluation with a parser for the required data format or a fixed operation map.", "Keep untrusted data as data and validate it against a strict schema.", "If dynamic evaluation is unavoidable, isolate it from application credentials and sensitive files."],
    references: [cwe(95)], rationale: "A dynamic code evaluation API is present. This is a high-risk sink when untrusted data can reach it.",
  }),
  rule({
    id: "security.dom-xss", title: "Potential cross-site scripting sink", category: "cross-site-scripting", severity: "high", confidence: 0.72, cwe: ["CWE-79"], owasp: ["A03:2021 Injection"],
    patterns: [{ pattern: /(?:\.innerHTML\s*=|\.insertAdjacentHTML\s*\(|dangerouslySetInnerHTML\s*[:=])/u }],
    attackPath: "If attacker-controlled text reaches this raw HTML rendering sink without context-appropriate sanitization, a victim viewing the affected page may run script in the application's origin. Confirm the data source and framework rendering path.",
    impact: "A successful cross-site scripting path may expose the victim's page data or perform actions available to their authenticated session.",
    mitigation: ["Render untrusted values as text using textContent or the framework's escaped text binding.", "When rich HTML is required, sanitize it with a maintained allowlist-based HTML sanitizer.", "Add a restrictive Content Security Policy as a defense-in-depth control."],
    references: [cwe(79)], rationale: "A raw HTML DOM or framework sink is present. The finding does not prove that untrusted content reaches it.",
  }),
  rule({
    id: "security.tls-verification-disabled", title: "TLS certificate verification disabled", category: "tls", severity: "high", confidence: 0.88, cwe: ["CWE-295"], owasp: ["A02:2021 Cryptographic Failures"],
    patterns: [
      { pattern: /\b(?:rejectUnauthorized|InsecureSkipVerify|verify)\s*[:=]\s*false\b/iu },
      { pattern: /\bCERT_NONE\b/u },
      { pattern: /danger_accept_invalid_certs\s*\(\s*true\s*\)/u },
    ],
    attackPath: "When this setting applies to a live client connection, a network attacker positioned between the client and server may impersonate the peer because the certificate chain is not checked. Verify whether this is test-only configuration or active runtime behavior.",
    impact: "Sensitive traffic may be intercepted or modified on affected connections.",
    mitigation: ["Enable certificate and hostname verification in every production client.", "Use the platform trust store or a reviewed private CA configuration instead of disabling verification.", "Keep test-only insecure settings isolated from production configuration."],
    references: [cwe(295)], rationale: "A configuration or API pattern disables normal certificate validation; confirm the environment in which it is used.",
  }),
  rule({
    id: "security.hardcoded-credential", title: "Possible hardcoded credential", category: "secrets", severity: "high", confidence: 0.76, cwe: ["CWE-798"], owasp: ["A07:2021 Identification and Authentication Failures"],
    patterns: [
      { pattern: /\b(?:[A-Z0-9_]*(?:PASS(?:WORD|WD)?|SECRET|API[_-]?KEY|ACCESS[_-]?TOKEN|CLIENT[_-]?SECRET|PRIVATE[_-]?KEY)[A-Z0-9_]*|password|passwd|pass|secret|api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*(?:["'][^"'\r\n]{8,}["']|[A-Za-z0-9_./+=-]{16,})/iu, includeStrings: true },
      { pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35})\b/u, includeStrings: true },
      { pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/u, includeStrings: true },
      { pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^:\s/@]+:[^@\s/]{8,}@/iu, includeStrings: true },
    ],
    attackPath: "If this literal is a live credential and the repository, build artifact, or its history is accessible to an attacker, the credential may be reused to access the associated service. The matched value is intentionally not copied into the finding.",
    impact: "A valid exposed credential can grant access according to the identity's permissions until it is revoked or expires.",
    mitigation: ["Revoke and rotate the credential if it was ever valid; removing it from the current file does not remove it from Git history.", "Load secrets at runtime from an approved secret manager or protected environment injection.", "Use a narrowly scoped identity and audit recent use of the exposed credential."],
    references: [cwe(798)], rationale: "A credential-like variable is assigned a string literal. Placeholder values and test fixtures may be false positives; review without copying the value into logs or reports.",
  }),
  rule({
    id: "security.unsafe-deserialization", title: "Unsafe deserialization of structured data", category: "deserialization", severity: "high", confidence: 0.78, cwe: ["CWE-502"], owasp: ["A08:2021 Software and Data Integrity Failures"],
    patterns: [
      { pattern: /\b(?:pickle\.(?:load|loads)|yaml\.unsafe_load)\s*\(/iu },
      { pattern: /\bObjectInputStream\s*\([^)]*\)\s*\.\s*readObject\s*\(/u },
      { pattern: /\bunserialize\s*\(/u },
    ],
    attackPath: "If attacker-controlled serialized data reaches this object deserializer, crafted object state may trigger unsafe behavior during reconstruction. Confirm the data source, library safeguards, and allowed type set.",
    impact: "Depending on the runtime and deserialized types, impact can include denial of service or execution of unintended application behavior.",
    mitigation: ["Prefer a data-only format with strict schema validation for untrusted inputs.", "Use safe loader APIs and explicitly allow only expected types.", "Authenticate serialized messages and reject data from untrusted sources before deserialization."],
    references: [cwe(502)], rationale: "A known unsafe object-deserialization API appears in the source; the trust level of the input was not inferred.",
  }),
  rule({
    id: "security.weak-hash", title: "Legacy or collision-prone hash algorithm", category: "cryptography", severity: "medium", confidence: 0.68, cwe: ["CWE-328"], owasp: ["A02:2021 Cryptographic Failures"],
    patterns: [
      { pattern: /\b(?:MD5|SHA-?1)\b/iu, includeStrings: true },
      { pattern: /createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)/iu, includeStrings: true },
    ],
    attackPath: "If this digest is used to authenticate data, verify signatures, store passwords, or make collision-sensitive decisions, an attacker may exploit the algorithm's limitations. A legacy digest used only for a non-security checksum may have lower impact.",
    impact: "Collision attacks or inadequate password resistance may undermine integrity or account security, depending on the digest's purpose.",
    mitigation: ["For collision-resistant integrity checks, use a modern hash such as SHA-256 or SHA-3 and a keyed MAC when authenticity is required.", "For passwords, use a password-specific KDF such as Argon2id, scrypt, or bcrypt with a unique salt and reviewed cost parameters.", "Document and remove compatibility-only uses when safe to do so."],
    references: [cwe(328)], rationale: "A legacy digest name or API is present. Qrypt does not assume it is used for passwords or security decisions without data-flow evidence.",
  }),
  rule({
    id: "security.insecure-random-token", title: "Non-cryptographic random source used for a security token", category: "cryptography", severity: "medium", confidence: 0.7, cwe: ["CWE-338"], owasp: ["A02:2021 Cryptographic Failures"],
    patterns: [{ pattern: /(?:\b(?:token|secret|session|nonce|key)\w{0,20}.{0,60}Math\.random\s*\(|Math\.random\s*\(\).{0,60}\b(?:token|secret|session|nonce|key)\w{0,20})/iu }],
    attackPath: "If this value protects a session, reset link, nonce, or secret and an attacker can observe or predict the non-cryptographic generator, the value may be guessed. Confirm the token's security role and runtime exposure.",
    impact: "Predictable security tokens can enable unauthorized access or replay, depending on the protected operation.",
    mitigation: ["Use the platform cryptographic random-number generator for security-sensitive values.", "Generate enough random bytes for the threat model and encode them without reducing entropy.", "Review token lifetime, single-use behavior, and server-side validation."],
    references: [cwe(338)], rationale: "Math.random appears near a token-like identifier. Static matching cannot prove that the value is security-sensitive.",
  }),
  rule({
    id: "security.path-traversal", title: "Potential path traversal from request input", category: "path-traversal", severity: "high", confidence: 0.66, cwe: ["CWE-22"], owasp: ["A01:2021 Broken Access Control"],
    patterns: [{ pattern: /\b(?:readFile|writeFile|createReadStream|open)\s*\(\s*(?:path\.(?:join|resolve)|resolve)\s*\([^\n)]*(?:req(?:uest)?\.(?:query|params|body)|userInput|input)/iu }],
    attackPath: "If a remote user controls part of this filesystem path and the resolved path is not constrained to an allowed directory, traversal may expose or overwrite files available to the service account. Confirm input flow and canonical path checks.",
    impact: "Impact can include reading sensitive files or writing outside the intended upload or data directory.",
    mitigation: ["Resolve the candidate path against a fixed base directory and verify the canonical result remains inside it.", "Map user-visible identifiers to server-side filenames instead of accepting arbitrary paths.", "Apply separate read and write permissions to the service account."],
    references: [cwe(22)], rationale: "A file API appears to combine a path operation with request-like input. Static matching cannot prove path traversal is reachable.",
  }),
  rule({
    id: "security.ssrf-request-input", title: "Potential server-side request forgery", category: "ssrf", severity: "high", confidence: 0.64, cwe: ["CWE-918"], owasp: ["A10:2021 Server-Side Request Forgery"],
    patterns: [{ pattern: /\b(?:fetch|axios\.(?:get|post|request)|got)\s*\(\s*(?:req(?:uest)?\.(?:query|body|params)|userInput|input)\b/iu }],
    attackPath: "If an attacker controls this URL and the server can reach internal services, the endpoint may be induced to make requests on the attacker's behalf. Verify URL validation, redirects, DNS behavior, and network reachability.",
    impact: "An exposed path can disclose internal service responses or reach services unavailable to the external client.",
    mitigation: ["Allowlist destination hosts and schemes; reject private, loopback, link-local, and reserved address ranges after DNS resolution.", "Disable or revalidate redirects and apply strict connect/read timeouts.", "Restrict server egress so application requests cannot reach sensitive internal networks."],
    references: [cwe(918)], rationale: "An outbound request API appears to receive request-like input. Reachability and internal network access were not verified.",
  }),
]);

function maskStrings(source: string, parsed: ParsedSource): string {
  const chars = source.split("");
  for (const token of parsed.tokens) if (token.kind === "string") {
    for (let index = token.startIndex; index < token.endIndex; index += 1) if (chars[index] !== "\n" && chars[index] !== "\r") chars[index] = " ";
  }
  return chars.join("");
}

function lineAt(lineStarts: readonly number[], index: number): number {
  let low = 0;
  let high = lineStarts.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (lineStarts[middle]! <= index) low = middle + 1;
    else high = middle;
  }
  return Math.max(1, low);
}

function looksLikePlaceholder(match: string): boolean {
  const value = match.split(/[:=]/u).at(-1)?.replace(/["']/gu, "").trim().toLowerCase() ?? "";
  return /^(?:change[_ -]?me.*|example.*|placeholder.*|your[_ -].*|dummy.*|test.*|password|secret|xxx+|<.*>|\$\{.*|process\.env\..*|os\.environ.*|env\.get\(.*)$/u.test(value);
}

function findingFor(rule: SecurityRule, context: SecurityRuleContext, index: number, matched: string, lineStarts: readonly number[], syntaxValid: boolean): SecurityFinding {
  const line = lineAt(lineStarts, index);
  return {
    findingId: stableId("sec", [context.repositoryId, context.filePath, rule.id, line].join("\0")),
    repositoryId: context.repositoryId,
    ruleId: rule.id,
    title: rule.title,
    category: rule.category,
    severity: rule.severity,
    cwe: [...rule.cwe],
    owasp: [...rule.owasp],
    evidence: [{
      filePath: context.filePath,
      lineStart: line,
      lineEnd: lineAt(lineStarts, index + Math.max(0, matched.length - 1)),
      snippetHash: sha256(matched),
      description: "Matched deterministic security rule " + rule.id + "; source text is withheld from the finding.",
    }],
    detectionMethod: "ast-pattern",
    confidence: syntaxValid ? rule.confidence : Math.min(rule.confidence, 0.55),
    ruleVersion: rule.version,
    exploitability: "context-dependent",
    attackPath: rule.attackPath,
    impact: rule.impact,
    mitigation: [...rule.mitigation],
    references: [...rule.references],
    rationale: rule.rationale,
  };
}

export class SecurityRuleEngine {
  constructor(private readonly rules: readonly SecurityRule[] = BUILTIN_SECURITY_RULES) {
    const ids = new Set<string>();
    for (const item of rules) {
      if (!/^[a-z0-9][a-z0-9.-]{2,127}$/u.test(item.id) || ids.has(item.id)) throw new Error("Invalid or duplicate security rule id: " + item.id);
      if (!item.patterns.length || item.patterns.length > 64) throw new Error("Security rule must contain 1 to 64 patterns: " + item.id);
      ids.add(item.id);
    }
  }

  match(context: SecurityRuleContext): SecurityFinding[] {
    const uncommented = maskCommentsPreserveStrings(context.source, context.parsed.language);
    const code = maskStrings(uncommented, context.parsed);
    const lineStarts = [0];
    for (let index = 0; index < context.source.length; index += 1) if (context.source[index] === "\n") lineStarts.push(index + 1);
    const syntaxValid = !context.parsed.diagnostics.some((diagnostic) => diagnostic.code === "SYNTAX_ERRORS");
    const findings: SecurityFinding[] = [];
    const seen = new Set<string>();
    for (const item of this.rules) for (const descriptor of item.patterns) {
      const subject = descriptor.includeStrings ? uncommented : code;
      const matcher = new RegExp(descriptor.pattern.source, descriptor.pattern.flags.replace(/[gy]/gu, "") + "g");
      for (const match of subject.matchAll(matcher)) {
        const index = match.index;
        if (index === undefined || !match[0] || item.id === "security.hardcoded-credential" && looksLikePlaceholder(match[0])) continue;
        const line = lineAt(lineStarts, index);
        const key = `${context.filePath}:${line}:${item.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push(findingFor(item, context, index, match[0], lineStarts, syntaxValid));
      }
    }
    return findings.sort((left, right) => left.evidence[0]!.lineStart - right.evidence[0]!.lineStart || left.ruleId.localeCompare(right.ruleId));
  }
}
