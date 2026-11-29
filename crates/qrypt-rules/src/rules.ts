import type { CryptographicRole, Severity } from "@qrypt/core";

export interface CryptoRule {
  readonly id: string;
  readonly version: string;
  readonly algorithmId: string;
  readonly algorithmName: string;
  readonly role: CryptographicRole;
  readonly severity: Severity;
  readonly quantumReadiness: "quantum-vulnerable" | "post-quantum" | "hybrid" | "unknown";
  readonly detectionMethod: "exact-api" | "configuration";
  readonly patterns: readonly RegExp[];
  readonly rationale: string;
  readonly standardsReferences: readonly string[];
}

const rule = (definition: Omit<CryptoRule, "version">): CryptoRule => ({ ...definition, version: "1.0.0" });

export const BUILTIN_RULES: readonly CryptoRule[] = Object.freeze([
  rule({ id: "pqc.rsa-api", algorithmId: "RSA", algorithmName: "RSA", role: "digital-signature", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "exact-api", patterns: [
    /\b(?:rsa|RSA|Rsa)\s*(?:::|\.)\s*(?:Rsa)?(?:PrivateKey|PublicKey|Sign|Verify|Encrypt|Decrypt|New|Generate|PKCS1v15|OAEP|PSS)\b/u,
    /\bRsa(?:PrivateKey|PublicKey)\b/u,
    /\b(?:crypto\s*\/\s*rsa|openssl\s*::\s*rsa)\b/u,
  ], rationale: "RSA public-key operations rely on factoring assumptions that are vulnerable to a sufficiently capable quantum computer.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.ecdsa-api", algorithmId: "ECDSA", algorithmName: "ECDSA", role: "digital-signature", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "exact-api", patterns: [
    /\b(?:ecdsa|ECDSA)\s*(?:::|\.)\s*(?:Sign|Verify|SigningKey|VerifyingKey|PrivateKey|PublicKey|New)\b/u,
    /\b(?:P256|P384|P521)\s*(?:::|\.)\s*(?:SigningKey|VerifyingKey|sign|verify)\b/u,
    /\b(?:crypto\s*\/\s*ecdsa|openssl\s*::\s*ec)\b/u,
  ], rationale: "ECDSA is an elliptic-curve public-key signature scheme and is vulnerable to Shor's algorithm.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.ecdh-api", algorithmId: "ECDH", algorithmName: "ECDH", role: "key-establishment", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "exact-api", patterns: [
    /\b(?:ecdh|ECDH)\s*(?:::|\.)\s*(?:Derive|derive|New|PrivateKey|PublicKey|diffie_hellman)\b/u,
    /\b(?:P256|P384|P521)\s*(?:::|\.)\s*(?:diffie_hellman|agree)\b/u,
    /\b(?:crypto\s*\/\s*ecdh|crypto\s*\/\s*elliptic)\b/u,
  ], rationale: "ECDH key establishment relies on elliptic-curve discrete logarithms and is vulnerable to Shor's algorithm.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.ed25519-api", algorithmId: "Ed25519", algorithmName: "Ed25519", role: "digital-signature", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "exact-api", patterns: [
    /\b(?:ed25519|Ed25519)\s*(?:::|\.)\s*(?:SigningKey|VerifyingKey|sign|verify|GenerateKey|NewKeyFromSeed)\b/u,
    /\b(?:crypto\s*\/\s*ed25519|ed25519_dalek)\b/u,
  ], rationale: "Ed25519 is a classical elliptic-curve signature scheme and is vulnerable to Shor's algorithm.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.dsa-api", algorithmId: "DSA", algorithmName: "DSA", role: "digital-signature", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "exact-api", patterns: [
    /\b(?:dsa|DSA)\s*(?:::|\.)\s*(?:Sign|Verify|Generate|PrivateKey|PublicKey|New)\b/u,
    /\b(?:crypto\s*\/\s*dsa|openssl\s*::\s*dsa)\b/u,
  ], rationale: "DSA is a classical discrete-logarithm signature algorithm and is vulnerable to Shor's algorithm.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.dh-api", algorithmId: "DH", algorithmName: "Diffie-Hellman", role: "key-establishment", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "exact-api", patterns: [
    /\b(?:DiffieHellman|diffie_hellman|DH)\s*(?:::|\.)\s*(?:Generate|generate|Compute|compute|PrivateKey|PublicKey|SharedSecret)\b/u,
    /\b(?:crypto\s*\/\s*dh|crypto\s*\/\s*dhkem)\b/u,
  ], rationale: "Finite-field Diffie-Hellman key establishment relies on a discrete-logarithm assumption vulnerable to Shor's algorithm.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.ml-kem-api", algorithmId: "ML-KEM", algorithmName: "ML-KEM", role: "key-establishment", severity: "informational", quantumReadiness: "post-quantum", detectionMethod: "exact-api", patterns: [
    /\b(?:MLKEM|MlKem|ml_kem|mlkem|Kyber)\b/u,
  ], rationale: "This identifier appears to reference a post-quantum key-encapsulation mechanism; confirm the implementation and parameter set.", standardsReferences: ["FIPS-203"] }),
  rule({ id: "pqc.ml-dsa-api", algorithmId: "ML-DSA", algorithmName: "ML-DSA", role: "digital-signature", severity: "informational", quantumReadiness: "post-quantum", detectionMethod: "exact-api", patterns: [
    /\b(?:MLDSA|MlDsa|ml_dsa|mldsa|Dilithium)\b/u,
  ], rationale: "This identifier appears to reference a post-quantum signature scheme; confirm the implementation and parameter set.", standardsReferences: ["FIPS-204"] }),
  rule({ id: "pqc.slh-dsa-api", algorithmId: "SLH-DSA", algorithmName: "SLH-DSA", role: "digital-signature", severity: "informational", quantumReadiness: "post-quantum", detectionMethod: "exact-api", patterns: [
    /\b(?:SLHDSA|SlhDsa|slh_dsa|slhdsa|SPHINCS)\b/u,
  ], rationale: "This identifier appears to reference a stateless hash-based post-quantum signature scheme; confirm the implementation and parameter set.", standardsReferences: ["FIPS-205"] }),
  rule({ id: "pqc.rsa-config", algorithmId: "RSA", algorithmName: "RSA", role: "digital-signature", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "configuration", patterns: [
    /\bRSA(?:[-_ ]?(?:1024|2048|3072|4096|8192))?\b/iu,
  ], rationale: "A configuration value names RSA. Confirm whether it is used for key establishment, signatures, or compatibility only.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.ec-config", algorithmId: "EC", algorithmName: "Elliptic-curve cryptography", role: "unknown", severity: "high", quantumReadiness: "quantum-vulnerable", detectionMethod: "configuration", patterns: [
    /\b(?:ECDSA|ECDH|P-256|P-384|P-521|secp256r1|prime256v1|X25519|Ed25519)\b/iu,
  ], rationale: "A configuration value names classical elliptic-curve cryptography. Determine the operation and migration impact.", standardsReferences: ["NIST-IR-8547"] }),
  rule({ id: "pqc.pqc-config", algorithmId: "PQC", algorithmName: "Post-quantum cryptography", role: "unknown", severity: "informational", quantumReadiness: "post-quantum", detectionMethod: "configuration", patterns: [
    /\b(?:ML[-_ ]?KEM|Kyber|ML[-_ ]?DSA|Dilithium|SLH[-_ ]?DSA|SPHINCS\+?)\b/iu,
  ], rationale: "A configuration value names a post-quantum algorithm. Verify the concrete standard, parameter set, provider and protocol compatibility.", standardsReferences: ["FIPS-203", "FIPS-204", "FIPS-205"] }),
  rule({ id: "crypto.aes-api", algorithmId: "AES", algorithmName: "AES", role: "encryption", severity: "informational", quantumReadiness: "unknown", detectionMethod: "exact-api", patterns: [
    /\b(?:aes|AES)\s*(?:::|\.)\s*(?:NewCipher|new|Aes128|Aes192|Aes256)\b/u,
    /\b(?:createCipheriv|AesGcm|AesCtr)\b/u,
  ], rationale: "A deterministic API pattern suggests AES use. The mode, key size, nonce handling and operational context need separate review.", standardsReferences: [] }),
  rule({ id: "crypto.sha-api", algorithmId: "SHA-2", algorithmName: "SHA-2", role: "hashing", severity: "informational", quantumReadiness: "unknown", detectionMethod: "exact-api", patterns: [
    /\b(?:sha2|SHA2)\s*(?:::|\.)\s*(?:Sha256|Sha384|Sha512|New)\b/u,
    /\b(?:sha256|sha384|sha512)\s*(?:::|\.)\s*(?:New|Digest|Sum)\b/u,
  ], rationale: "A deterministic API pattern suggests SHA-2 use. Qrypt does not infer that the use is secure or appropriate without its purpose and parameters.", standardsReferences: [] }),
  rule({ id: "protocol.tls-api", algorithmId: "TLS", algorithmName: "TLS protocol", role: "protocol", severity: "informational", quantumReadiness: "unknown", detectionMethod: "exact-api", patterns: [
    /\b(?:crypto\s*\/\s*tls|tls\s*::\s*Connector|TlsConnector|rustls\s*::\s*(?:ClientConfig|ServerConfig)|SslConnector)\b/u,
  ], rationale: "A TLS implementation or configuration API was referenced. Inspect protocol versions, cipher suites, certificates and peer support.", standardsReferences: [] }),
]);

export function validateRuleSet(rules: readonly CryptoRule[]): CryptoRule[] {
  const ids = new Set<string>();
  for (const item of rules) {
    if (!/^[a-z0-9][a-z0-9.-]{2,127}$/u.test(item.id)) throw new Error("Invalid rule id: " + item.id);
    if (ids.has(item.id)) throw new Error("Duplicate rule id: " + item.id);
    if (item.patterns.length === 0 || item.patterns.length > 64) throw new Error("Rule must have 1 to 64 patterns: " + item.id);
    ids.add(item.id);
  }
  return [...rules];
}
