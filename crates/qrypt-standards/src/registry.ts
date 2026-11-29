import type { CryptographicRole, Severity } from "@qrypt/core";

export interface AlgorithmRecord {
  readonly id: string;
  readonly displayName: string;
  readonly aliases: readonly string[];
  readonly roles: readonly CryptographicRole[];
  readonly quantumStatus: "quantum-vulnerable" | "post-quantum" | "symmetric-affected" | "unknown";
  readonly recommendedSeverity: Severity;
  readonly standardIds: readonly string[];
  readonly notes: string;
}

export interface StandardRecord {
  readonly id: string;
  readonly title: string;
  readonly publisher: string;
  readonly status: "final" | "draft" | "informational";
  readonly published: string;
  readonly url: string;
  readonly algorithmIds: readonly string[];
}

export const STANDARDS: readonly StandardRecord[] = Object.freeze([
  { id: "FIPS-203", title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard", publisher: "NIST", status: "final", published: "2024-08-13", url: "https://csrc.nist.gov/pubs/fips/203/final", algorithmIds: ["ML-KEM"] },
  { id: "FIPS-204", title: "Module-Lattice-Based Digital Signature Standard", publisher: "NIST", status: "final", published: "2024-08-13", url: "https://csrc.nist.gov/pubs/fips/204/final", algorithmIds: ["ML-DSA"] },
  { id: "FIPS-205", title: "Stateless Hash-Based Digital Signature Standard", publisher: "NIST", status: "final", published: "2024-08-13", url: "https://csrc.nist.gov/pubs/fips/205/final", algorithmIds: ["SLH-DSA"] },
  { id: "NIST-IR-8547", title: "Transition to Post-Quantum Cryptography Standards", publisher: "NIST", status: "final", published: "2026-10-27", url: "https://csrc.nist.gov/pubs/ir/8547/final", algorithmIds: ["RSA", "ECDSA", "ECDH", "DH", "DSA", "Ed25519"] },
]);

export const ALGORITHMS: readonly AlgorithmRecord[] = Object.freeze([
  { id: "RSA", displayName: "RSA", aliases: ["RSA-2048", "RSA-3072", "RSA-4096"], roles: ["digital-signature", "key-establishment", "encryption"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "Classical factoring-based public-key cryptography; the use case must be resolved before choosing a migration target." },
  { id: "ECDSA", displayName: "ECDSA", aliases: ["P-256 ECDSA", "P-384 ECDSA", "secp256r1"], roles: ["digital-signature"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "Classical elliptic-curve signature algorithm." },
  { id: "ECDH", displayName: "ECDH", aliases: ["P-256 ECDH", "P-384 ECDH", "secp256r1"], roles: ["key-establishment"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "Classical elliptic-curve key establishment." },
  { id: "DH", displayName: "Diffie-Hellman", aliases: ["DHE", "finite-field DH"], roles: ["key-establishment"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "Classical finite-field discrete-logarithm key establishment." },
  { id: "DSA", displayName: "DSA", aliases: [], roles: ["digital-signature"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "Classical discrete-logarithm signature algorithm." },
  { id: "Ed25519", displayName: "Ed25519", aliases: ["EdDSA", "Curve25519 signature"], roles: ["digital-signature"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "Edwards-curve signature algorithm; map to a post-quantum signature only after reviewing protocol and key-format constraints." },
  { id: "EC", displayName: "Elliptic-curve cryptography", aliases: ["P-256", "P-384", "P-521", "secp256r1", "prime256v1", "X25519", "Curve25519"], roles: ["digital-signature", "key-establishment"], quantumStatus: "quantum-vulnerable", recommendedSeverity: "high", standardIds: ["NIST-IR-8547"], notes: "The exact elliptic-curve operation is unresolved; inspect the source and call path before planning a replacement." },
  { id: "ML-KEM", displayName: "ML-KEM", aliases: ["Kyber", "MLKEM"], roles: ["key-establishment"], quantumStatus: "post-quantum", recommendedSeverity: "informational", standardIds: ["FIPS-203"], notes: "NIST-standardized post-quantum key encapsulation. Identify concrete parameter sets, provider, protocol and interoperability requirements." },
  { id: "ML-DSA", displayName: "ML-DSA", aliases: ["Dilithium", "MLDSA"], roles: ["digital-signature"], quantumStatus: "post-quantum", recommendedSeverity: "informational", standardIds: ["FIPS-204"], notes: "NIST-standardized post-quantum signature. Verify provider maturity, parameter sets and signature-size impact." },
  { id: "SLH-DSA", displayName: "SLH-DSA", aliases: ["SPHINCS+", "SLHDSA"], roles: ["digital-signature"], quantumStatus: "post-quantum", recommendedSeverity: "informational", standardIds: ["FIPS-205"], notes: "NIST-standardized stateless hash-based post-quantum signature. Assess larger signatures and performance." },
  { id: "AES", displayName: "AES", aliases: ["AES-128", "AES-192", "AES-256"], roles: ["encryption"], quantumStatus: "symmetric-affected", recommendedSeverity: "informational", standardIds: [], notes: "Symmetric cryptography is affected differently by generic quantum search; do not equate this with the break of public-key schemes." },
  { id: "SHA-2", displayName: "SHA-2", aliases: ["SHA-256", "SHA-384", "SHA-512"], roles: ["hashing", "integrity"], quantumStatus: "symmetric-affected", recommendedSeverity: "informational", standardIds: [], notes: "Hash functions are affected differently by generic quantum search; the exact use and security margin matter." },
]);

const normalized = (value: string): string => value.trim().toLowerCase().replace(/[^a-z0-9]+/gu, "");
const ALIAS_LOOKUP = new Map<string, AlgorithmRecord>();
for (const entry of ALGORITHMS) {
  ALIAS_LOOKUP.set(normalized(entry.id), entry);
  ALIAS_LOOKUP.set(normalized(entry.displayName), entry);
  for (const alias of entry.aliases) ALIAS_LOOKUP.set(normalized(alias), entry);
}

export function getAlgorithm(value: string): AlgorithmRecord | undefined { return ALIAS_LOOKUP.get(normalized(value)); }
export function getStandard(id: string): StandardRecord | undefined { return STANDARDS.find((standard) => standard.id.toLowerCase() === id.toLowerCase()); }

export function classifyAlgorithm(value: string): AlgorithmRecord["quantumStatus"] {
  return getAlgorithm(value)?.quantumStatus ?? "unknown";
}

export function standardsForAlgorithm(value: string): StandardRecord[] {
  const record = getAlgorithm(value);
  if (!record) return [];
  return record.standardIds.map((id) => getStandard(id)).filter((standard): standard is StandardRecord => standard !== undefined);
}
