export interface MigrationMapping {
  readonly sourceAlgorithm: string;
  readonly targetAlgorithm: string;
  readonly useCase: string;
  readonly standardId: string;
  readonly caveats: readonly string[];
}

export const MIGRATION_MAPPINGS: readonly MigrationMapping[] = Object.freeze([
  { sourceAlgorithm: "RSA", targetAlgorithm: "ML-KEM", useCase: "key-establishment", standardId: "FIPS-203", caveats: ["RSA encryption and RSA signatures are different use cases; this mapping applies only to key establishment.", "Protocol, certificate, key serialization and peer support must be reviewed."] },
  { sourceAlgorithm: "ECDH", targetAlgorithm: "ML-KEM", useCase: "key-establishment", standardId: "FIPS-203", caveats: ["Review hybrid key establishment and protocol negotiation support.", "Key and ciphertext sizes change materially."] },
  { sourceAlgorithm: "DH", targetAlgorithm: "ML-KEM", useCase: "key-establishment", standardId: "FIPS-203", caveats: ["This is a conceptual use-case mapping, not a drop-in API replacement.", "Protocol and peer interoperability must be tested."] },
  { sourceAlgorithm: "RSA", targetAlgorithm: "ML-DSA", useCase: "digital-signature", standardId: "FIPS-204", caveats: ["Only applies when the RSA use is a digital signature.", "Review certificate, token, hardware and wire-format constraints."] },
  { sourceAlgorithm: "ECDSA", targetAlgorithm: "ML-DSA", useCase: "digital-signature", standardId: "FIPS-204", caveats: ["Review key formats, signature sizes, provider support and interoperability."] },
  { sourceAlgorithm: "Ed25519", targetAlgorithm: "ML-DSA", useCase: "digital-signature", standardId: "FIPS-204", caveats: ["Review signature-size limits and protocol assumptions before migration."] },
  { sourceAlgorithm: "ECDSA", targetAlgorithm: "SLH-DSA", useCase: "digital-signature", standardId: "FIPS-205", caveats: ["Hash-based signatures have different performance and size characteristics."] },
  { sourceAlgorithm: "Ed25519", targetAlgorithm: "SLH-DSA", useCase: "digital-signature", standardId: "FIPS-205", caveats: ["Review signature-size limits, performance and protocol assumptions."] },
]);

export function mappingsFor(sourceAlgorithm: string, useCase: string): MigrationMapping[] {
  const source = sourceAlgorithm.toLowerCase();
  return MIGRATION_MAPPINGS.filter((mapping) => mapping.sourceAlgorithm.toLowerCase() === source && mapping.useCase === useCase);
}
