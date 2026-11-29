import { QryptError } from "@qrypt/core";

export interface PrivacyPolicy {
  readonly allowNetwork: boolean;
  readonly allowSourceInPrompts: boolean;
  readonly maximumEvidenceCharacters: number;
  readonly telemetryEnabled: false;
}

export function validatePrivacyPolicy(policy: PrivacyPolicy, providerIsLocal: boolean): PrivacyPolicy {
  if (policy.telemetryEnabled !== false) throw new QryptError("INVALID_INPUT", "Qrypt telemetry is disabled by design");
  if (!providerIsLocal && !policy.allowNetwork) throw new QryptError("PERMISSION_DENIED", "Hosted inference is disabled by the local-first policy");
  if (!Number.isInteger(policy.maximumEvidenceCharacters) || policy.maximumEvidenceCharacters < 0 || policy.maximumEvidenceCharacters > 200_000) {
    throw new QryptError("INVALID_INPUT", "maximumEvidenceCharacters must be between 0 and 200000");
  }
  return Object.freeze({ ...policy });
}
