import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { QryptSqliteStore } from "./database.js";
import { verifyAuditChain } from "./audit/chain.js";

export function createStorageModule() {
  return createCapabilityModule(manifest, {
    "qrypt.storage.metadata": QryptSqliteStore.open,
    "qrypt.storage.audit": verifyAuditChain,
  });
}
