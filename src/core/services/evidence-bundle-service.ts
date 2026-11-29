import { canonicalStringify } from "../../lib/canonical-json.js";
import { sha256Hex } from "../../lib/hash.js";
import { createId } from "../../lib/id.js";
import { nowIso } from "../../lib/time.js";
import type { ActionReceipt } from "../types/domain.js";
import type { signedEvidenceBundleSchema } from "../types/schemas.js";
import type { z } from "zod";
import { EvidenceGraphService } from "./evidence-graph-service.js";
import { SigningKeyService } from "./signing-key-service.js";

export type SignedEvidenceBundle = z.infer<typeof signedEvidenceBundleSchema>;
type ExportedBundle = Extract<SignedEvidenceBundle, { schemaVersion: 2 }>;

export class EvidenceBundleService {
  constructor(
    private readonly signingKeyService: SigningKeyService,
    private readonly evidenceGraphService: EvidenceGraphService
  ) {}

  async createBundle(input: {
    tenantId: string;
    framework: "eu_ai_act" | "iso_42001" | "soc2";
    range: ExportedBundle["range"];
    receipts: ActionReceipt[];
  }): Promise<ExportedBundle> {
    const from = Date.parse(input.range.dateFrom);
    const to = Date.parse(input.range.dateTo);
    const scopedReceipts = input.receipts.filter((receipt) => {
      const timestamp = Date.parse(receipt.timestamp);
      return receipt.tenantId === input.tenantId && timestamp >= from && timestamp <= to;
    });
    const artifacts = scopedReceipts.map((receipt) => ({
      receiptId: receipt.receiptId,
      type: receipt.type,
      actionId: receipt.actionId,
      timestamp: receipt.timestamp,
      decision: receipt.policy.decision,
      receiptHash: receipt.integrity.receiptHash
    }));
    const manifest: Omit<ExportedBundle, "integrity"> = {
      schemaVersion: 2,
      bundleId: createId("evb"),
      tenantId: input.tenantId,
      framework: input.framework,
      generatedAt: nowIso(),
      range: input.range,
      summary: {
        actionCount: new Set(artifacts.map(({ actionId }) => actionId)).size,
        receiptCount: artifacts.length
      },
      artifactHashes: artifacts.map((artifact) => artifact.receiptHash),
      artifacts,
    };
    const bundleHash = sha256Hex(canonicalStringify(manifest));
    const signing = this.signingKeyService.sign(input.tenantId, bundleHash);
    const bundle: ExportedBundle = {
      ...manifest,
      integrity: {
        bundleHash,
        signature: signing.signature,
        signingKeyId: signing.keyId,
        signatureAlg: "Ed25519"
      }
    };

    await this.evidenceGraphService.ingestEvidenceBundle({
      bundleId: bundle.bundleId,
      tenantId: bundle.tenantId,
      framework: bundle.framework,
      generatedAt: bundle.generatedAt,
      bundleHash: bundle.integrity.bundleHash,
      receiptIds: bundle.artifacts.map((artifact) => artifact.receiptId)
    });

    return bundle;
  }

  verifyBundle(bundle: SignedEvidenceBundle): {
    isHashValid: boolean;
    isSignatureValid: boolean;
    scope: "full_manifest" | "receipt_hashes_only";
    errors: string[];
  } {
    const errors: string[] = [];
    const { integrity, ...manifest } = bundle;
    const { artifacts, ...legacyManifest } = manifest;
    const isV2 = "schemaVersion" in manifest;
    const recomputedHash = sha256Hex(canonicalStringify(isV2 ? manifest : legacyManifest));
    const isManifestConsistent = !isV2 || (
      artifacts.length === manifest.summary.receiptCount &&
      artifacts.length === manifest.artifactHashes.length &&
      new Set(artifacts.map(({ actionId }) => actionId)).size === manifest.summary.actionCount &&
      artifacts.every(({ receiptHash }, index) => receiptHash === manifest.artifactHashes[index])
    );
    const isHashValid = recomputedHash === integrity.bundleHash && isManifestConsistent;
    if (!isHashValid) {
      errors.push("Bundle hash mismatch.");
    }

    const isSignatureValid =
      isHashValid &&
      this.signingKeyService.verify(
        integrity.bundleHash,
        integrity.signature,
        integrity.signingKeyId,
        bundle.tenantId
      );
    if (!isSignatureValid) {
      errors.push("Bundle signature verification failed.");
    }

    return {
      isHashValid,
      isSignatureValid,
      scope: isV2 ? "full_manifest" : "receipt_hashes_only",
      errors
    };
  }
}
