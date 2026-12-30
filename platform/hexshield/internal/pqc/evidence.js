import { existsSync, readFileSync } from "node:fs";

import { redactObject, redactSensitive } from "../logging/redaction.js";

export function readPqEvidenceFile(filePath) {
  if (!filePath || !existsSync(filePath)) {
    return null;
  }

  try {
    return redactObject(JSON.parse(readFileSync(filePath, "utf8")));
  } catch (error) {
    return {
      error: {
        code: "pq_evidence_file_invalid",
        message: redactSensitive(error.message),
      },
    };
  }
}
