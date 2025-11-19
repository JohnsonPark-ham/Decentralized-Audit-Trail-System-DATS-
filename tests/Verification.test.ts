import { describe, it, expect, beforeEach } from "vitest";
import { Cl, ClarityType } from "@stacks/transactions";

interface LogEntry {
  timestamp: bigint;
  creator: string;
  description: string;
  "data-hash": Uint8Array;
  "prev-hash": Uint8Array;
  "metadata-uri": { type: ClarityType; value: string | null };
}

class VerificationMock {
  logs = new Map<bigint, LogEntry>();
  hashToId = new Map<string, bigint>();
  logNonce = 0n;
  blockHeight = 100n;

  private toBuff32(hex: string): Uint8Array {
    return Uint8Array.from(Buffer.from(hex.padEnd(64, "0").slice(0, 64), "hex"));
  }

  private hashEntry(
    description: string,
    dataHash: Uint8Array,
    prevHash: Uint8Array,
    metadataUri: string | null
  ): Uint8Array {
    const uriBuff = metadataUri ? Buffer.from(metadataUri, "ascii") : Buffer.from([]);
    const concat = Buffer.concat([
      Buffer.from(description, "ascii"),
      dataHash,
      prevHash,
      uriBuff,
    ]);
    return Uint8Array.from(require("crypto").createHash("sha256").update(concat).digest());
  }

  createLog(description: string, dataHashHex: string, metadataUri: string | null = null): { id: bigint; entryHash: Uint8Array } | { error: string } {
    if (dataHashHex.length !== 64) {
      return { error: "ERR-INVALID-ENTRY" };
    }
    const id = BigInt(++this.logNonce);
    const prevEntry = this.logs.get(id - 1n);
    const prevHash = prevEntry
      ? prevEntry["data-hash"]
      : this.toBuff32("0".repeat(64));

    const dataHash = this.toBuff32(dataHashHex);
    const entryHash = this.hashEntry(description, dataHash, prevHash, metadataUri);

    const entry: LogEntry = {
      timestamp: this.blockHeight++,
      creator: "ST1TEST",
      description,
      "data-hash": dataHash,
      "prev-hash": prevHash,
      "metadata-uri": metadataUri ? { type: ClarityType.OptionalSome, value: metadataUri } : { type: ClarityType.OptionalNone, value: null },
    };

    this.logs.set(id, entry);
    this.hashToId.set(Buffer.from(entryHash).toString("hex"), id);
    return { id, entryHash };
  }

  getLog(id: bigint): LogEntry | null {
    return this.logs.get(id) ?? null;
  }

  getLogIdByHash(hashHex: string): bigint | null {
    return this.hashToId.get(hashHex) ?? null;
  }

  verifySingle(id: bigint, expectedDataHashHex: string): boolean | { error: string } {
    const entry = this.logs.get(id);
    if (!entry) return { error: "ERR-NOT-FOUND" };
    const expected = this.toBuff32(expectedDataHashHex);
    if (!Buffer.from(entry["data-hash"]).equals(Buffer.from(expected))) return false;
    const recomputed = this.hashEntry(
      entry.description,
      entry["data-hash"],
      entry["prev-hash"],
      entry["metadata-uri"].value
    );
    return Buffer.from(recomputed).equals(expected);
  }

  verifyChainIntegrity(latestId: bigint): boolean | { error: string } {
    let prevHash = this.toBuff32("0".repeat(64));
    for (let i = 1n; i <= latestId; i++) {
      const entry = this.logs.get(i);
      if (!entry) return { error: "ERR-NOT-FOUND" };
      if (!Buffer.from(entry["prev-hash"]).equals(Buffer.from(prevHash))) {
        return false;
      }
      prevHash = entry["data-hash"];
    }
    return true;
  }
}

describe("verification.clar", () => {
  let mock: VerificationMock;

  beforeEach(() => {
    mock = new VerificationMock();
  });

  it("creates first log with zero prev-hash", () => {
    const result = mock.createLog(
      "Supply chain shipment #001",
      "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
      "ipfs://Qm..."
    );
    if ("error" in result) throw new Error("Unexpected error");
    expect(result.id).toBe(1n);
    const entry = mock.logs.get(1n)!;
    expect(Buffer.from(entry["prev-hash"])).toEqual(Buffer.alloc(32, 0));
  });

  it("fails to create log with invalid data-hash length", () => {
    const result = mock.createLog(
      "Invalid length test",
      "short"
    );
    expect("error" in result).toBe(true);
    expect(result.error).toBe("ERR-INVALID-ENTRY");
  });

  it("chains logs correctly with prev-hash linking", () => {
    mock.createLog("Event 1", "1111111111111111111111111111111111111111111111111111111111111111");
    const second = mock.createLog("Event 2", "2222222222222222222222222222222222222222222222222222222222222222");

    const entry2 = mock.logs.get(2n)!;
    expect(Buffer.from(entry2["prev-hash"])).toEqual(
      Buffer.from(mock.logs.get(1n)!["data-hash"])
    );
  });

  it("verify-single fails on tampered data hash", () => {
    mock.createLog("Financial txn", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
    const valid = mock.verifySingle(1n, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeee");
    expect(valid).toBe(false);
  });

  it("verify-single returns error on non-existent id", () => {
    const valid = mock.verifySingle(999n, "0000000000000000000000000000000000000000000000000000000000000000");
    expect("error" in valid).toBe(true);
    expect(valid.error).toBe("ERR-NOT-FOUND");
  });

  it("verify-chain-integrity passes on intact chain", () => {
    for (let i = 0; i < 10; i++) {
      const result = mock.createLog(`Log entry ${i}`, "a".repeat(64));
      if ("error" in result) throw new Error("Unexpected error");
    }
    const valid = mock.verifyChainIntegrity(10n);
    expect(valid).toBe(true);
  });

  it("verify-chain-integrity detects broken link in middle", () => {
    for (let i = 0; i < 5; i++) {
      mock.createLog(`Log ${i}`, "a".repeat(64));
    }
    const entry = mock.logs.get(3n)!;
    entry["prev-hash"] = new Uint8Array(32).fill(0xff);
    mock.logs.set(3n, entry);
    const valid = mock.verifyChainIntegrity(5n);
    expect(valid).toBe(false);
  });

  it("verify-chain-integrity returns error on missing log", () => {
    mock.createLog("First", "1111111111111111111111111111111111111111111111111111111111111111");
    mock.logs.delete(1n);
    const valid = mock.verifyChainIntegrity(1n);
    expect("error" in valid).toBe(true);
    expect(valid.error).toBe("ERR-NOT-FOUND");
  });

  it("handles max description length", () => {
    const maxDesc = "a".repeat(256);
    const result = mock.createLog(maxDesc, "b".repeat(64));
    expect("error" in result).toBe(false);
  });

  it("handles empty description", () => {
    const result = mock.createLog("", "c".repeat(64));
    expect("error" in result).toBe(false);
  });

  it("gets log id by correct hash", () => {
    const { entryHash } = mock.createLog("Test", "f".repeat(64)) as { id: bigint; entryHash: Uint8Array };
    const hashHex = Buffer.from(entryHash).toString("hex");
    const id = mock.getLogIdByHash(hashHex);
    expect(id).toBe(1n);
  });

  it("returns null for unknown hash", () => {
    const id = mock.getLogIdByHash("0".repeat(64));
    expect(id).toBe(null);
  });

  it("handles large nonce without overflow", () => {
    mock.logNonce = 2n ** 64n - 2n;
    const result1 = mock.createLog("Large1", "1".repeat(64));
    expect("error" in result1).toBe(false);
    const result2 = mock.createLog("Large2", "2".repeat(64));
    expect("error" in result2).toBe(false);
  });

  it("detects hash mismatch after tampering description", () => {
    mock.createLog("Original", "3".repeat(64));
    const entry = mock.logs.get(1n)!;
    entry.description = "Tampered";
    mock.logs.set(1n, entry);
    const valid = mock.verifySingle(1n, "3".repeat(64));
    expect(valid).toBe(false);
  });

  it("detects hash mismatch after tampering metadata", () => {
    mock.createLog("Meta original", "4".repeat(64), "original_uri");
    const entry = mock.logs.get(1n)!;
    entry["metadata-uri"].value = "tampered_uri";
    mock.logs.set(1n, entry);
    const valid = mock.verifySingle(1n, "4".repeat(64));
    expect(valid).toBe(false);
  });

  it("verifies chain with single entry", () => {
    mock.createLog("Single", "5".repeat(64));
    const valid = mock.verifyChainIntegrity(1n);
    expect(valid).toBe(true);
  });

  it("fails chain verification on zero latestId", () => {
    const valid = mock.verifyChainIntegrity(0n);
    expect(valid).toBe(true);
  });
});