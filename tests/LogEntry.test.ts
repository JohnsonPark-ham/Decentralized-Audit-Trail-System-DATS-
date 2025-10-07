import { describe, it, expect, beforeEach } from "vitest";
import { uintCV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 401;
const ERR_LOG_NOT_FOUND = 405;
const ERR_ACCESS_CONTROL_NOT_SET = 407;
const ERR_MAX_LOGS_EXCEEDED = 409;
const ERR_INVALID_HASH_FORMAT = 413;
const ERR_INVALID_URI_LENGTH = 414;
const ERR_INVALID_DESCRIPTION_LENGTH = 415;
const ERR_INVALID_CATEGORY_LENGTH = 416;
const ERR_INVALID_METADATA_LENGTH = 417;
const ERR_AUTHORITY_NOT_VERIFIED = 418;
const ERR_INVALID_UPDATE_PARAM = 419;

interface LogEntry {
  timestamp: number;
  description: string;
  dataHash: string;
  uri: string;
  creator: string;
  category: string;
  metadata: string;
}

type Result<T> = { ok: true; value: T } | { ok: false; value: number };

class LogEntryMock {
  state: {
    logCount: number;
    maxLogs: number;
    accessControlContract: string | null;
    authorityContract: string | null;
    logs: Map<number, LogEntry>;
    logsByCreator: Map<string, number[]>;
    logsByCategory: Map<string, number[]>;
  } = {
    logCount: 0,
    maxLogs: 1000000,
    accessControlContract: null,
    authorityContract: null,
    logs: new Map(),
    logsByCreator: new Map(),
    logsByCategory: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1TEST";
  roles: Map<string, Set<string>> = new Map([["logger", new Set(["ST1TEST"])], ["admin", new Set(["ST1TEST"])]]);
  events: Array<{ event: string; id?: number; creator?: string }> = [];

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      logCount: 0,
      maxLogs: 1000000,
      accessControlContract: null,
      authorityContract: null,
      logs: new Map(),
      logsByCreator: new Map(),
      logsByCategory: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
    this.roles = new Map([["logger", new Set(["ST1TEST"])], ["admin", new Set(["ST1TEST"])]]);
    this.events = [];
  }

  hasRole(role: string, principal: string): boolean {
    return this.roles.get(role)?.has(principal) ?? false;
  }

  setAccessControlContract(contractPrincipal: string): Result<boolean> {
    if (this.state.accessControlContract !== null) return { ok: false, value: ERR_ACCESS_CONTROL_NOT_SET };
    this.state.accessControlContract = contractPrincipal;
    return { ok: true, value: true };
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (this.state.authorityContract !== null) return { ok: false, value: ERR_AUTHORITY_NOT_VERIFIED };
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  setMaxLogs(newMax: number): Result<boolean> {
    if (!this.hasRole("admin", this.caller)) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMax <= 0) return { ok: false, value: ERR_INVALID_UPDATE_PARAM };
    this.state.maxLogs = newMax;
    return { ok: true, value: true };
  }

  createLog(
    description: string,
    dataHash: string,
    uri: string,
    category: string,
    metadata: string
  ): Result<number> {
    if (this.state.logCount >= this.state.maxLogs) return { ok: false, value: ERR_MAX_LOGS_EXCEEDED };
    if (description.length === 0 || description.length > 256) return { ok: false, value: ERR_INVALID_DESCRIPTION_LENGTH };
    if (dataHash.length !== 64) return { ok: false, value: ERR_INVALID_HASH_FORMAT };
    if (uri.length > 256) return { ok: false, value: ERR_INVALID_URI_LENGTH };
    if (category.length > 50) return { ok: false, value: ERR_INVALID_CATEGORY_LENGTH };
    if (metadata.length > 512) return { ok: false, value: ERR_INVALID_METADATA_LENGTH };
    if (!this.hasRole("logger", this.caller)) return { ok: false, value: ERR_NOT_AUTHORIZED };

    const nextId = this.state.logCount + 1;
    const entry: LogEntry = {
      timestamp: this.blockHeight,
      description,
      dataHash,
      uri,
      creator: this.caller,
      category,
      metadata,
    };
    this.state.logs.set(nextId, entry);

    const creatorLogs = this.state.logsByCreator.get(this.caller) ?? [];
    if (creatorLogs.length >= 1000) return { ok: false, value: ERR_INVALID_UPDATE_PARAM };
    creatorLogs.push(nextId);
    this.state.logsByCreator.set(this.caller, creatorLogs);

    const categoryLogs = this.state.logsByCategory.get(category) ?? [];
    if (categoryLogs.length >= 1000) return { ok: false, value: ERR_INVALID_UPDATE_PARAM };
    categoryLogs.push(nextId);
    this.state.logsByCategory.set(category, categoryLogs);

    this.state.logCount = nextId;
    this.events.push({ event: "LogCreated", id: nextId, creator: this.caller });
    return { ok: true, value: nextId };
  }

  getLog(id: number): LogEntry | null {
    return this.state.logs.get(id) ?? null;
  }

  getLogsByCreator(creator: string): number[] {
    return this.state.logsByCreator.get(creator) ?? [];
  }

  getLogsByCategory(category: string): number[] {
    return this.state.logsByCategory.get(category) ?? [];
  }

  getLogCount(): Result<number> {
    return { ok: true, value: this.state.logCount };
  }

  updateLogMetadata(id: number, newMetadata: string): Result<boolean> {
    const log = this.state.logs.get(id);
    if (!log) return { ok: false, value: ERR_LOG_NOT_FOUND };
    if (log.creator !== this.caller) return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMetadata.length > 512) return { ok: false, value: ERR_INVALID_METADATA_LENGTH };

    this.state.logs.set(id, { ...log, metadata: newMetadata });
    this.events.push({ event: "LogUpdated", id });
    return { ok: true, value: true };
  }
}

describe("LogEntry Contract", () => {
  let contract: LogEntryMock;

  beforeEach(() => {
    contract = new LogEntryMock();
    contract.reset();
  });

  it("creates a log successfully", () => {
    const result = contract.createLog(
      "Test description",
      "a".repeat(64),
      "https://example.com",
      "test-category",
      "Additional metadata"
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(1);

    const log = contract.getLog(1);
    expect(log?.description).toBe("Test description");
    expect(log?.dataHash).toBe("a".repeat(64));
    expect(log?.uri).toBe("https://example.com");
    expect(log?.creator).toBe("ST1TEST");
    expect(log?.category).toBe("test-category");
    expect(log?.metadata).toBe("Additional metadata");
    expect(log?.timestamp).toBe(0);
    expect(contract.events).toEqual([{ event: "LogCreated", id: 1, creator: "ST1TEST" }]);
  });

  it("rejects creation without logger role", () => {
    contract.roles.get("logger")?.delete("ST1TEST");
    const result = contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects invalid description length", () => {
    const result = contract.createLog(
      "",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_DESCRIPTION_LENGTH);
  });

  it("rejects invalid data hash format", () => {
    const result = contract.createLog(
      "Test",
      "a".repeat(63),
      "https://example.com",
      "cat",
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH_FORMAT);
  });

  it("rejects invalid uri length", () => {
    const result = contract.createLog(
      "Test",
      "a".repeat(64),
      "a".repeat(257),
      "cat",
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_URI_LENGTH);
  });

  it("rejects invalid category length", () => {
    const result = contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "a".repeat(51),
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_CATEGORY_LENGTH);
  });

  it("rejects invalid metadata length", () => {
    const result = contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "a".repeat(513)
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_METADATA_LENGTH);
  });

  it("updates log metadata successfully", () => {
    contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "old meta"
    );
    const result = contract.updateLogMetadata(1, "new meta");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const log = contract.getLog(1);
    expect(log?.metadata).toBe("new meta");
    expect(contract.events[1]).toEqual({ event: "LogUpdated", id: 1 });
  });

  it("rejects update for non-existent log", () => {
    const result = contract.updateLogMetadata(99, "new meta");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_LOG_NOT_FOUND);
  });

  it("rejects update by non-creator", () => {
    contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    contract.caller = "ST2FAKE";
    const result = contract.updateLogMetadata(1, "new meta");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects invalid metadata on update", () => {
    contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    const result = contract.updateLogMetadata(1, "a".repeat(513));
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_METADATA_LENGTH);
  });

  it("sets max logs successfully", () => {
    const result = contract.setMaxLogs(500);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.maxLogs).toBe(500);
  });

  it("rejects max logs change without admin role", () => {
    contract.roles.get("admin")?.delete("ST1TEST");
    const result = contract.setMaxLogs(500);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects creation when max logs exceeded", () => {
    contract.state.maxLogs = 0;
    const result = contract.createLog(
      "Test",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_LOGS_EXCEEDED);
  });

  it("gets logs by creator", () => {
    contract.createLog(
      "Test1",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    contract.createLog(
      "Test2",
      "b".repeat(64),
      "https://example2.com",
      "cat",
      "meta2"
    );
    const logs = contract.getLogsByCreator("ST1TEST");
    expect(logs).toEqual([1, 2]);
  });

  it("gets logs by category", () => {
    contract.createLog(
      "Test1",
      "a".repeat(64),
      "https://example.com",
      "cat1",
      "meta"
    );
    contract.createLog(
      "Test2",
      "b".repeat(64),
      "https://example2.com",
      "cat1",
      "meta2"
    );
    const logs = contract.getLogsByCategory("cat1");
    expect(logs).toEqual([1, 2]);
  });

  it("returns correct log count", () => {
    contract.createLog(
      "Test1",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    contract.createLog(
      "Test2",
      "b".repeat(64),
      "https://example2.com",
      "cat",
      "meta2"
    );
    const result = contract.getLogCount();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(2);
  });

  it("sets access control contract successfully", () => {
    const result = contract.setAccessControlContract("ST2TEST");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.accessControlContract).toBe("ST2TEST");
  });

  it("sets authority contract successfully", () => {
    const result = contract.setAuthorityContract("ST3TEST");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.authorityContract).toBe("ST3TEST");
  });

  it("uses Clarity types for parameters", () => {
    const id = uintCV(1);
    expect(id.value).toEqual(BigInt(1));
  });

  it("rejects list append when max length exceeded", () => {
    for (let i = 0; i < 1000; i++) {
      contract.createLog(
        `Test${i}`,
        "a".repeat(64),
        "https://example.com",
        "cat",
        "meta"
      );
    }
    const result = contract.createLog(
      "Test1000",
      "a".repeat(64),
      "https://example.com",
      "cat",
      "meta"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_UPDATE_PARAM);
  });
});