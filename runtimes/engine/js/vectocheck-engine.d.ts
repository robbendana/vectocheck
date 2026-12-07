// Types for vectocheck-engine.mjs.

export type Value =
  | number
  | boolean
  | string
  | null
  | Value[]
  | { $variant: string; args: Value[] }
  | { $record: string; fields: { [field: string]: Value } }
  | { $map: [Value, Value][] };

/** A host capability: synchronous; throw to signal a host failure. */
export type Capability = (...args: Value[]) => Value;

export interface ContractInfo {
  id: number;
  module: string;
  version: string;
  capabilities: string[];
  signatures: { [capability: string]: string };
  functions: string[];
}

export declare const v: {
  variant(name: string, ...args: Value[]): Value;
  ok(x: Value): Value;
  err(e: Value): Value;
  some(x: Value): Value;
  none(): Value;
  unit: null;
  record(type: string, fields: { [field: string]: Value }): Value;
  map(entries: [Value, Value][]): Value;
  isOk(x: Value): boolean;
  isErr(x: Value): boolean;
};

export declare class ContractError extends Error {
  code: string;
  line: number;
}

export declare class Contract {
  readonly id: number;
  readonly info: ContractInfo;
  call(fn: string, ...args: Value[]): Value;
  close(): void;
}

export declare class VectoCheckEngine {
  static load(source: BufferSource | URL | string | Response | WebAssembly.Module): Promise<VectoCheckEngine>;
  verify(source: string): ContractInfo;
  contract(source: string, capabilities?: { [name: string]: Capability }, options?: { fuel?: number }): Contract;
}
