// Glue between the VectoCheck contract tests and expenses.ts. Written once; this file is ours.
import type { Caps, Json } from "./vectocheck_contract.test.ts";
import { ExpenseError, lookupExpense, submitExpense, type World } from "./expenses.ts";

function worldFrom(caps: Caps): World {
  const use = (name: string, ...args: Json[]): Json => {
    const r = caps.call(name, ...args) as { ok?: Json; err?: Json };
    if ("err" in r) throw new ExpenseError(String(r.err));
    return r.ok as Json;
  };
  return {
    approve: (prompt) => use("boss.approve", prompt) as boolean,
    today: () => use("clock.today") as string,
    save: (key, value) => void use("ledger.save", key, value),
    load: (key) => use("ledger.load", key) as string | null,
  };
}

export function run(entry: string, args: { [k: string]: Json }, caps: Caps): Json {
  const world = worldFrom(caps);
  try {
    if (entry === "submit_expense") {
      const [tag, detail] = submitExpense(args.amount as number, args.category as string, args.note as string, world);
      return { ok: { tag, args: [detail] } };
    }
    if (entry === "lookup_expense") return { ok: lookupExpense(args.key as string, world) };
  } catch (e) {
    if (e instanceof ExpenseError) return { err: e.message };
    throw e;
  }
  return { err: `unknown entrypoint ${entry}` };
}
