// A hand-written expense approver in TypeScript: the "real code" the contract's examples check.
// The outside world comes in as `world`, so production passes real services and tests pass mocks.

export interface World {
  approve(prompt: string): boolean;
  today(): string;
  save(key: string, value: string): void;
  load(key: string): string | null;
}

export class ExpenseError extends Error {}

const CATEGORIES = ["travel", "meals", "equipment"];
const APPROVAL_OVER = 500;

export function submitExpense(amount: number, category: string, note: string, world: World): [string, string] {
  if (!Number.isInteger(amount) || amount < 1 || amount > 100000) throw new ExpenseError("amount must be between 1 and 100000");
  if (note.length === 0) throw new ExpenseError("RequiresViolated: every expense needs a note");
  if (!CATEGORIES.includes(category)) return ["Rejected", `unknown category: ${category}`];
  if (amount > APPROVAL_OVER && !world.approve(`Approve $${amount} for ${note}`)) return ["Denied", note];
  const key = `${world.today()}/${note}`;
  world.save(key, String(amount));
  return ["Saved", key];
}

export function lookupExpense(key: string, world: World): string | null {
  return world.load(key);
}
