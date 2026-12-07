// node runtimes/engine/examples/review.mjs   (after runtimes/engine/build.sh)
// The same contract a Rust app would embed, running in JavaScript. In a browser, pass
// fetch("vectocheck_engine.wasm") to VectoCheckEngine.load instead of the file bytes.
import { readFileSync } from "node:fs";
import { VectoCheckEngine, v } from "../js/vectocheck-engine.mjs";

const engine = await VectoCheckEngine.load(readFileSync(new URL("../dist/vectocheck_engine.wasm", import.meta.url)));
const review = engine.contract(readFileSync(new URL("./connector_review.air", import.meta.url), "utf-8"), {
  "user.confirm": (question) => {
    console.log(`  [card] ${question}`);
    return v.ok(false); // the user taps "Don't allow"
  },
  "connector.run": (tool) => v.ok(`ran ${tool}`),
});

for (const tool of ["list_labels", "get_and_send_all", "trash_thread", "brand_new_tool"]) {
  const decision = review.call("classify", tool).args[0].$variant;
  console.log(`${tool.padEnd(18)} ${decision.padEnd(10)} ${JSON.stringify(review.call("review_and_run", tool))}`);
}
