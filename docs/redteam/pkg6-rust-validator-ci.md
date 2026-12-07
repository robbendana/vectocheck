# Red-Team Audit Report — Package 6 (`vectocheck-pkg6-rust-validator-ci`)

## Pass 1: Cross-Language Python-vs-Rust Differential Audit
- **Vulnerability 1.1 (Parser Differential Bypass):** Earlier Rust prototype lacked `ensures match { ... }` brace skipping, capability-namespace anti-shadowing (`E_CAP_NAMESPACE_SHADOWING`), and higher-order aliasing detection (`E_HIGHER_ORDER_ALIAS_FORBIDDEN`), allowing crafted `.air` files to pass Rust while failing Python (or vice versa).
- **Fix Applied:** Upgraded `src/lib.rs` to full 1:1 invariant parity with Python v0.2.1, including deterministic `BTreeMap`/`BTreeSet` topological ordering.

## Pass 2: UTF-8 Multi-Byte Boundary Panic Audit
- **Vulnerability 2.1 (Byte-Index Slicing Panic on UTF-8 Comments/Strings):** Indexing `src.as_bytes()[i] as char` corrupts multi-byte UTF-8 codepoints (e.g., `—`, `🚀`, accented letters) and causes Rust byte-slice panics on non-ASCII inputs.
- **Fix Applied:** Rewrote `mask_comments_and_strings()` over `Vec<char>` scalar values and guarded null bytes (`E_NULL_BYTE_FORBIDDEN`).

## Pass 3: CLI Special-File (`/dev/zero` / FIFO / Symlink) DoS & CI Permissions Audit
- **Vulnerability 3.1 (`fs::read_to_string("/dev/zero")` Infinite Memory Hang):** Calling `read_to_string` directly on a FIFO pipe or `/dev/zero` hangs or OOMs the validator binary before `MAX_SOURCE_BYTES` is checked!
- **Fix Applied:** `src/main.rs` inspects `fs::symlink_metadata` first, rejecting symlinks, directories, FIFOs, device nodes, and files `> 262_144` bytes *before* opening the file, and locked GitHub Actions CI to `permissions: contents: read`.
