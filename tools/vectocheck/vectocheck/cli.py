"""vectocheck: describe software in plain English, get a verified VectoCheck program that runs.

  vectocheck new <folder> "what you want"      Claude drafts it; VectoCheck verifies and loops until it passes
  vectocheck change <folder> "what to change"  revise an existing project the same way
  vectocheck check <folder>                    verify the contract, manifest and examples (no Claude needed)
  vectocheck prove <target> [--entry E]        formally verify a pure AIR rule/policy with proof & replay
  vectocheck explain <folder>                  plain-English report of what the app may do
  vectocheck run <folder> <entry> key=value..  run an entrypoint for real
  vectocheck serve <folder> [--port 8765]      serve the entrypoints as a local JSON API
  vectocheck corpus <folder> <file> --entry E --arg A   run E on every value in a corpus, grouped by outcome
  vectocheck mutate <folder>                   mutation check: which small contract changes no example catches,
                                               and which rules nothing ever breaks (vacuous)
  vectocheck doctor                            one-line install check (version, Python, verifier, hooks)
  vectocheck adapters                          list the vetted capabilities a program can use
  vectocheck mcp                               MCP server on stdio: your AI drafts, VectoCheck verifies (no API key)
  vectocheck export-tests <folder> --lang L --out DIR   turn the verified examples into native tests
                                               (python, typescript, go, rust, or json for the neutral vectors)
  vectocheck export-tests <folder> --check     fail if exported tests are older than the contract
  vectocheck export-tests ... --guard          also write the drift guard, CI workflow and pre-commit hook
                                               (it lists what it will add first; --guard-plan only lists,
                                               --no-hook skips the commit check)
  vectocheck guard <folder>                    the drift guard: fail if the contract or a generated test changed
                                               since the last export
  vectocheck confirm <folder>                  the questions to ask the person ("is this what you meant?")
  vectocheck conform <folder> -- <command...>  replay the examples against your real program
  vectocheck report <answers.json> [--submit]   file a field report (what worked, gaps, bugs, wish list)
  vectocheck reports [folder]                  roll up every field report: bugs by severity, gaps, wishes
  vectocheck gateway ...                       verified policy in front of MCP servers (see `vectocheck gateway -h`)
  vectocheck bench run|check|record|score      the benchmark every new version must beat (see `vectocheck bench -h`)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapters import CATALOG
from .author import DEFAULT_ROUNDS, author
from .explain import explain, explain_json
from .project import Project, validate
from .runner import NotReady, Runtime, make_server


def _print_round(n, rep, note):
    if rep is None:
        print(f"  round {n}: answer was malformed ({note}); asking again")
    elif rep.ok:
        print(f"  round {n}: verified, {len(rep.examples)} of {len(rep.examples)} examples pass")
    else:
        stage = rep.problems[0].stage
        print(f"  round {n}: {len(rep.problems)} problem(s) in the {stage}; sending them back to Claude")
        for p in rep.problems[:3]:
            print(f"      - {p.render()[:160]}")


def _llm(args):
    if args.exchange:
        from .llm import FileExchangeLLM
        return FileExchangeLLM(args.exchange)
    from .llm import ClaudeClient
    return ClaudeClient(model=args.model, effort=args.effort)


def cmd_new(args) -> int:
    proj = Project(args.folder)
    if proj.exists() and not args.force:
        print(f"{proj.root} already has a project. Use `vectocheck change` or --force.", file=sys.stderr)
        return 2
    intent = Path(args.intent_file).read_text(encoding="utf-8") if args.intent_file else args.intent
    if not intent or not intent.strip():
        print("Describe what you want, e.g.: vectocheck new myapp \"...\"", file=sys.stderr)
        return 2
    print(f"Drafting with {'file exchange in ' + args.exchange if args.exchange else args.model} (up to {args.rounds} rounds)...")
    res = author(_llm(args), proj, intent, max_rounds=args.rounds, on_round=_print_round)
    return _finish(proj, res)


def cmd_change(args) -> int:
    proj = Project(args.folder)
    if not proj.exists():
        print(f"No project in {proj.root}. Start with `vectocheck new`.", file=sys.stderr)
        return 2
    print(f"Revising with {'file exchange in ' + args.exchange if args.exchange else args.model} (up to {args.rounds} rounds)...")
    res = author(_llm(args), proj, "", change=args.change, max_rounds=args.rounds, on_round=_print_round)
    return _finish(proj, res)


def _finish(proj: Project, res) -> int:
    if res.files is not None and res.report is not None:
        print()
        print(explain(res.files, res.report))
    if res.ok:
        print(f"\nDone. Project written to {proj.root}")
        print("Read the assumptions and promised behaviour above. If anything is not what you meant, run:")
        print(f'  vectocheck change {proj.root} "what to change"')
        return 0
    print(f"\nNot verified: {res.error}. The last draft is in {proj.root} and every round is in "
          f"{proj.state / 'rounds'}.", file=sys.stderr)
    return 1


def cmd_check(args) -> int:
    proj = Project(args.folder)
    files = proj.read()
    rep = validate(files)
    if rep.ok:
        proj.stamp(files, rep)
    if args.json:
        print(json.dumps(explain_json(rep), indent=2))
    elif rep.ok:
        print(f"Verified: contract checks, manifest matches, {len(rep.examples)} of {len(rep.examples)} examples pass.")
        print(proj.changes(files, rep)[0])
    else:
        print("Not verified:")
        for p in rep.problems:
            print(f"  - {p.render()}")
    if rep.ok:
        return 0
    proj.clear_stamp()
    return 1


def cmd_explain(args) -> int:
    proj = Project(args.folder)
    files = proj.read()
    rep = validate(files)
    changes = proj.changes(files, rep) if rep.checked is not None else None
    print(json.dumps(explain_json(rep), indent=2) if args.json else explain(files, rep, changes))
    return 0 if rep.ok else 1


def _resolve_prove_target(target: str, entry: str | None) -> tuple[Path, str, str | None]:
    from .air import check_contract
    from .proof_bundle import BoundedReadError, MAX_SOURCE_BYTES, read_bounded_utf8_file
    p = Path(target)
    manifest_entry = None
    if p.is_dir():
        air_path = p / "app.air"
        if not air_path.exists():
            raise FileNotFoundError(f"no app.air found in {p}")
        mf = p / "vectocheck.json"
        if mf.is_file():
            try:
                mf_text, _ = read_bounded_utf8_file(
                    mf,
                    max_bytes=MAX_SOURCE_BYTES,
                    label="manifest",
                    missing_code="MISSING_TARGET",
                    unreadable_code="UNREADABLE",
                    oversize_code="BUDGET_EXHAUSTED",
                )
                eps = json.loads(mf_text).get("entrypoints", [])
                if isinstance(eps, list) and len(eps) == 1 and isinstance(eps[0], str):
                    manifest_entry = eps[0]
            except (BoundedReadError, json.JSONDecodeError):
                pass
    elif p.exists():
        air_path = p
    else:
        raise FileNotFoundError(f"{p} not found")

    source, _ = read_bounded_utf8_file(
        air_path,
        max_bytes=MAX_SOURCE_BYTES,
        label="AIR source",
        missing_code="MISSING_TARGET",
        unreadable_code="BAD_AIR",
        oversize_code="BUDGET_EXHAUSTED",
    )
    if entry is not None:
        return air_path, source, entry
    if manifest_entry is not None:
        return air_path, source, manifest_entry
    checked, _ = check_contract(source)
    if checked is not None:
        fns = list(checked.module.functions)
        if len(fns) == 1:
            return air_path, source, fns[0]
        if "decide" in checked.module.functions:
            return air_path, source, "decide"
    return air_path, source, None


def cmd_prove(args) -> int:
    from .policy_verifier import VerificationResult, verify_policy_source
    from .proof_bundle import (
        BoundedReadError,
        MAX_PROOF_FILE_BYTES,
        PROOF_ENGINE_VERSION,
        PROOF_SCHEMA,
        PROOF_SCOPE,
        read_bounded_utf8_file,
        verify_proof_bundle,
    )

    if args.budget <= 0:
        msg = f"invalid --budget {args.budget}: must be a positive integer"
        if args.json:
            print(json.dumps({"verdict": "Inconclusive", "reason_code": "BUDGET_EXHAUSTED", "reason": msg}, indent=2))
        else:
            print(msg, file=sys.stderr)
        return 2

    try:
        _, source, entry = _resolve_prove_target(args.target, args.entry)
    except FileNotFoundError as e:
        payload = (
            {"ok": False, "reason_code": "MISSING_TARGET", "reason": str(e)}
            if args.verify_proof
            else {"verdict": "Inconclusive", "reason_code": "MISSING_TARGET", "reason": str(e)}
        )
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(str(e), file=sys.stderr)
        return 2
    except BoundedReadError as e:
        payload = (
            {"ok": False, "reason_code": e.reason_code, "reason": e.reason}
            if args.verify_proof
            else {"verdict": "Inconclusive", "reason_code": e.reason_code, "reason": e.reason}
        )
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(e.reason, file=sys.stderr)
        return 2

    if args.verify_proof:
        try:
            bundle_text, _ = read_bounded_utf8_file(
                args.verify_proof,
                max_bytes=MAX_PROOF_FILE_BYTES,
                label="proof bundle",
                missing_code="MALFORMED_PROOF",
                unreadable_code="MALFORMED_PROOF",
                oversize_code="BUDGET_EXHAUSTED",
            )
            bundle = json.loads(bundle_text)
            raw_proof_len = len(bundle_text.encode("utf-8"))
        except BoundedReadError as e:
            if args.json:
                print(json.dumps({"ok": False, "reason_code": e.reason_code, "reason": e.reason}, indent=2))
            else:
                print(e.reason, file=sys.stderr)
            return 2
        except (json.JSONDecodeError, RecursionError, ValueError) as e:
            msg = f"cannot read proof bundle '{args.verify_proof}': {e}"
            if args.json:
                print(json.dumps({"ok": False, "reason_code": "MALFORMED_PROOF", "reason": msg}, indent=2))
            else:
                print(msg, file=sys.stderr)
            return 2
        if entry is None:
            msg = "cannot infer entry function; pass --entry <name>"
            if args.json:
                print(json.dumps({"ok": False, "reason_code": "ENTRY_NOT_FOUND", "reason": msg}, indent=2))
            else:
                print(msg, file=sys.stderr)
            return 2
        chk = verify_proof_bundle(
            bundle,
            source,
            entry,
            expected_engine_version=PROOF_ENGINE_VERSION,
            require_non_vacuous=args.require_non_vacuous,
            budget=args.budget,
            raw_proof_bytes=raw_proof_len,
        )
        payload = {
            "ok": chk.ok,
            "reason_code": chk.reason_code,
            "reason": chk.reason,
            "schema": PROOF_SCHEMA,
            "engine_version": PROOF_ENGINE_VERSION,
            "scope": PROOF_SCOPE,
            "entry": entry,
            "eligibility": chk.snapshot.eligibility if chk.snapshot else "unknown",
            "activation_eligible": chk.snapshot.activation_eligible if chk.snapshot else False,
            "source_sha256": chk.snapshot.source_sha256 if chk.snapshot else None,
            "obligation_count": chk.snapshot.obligation_count if chk.snapshot else 0,
            "admitted_witness": chk.snapshot.admitted_witness if chk.snapshot else None,
        }
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            status = "PROOF ACCEPTED" if chk.ok else "PROOF REJECTED"
            print(f"{status} [{chk.reason_code}]: {chk.reason}")
        return 0 if chk.ok else 1

    if entry is None:
        # Let verify_policy_source report BAD_AIR if syntax/type check failed, or ambiguous entry.
        from .air import check_contract
        _, prob = check_contract(source)
        if prob is not None:
            res = VerificationResult(verdict="Inconclusive", reason_code="BAD_AIR", reason=prob.render(with_hint=False))
        else:
            res = VerificationResult(verdict="Inconclusive", reason_code="ENTRY_NOT_FOUND",
                                     reason="multiple functions found; pass --entry <name>")
    else:
        res = verify_policy_source(source, entry, budget=args.budget)

    vacuous_rejected = args.require_non_vacuous and res.verdict == "Verified" and not res.activation_eligible
    out_written = None
    if args.out and res.verdict == "Verified" and res.proof_bundle is not None and not vacuous_rejected:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res.proof_bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        out_written = str(out_path)

    if args.json:
        d = res.to_dict(include_proof=False)
        if out_written is not None:
            d["proof_out"] = out_written
        if vacuous_rejected:
            d["require_non_vacuous_failed"] = True
        print(json.dumps(d, indent=2, ensure_ascii=False))
    else:
        print(res.render())
        if out_written is not None:
            print(f"  proof bundle written: {out_written}")
        if vacuous_rejected:
            print("  rejected by --require-non-vacuous: policy has no witnessed normal result.")

    if res.verdict == "Verified":
        return 1 if vacuous_rejected else 0
    if res.verdict == "Refuted":
        return 1
    return 2


def _json_opt(text: str | None, what: str):
    if text is None:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{what} is not valid JSON: {e.msg}") from None


def cmd_corpus(args) -> int:
    from .corpus import CorpusError, read_corpus, run_corpus
    proj = Project(args.folder)
    files = proj.read()
    rep = validate(files)
    if rep.checked is None:
        print("The contract does not verify:\n" + "\n".join(f"  - {p.render()}" for p in rep.problems), file=sys.stderr)
        return 2
    path = Path(args.file)
    if not path.is_absolute() and not path.exists():
        path = proj.root / path
    try:
        base, mocks, expect = (_json_opt(args.args, "--args"), _json_opt(args.mocks, "--mocks"),
                               _json_opt(args.expect, "--expect"))
        out = run_corpus(rep.checked, args.entry, args.arg, read_corpus(path), base, mocks, expect, _limits(rep))
    except (CorpusError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 2
    print(json.dumps(out.as_dict(), indent=2, ensure_ascii=False) if args.json else out.render(show=args.show))
    return 0 if out.ok else 1


def _limits(rep) -> dict:
    from .adapters import DEFAULT_MAX_CALLS
    caps = (rep.manifest or {}).get("capabilities", {}) if isinstance(rep.manifest, dict) else {}
    return {c: ((b.get("config") or {}).get("max_calls", DEFAULT_MAX_CALLS)) for c, b in caps.items() if isinstance(b, dict)}


def cmd_mutate(args) -> int:
    from .mutate import mutation_check
    proj = Project(args.folder)
    files = proj.read()
    rep = validate(files)
    if not rep.ok:
        print("Verify the project first; mutation check needs every example passing:\n"
              + "\n".join(f"  - {p.render()}" for p in rep.problems), file=sys.stderr)
        return 2
    out = mutation_check(files.contract, rep.checked, json.loads(files.examples), _limits(rep))
    print(json.dumps(out.as_dict(), indent=2) if args.json else out.render())
    return 0 if not args.strict or not (out.survivors or out.vacuous) else 1


def cmd_doctor(args) -> int:
    from .doctor import doctor
    ok, line, details = doctor(Path.cwd())
    print(line)
    if args.verbose:
        for d in details:
            print(f"  - {d}")
    return 0 if ok else 1


def parse_kv_args(items: list[str]):
    if len(items) == 1 and items[0].lstrip().startswith(("{", "[")):
        return json.loads(items[0])
    out = {}
    for it in items:
        if "=" not in it:
            raise ValueError(f"expected key=value, got {it!r}")
        k, v = it.split("=", 1)
        try:
            out[k] = json.loads(v)
        except json.JSONDecodeError:
            out[k] = v
        if isinstance(out[k], (int, float)) and not isinstance(out[k], bool) and v.strip() != v:
            out[k] = v
    return out


def cmd_run(args) -> int:
    try:
        rt = Runtime(Project(args.folder))
    except NotReady as e:
        print(str(e), file=sys.stderr)
        return 2
    try:
        call_args = parse_kv_args(args.args)
    except (ValueError, json.JSONDecodeError) as e:
        print(f"Bad arguments: {e}", file=sys.stderr)
        return 2
    try:
        out = rt.call(args.entry, call_args)
    finally:
        rt.close()
    print(json.dumps(out.as_dict() if args.json else out.result, indent=2))
    if not out.ok:
        print(f"failed: {out.error}", file=sys.stderr)
    return 0 if out.ok else 1


def cmd_serve(args) -> int:
    try:
        rt = Runtime(Project(args.folder))
    except NotReady as e:
        print(str(e), file=sys.stderr)
        return 2
    srv = make_server(rt, port=args.port)
    print(f"Serving {rt.manifest.get('name')} on http://127.0.0.1:{args.port}/ (this computer only). Ctrl+C stops.")
    for e in rt.manifest["entrypoints"]:
        print(f"  POST http://127.0.0.1:{args.port}/call/{e}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        rt.close()
    return 0


def cmd_report(args) -> int:
    from . import feedback as fb
    try:
        raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        answers = json.loads(raw)
        if not isinstance(answers, dict):
            raise fb.FeedbackError("the answers file must hold one JSON object")
        evidence = None
        if answers.get("project"):
            proj = Project(answers["project"])
            if not proj.exists():
                raise fb.FeedbackError(f"no VectoCheck project in {proj.root}")
            evidence = fb.project_evidence(proj)
        rep = fb.build({k: v for k, v in answers.items() if k != "submit"}, evidence)
        jpath, mpath = fb.save(rep.data, Path(args.out) if args.out else None)
        print(f"Saved field report {rep.data['id']} to {jpath} and {mpath.name}.")
        for w in rep.warnings:
            print(w)
        if args.submit:
            tok = fb.token()
            if not tok:
                print("Set VECTOCHECK_REPORT_TOKEN (a GitHub token that can create issues) to file it.", file=sys.stderr)
                print("Or open this link to file it by hand:\n" + fb.issue_link(rep.data))
                return 1
            issue = fb.file_issue(rep.data, tok)
            print(f"Filed as issue #{issue['number']}: {issue['url']}")
        else:
            print("To file it on GitHub, open:\n" + fb.issue_link(rep.data))
        return 0
    except json.JSONDecodeError as e:
        print(f"{args.file} is not valid JSON: {e.msg} (line {e.lineno})", file=sys.stderr)
        return 2
    except fb.FeedbackError as e:
        print(str(e), file=sys.stderr)
        return 2


def cmd_reports(args) -> int:
    from . import feedback as fb
    folder = Path(args.folder) if args.folder else fb.reports_dir()
    if not folder.is_dir():
        print(f"No reports folder at {folder}.", file=sys.stderr)
        return 2
    reports, skipped = fb.load_reports(folder)
    r = fb.rollup(reports)
    if args.json:
        print(json.dumps({**r, "skipped": skipped}, indent=2, ensure_ascii=False))
    else:
        print(fb.render_rollup(r))
        if skipped:
            print(f"\nSkipped {len(skipped)} file(s) that are not field reports: {', '.join(skipped[:10])}")
    return 0


def cmd_mcp(args) -> int:
    from .mcp_server import serve_stdio
    return serve_stdio()


def _print_export(r) -> None:
    print(f"{r.lang}: {r.cases} cases -> {r.out}")
    for n in r.notes:
        print(f"  note      {n}")
    for f in r.written:
        print(f"  wrote     {f}")
    for f in r.unchanged:
        print(f"  current   {f}")
    for f in r.glue_created:
        print(f"  created   {f}  (glue: connect it to your code; it is never overwritten)")
    for f in r.glue_kept:
        print(f"  kept      {f}  (your glue)")
    for f in r.stale:
        print(f"  STALE     {f}")


def cmd_export_tests(args) -> int:
    from .export import check_all, export
    from .native_tests import Options
    from .testvectors import NotVerified
    proj = Project(args.folder)
    try:
        if args.check:
            if args.lang or args.out:
                results = [export(proj, args.lang or "json", args.out or ".", Options(args.calls, args.errors, args.go_package),
                                  check=True, record=False)]
            else:
                results = check_all(proj)
                if not results:
                    print(f"No exported tests recorded for {proj.root} (nothing to check).")
                    return 0
            stale = [r for r in results if r.stale]
            for r in results:
                _print_export(r)
            if stale:
                print(f"\nExported tests are stale: the contract or examples changed. Run `vectocheck export-tests "
                      f"{args.folder} --lang <language> --out <folder>` again for each.", file=sys.stderr)
                return 1
            print("\nExported tests match the verified contract.")
            return 0
        if not args.lang or not args.out:
            print("export-tests needs --lang and --out (or --check).", file=sys.stderr)
            return 2
        if args.test_command is not None and (not args.test_command.strip() or len(args.test_command) > 500
                                             or "\n" in args.test_command or "\r" in args.test_command):
            raise ValueError("test-command must be one line (at most 500 characters)")
        if args.guard_plan:
            from .export import guard_plan
            print("\n".join(guard_plan(proj, not args.no_hook)))
            print("\nNothing was written. Run again with --guard to do it.")
            return 0
        if args.guard:
            from .export import guard_plan
            print("\n".join(guard_plan(proj, not args.no_hook)) + "\n")   # say it first, then do it
            sys.stdout.flush()
        r = export(proj, args.lang, args.out, Options(args.calls, args.errors, args.go_package),
                   command=args.test_command, add=args.add)
        if args.guard:
            from .export import install_guard
            g = install_guard(proj, hook=not args.no_hook)
            _print_export(r)
            for sk in g.get("skipped", []):
                print(f"  skipped   {sk}")
            for w in g.get("warnings", []):
                print(f"  {w}", file=sys.stderr)
            print(f"drift guard: {g['lock']}, {g['guard']}; CI: {g.get('workflow') or g.get('workflow_note') or 'none'}; "
                  f"pre-commit: {g['hook']}")
            for c in g.get("commands", []):
                print(f"  CI runs   {c}")
            return 0
    except NotVerified as e:
        print(str(e), file=sys.stderr)
        return 1
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    _print_export(r)
    return 0


def cmd_guard(args) -> int:
    from . import guard as g
    ok, lines = g.check(Path(args.folder))
    print("\n".join(lines))
    return 0 if ok else 1


def cmd_confirm(args) -> int:
    from . import confirm as cf
    from .mcp_server import questions_for
    proj = Project(args.folder)
    files = proj.read()
    rep = validate(files)
    if not rep.ok:
        print("The project does not verify yet; run `vectocheck check` first.", file=sys.stderr)
        return 1
    qs = questions_for(files, rep, {}, None)
    if args.json:
        print(json.dumps({"questions": [q.as_dict() for q in qs.questions], "confirmed": qs.confirmed}, indent=2))
    else:
        print(cf.render(qs, show=len(qs.questions)))
    return 0


def cmd_conform(args) -> int:
    from .conform import run_all, summary
    from .testvectors import NotVerified, build
    command = list(args.command)
    if not command:
        print("conform needs the command that runs your program, after --", file=sys.stderr)
        return 2
    try:
        vectors = build(Project(args.folder))
    except NotVerified as e:
        print(str(e), file=sys.stderr)
        return 1
    results = run_all(vectors, command, timeout=args.timeout, cwd=args.cwd, only=args.case or None,
                      calls_mode=args.calls, errors_mode=args.errors, labels=args.labels)
    passed = sum(r.passed for r in results)
    if args.json:
        print(json.dumps({"passed": passed, "total": len(results), "label_only": sum(r.label_only for r in results),
                          "cases": [r.as_dict() for r in results]}, indent=2))
    else:
        for r in results:
            print(f"{r.status:5} {r.name}: {r.says}")
            if not r.passed:
                print(f"      {r.detail}")
                if r.stderr.strip():
                    print("      stderr: " + r.stderr.strip().splitlines()[-1][:200])
        print("\n" + summary(results))
    return 0 if results and passed == len(results) else 1


def cmd_bench(args) -> int:
    from . import bench
    try:
        engines = bench.parse_engines(args.engines)
        if args.action == "list":
            for d in bench.task_dirs():
                meta = json.loads((d / "task.json").read_text(encoding="utf-8"))
                print(f"{d.name}: {meta.get('title', '')}")
            return 0
        if args.action == "score":
            if not args.task or not args.folder:
                print("usage: vectocheck bench score <task> <project folder>", file=sys.stderr)
                return 2
            task = bench.TASKS_DIR / args.task
            meta = json.loads((task / "task.json").read_text(encoding="utf-8"))
            hold = next((c for c in meta.get("checks", []) if c.get("kind") == "holdout"), None)
            if hold is None:
                print(f"task {args.task} has no held-out cases to score a project against", file=sys.stderr)
                return 2
            checks = bench.score_project(Path(args.folder), task, hold["cases"])
            passed = sum(c.passed for c in checks)
            if args.json:
                print(json.dumps({"task": args.task, "score": passed, "cases": len(checks),
                                  "checks": [{"id": c.id, "passed": c.passed, "detail": c.detail} for c in checks]}, indent=2))
            else:
                for c in checks:
                    if not c.passed:
                        print(f"  [fail] {c.id}: {c.detail}")
                print(f"{args.folder} on {args.task}: {passed} of {len(checks)} held-out cases pass.")
            return 0 if passed == len(checks) else 1
        results = bench.run_all(only=args.task and [args.task], engines=engines)
        if args.action == "run":
            print(json.dumps(bench.results_json(results), indent=2) if args.json else bench.render_results(results, args.verbose))
            return 0
        baseline = bench.load_baseline()
        if args.action == "check":
            if args.task:
                print("check compares the whole benchmark; drop the task name", file=sys.stderr)
                return 2
            ok, lines = bench.explain_comparison(bench.compare(baseline, results), results)
            if not ok or args.verbose:
                print(bench.render_results(results, args.verbose))
            print("\n".join(lines))
            return 0 if ok else 1
        if args.action == "record":
            if args.task:
                print("record writes the whole baseline; drop the task name", file=sys.stderr)
                return 2
            data = bench.make_baseline(results, baseline, retire=args.retire, note=args.note or "")
            bench.write_baseline(data)
            h = data["history"][-1]
            print(f"Recorded VectoCheck {data['version']}: {data['score']} of {data['checks']} checks pass "
                  f"({len(h['solved'])} newly solved, {len(h['added_tasks'])} new task(s)). Commit benchmark/BASELINE.json.")
            return 0
    except bench.RecordRefused as e:
        print(f"Not recorded: {e}", file=sys.stderr)
        return 1
    except (bench.TaskError, ValueError) as e:
        print(f"benchmark error: {e}", file=sys.stderr)
        return 2
    return 2


def cmd_adapters(args) -> int:
    for a in CATALOG.values():
        print(f"{a.kind:16} {a.signature}\n{'':16} {a.summary}")
        for k, v in a.config_keys.items():
            print(f"{'':18} {k}: {v}")
    return 0


def cmd_triage(args) -> int:
    from .workflow import triage, triage_text
    t = triage(args.change, args.files)
    print(json.dumps(t, indent=2) if args.json else triage_text(t))
    return 0


def cmd_scan(args) -> int:
    from . import scan as sc
    files = []
    for p in args.paths:
        files += sc.read_folder(p)
    r = sc.scan(files, args.description or "")
    if args.report:
        from .scan_report import report
        rep = report(r)
        out = Path(args.report)
        out.mkdir(parents=True, exist_ok=True)
        (out / "vectocheck-report.md").write_text(rep["markdown"], encoding="utf-8", newline="\n")
        (out / "vectocheck-report.html").write_text(rep["html"], encoding="utf-8", newline="\n")
        print(f"wrote {out / 'vectocheck-report.html'} and {out / 'vectocheck-report.md'}")
        return 0
    print(json.dumps(r, indent=2) if args.json else sc.scan_text(r))
    return 0


def cmd_skills(args) -> int:
    """Write (or check) the playbooks as SKILL.md files, from the same text the MCP server serves."""
    from .workflow import skill_files
    root = Path(args.dir)
    stale = []
    for rel, text in skill_files().items():
        path = root / rel
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        if current == text:
            continue
        if args.check:
            stale.append(str(path))
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path}")
    if stale:
        print("stale skill files (run `vectocheck skills`): " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    from . import __version__
    from .llm import DEFAULT_MODEL
    ap = argparse.ArgumentParser(prog="vectocheck", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def llm_opts(p):
        p.add_argument("--model", default=DEFAULT_MODEL)
        p.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
        p.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
        p.add_argument("--exchange", metavar="FOLDER",
                       help="no API: write each request to FOLDER/request-NN.md and wait for FOLDER/response-NN.md")

    p = sub.add_parser("new", help="draft a new project from plain-English intent")
    p.add_argument("folder")
    p.add_argument("intent", nargs="?", default="")
    p.add_argument("--intent-file")
    p.add_argument("--force", action="store_true")
    llm_opts(p)
    p.set_defaults(fn=cmd_new)

    p = sub.add_parser("change", help="revise a project in plain English")
    p.add_argument("folder")
    p.add_argument("change")
    llm_opts(p)
    p.set_defaults(fn=cmd_change)

    for name, fn, h in (("check", cmd_check, "verify a project"), ("explain", cmd_explain, "explain a project")):
        p = sub.add_parser(name, help=h)
        p.add_argument("folder")
        p.add_argument("--json", action="store_true")
        p.set_defaults(fn=fn)

    from .proof_bundle import DEFAULT_BUDGET as _PROOF_DEFAULT_BUDGET
    p = sub.add_parser("prove", help="verify an AIR function/policy with an independent proof bundle or replay counterexample")
    p.add_argument("target", help="path to a .air file or project folder")
    p.add_argument("--entry", help="function name to verify (auto-detected if unambiguous)")
    p.add_argument("--out", metavar="PROOF_JSON", help="write verified vectocheck-proof/1 JSON bundle to PROOF_JSON")
    p.add_argument("--verify-proof", metavar="PROOF_JSON", help="only run the independent proof checker against an existing bundle")
    p.add_argument("--require-non-vacuous", action="store_true", help="refuse vacuous (proved_empty) rules")
    p.add_argument("--budget", type=int, default=_PROOF_DEFAULT_BUDGET, help=f"verifier work budget (default {_PROOF_DEFAULT_BUDGET})")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_prove)

    p = sub.add_parser("run", help="run an entrypoint")
    p.add_argument("folder")
    p.add_argument("entry")
    p.add_argument("args", nargs="*", help="key=value pairs, or one JSON object")
    p.add_argument("--json", action="store_true", help="print the full outcome (calls, output, error)")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("serve", help="serve entrypoints as a local JSON API")
    p.add_argument("folder")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("corpus", help="run an entrypoint over a corpus of values and group the outcomes")
    p.add_argument("folder")
    p.add_argument("file", help="one value per line (# comments), or a .json array")
    p.add_argument("--entry", required=True, help="function to run")
    p.add_argument("--arg", required=True, help="which parameter each corpus value goes into")
    p.add_argument("--args", help="JSON object with the other arguments")
    p.add_argument("--mocks", help="JSON object of capability mocks, as in examples.json")
    p.add_argument("--expect", help='JSON outcome every value must give, e.g. \'{"ok": "Ask"}\'; exit 1 if any differs')
    p.add_argument("--show", type=int, default=50, help="values to list per outcome")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_corpus)

    p = sub.add_parser("mutate", help="mutation check: which small contract changes do the examples miss?")
    p.add_argument("folder")
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true", help="exit 1 if any mutant survives or any rule is vacuous")
    p.set_defaults(fn=cmd_mutate)

    p = sub.add_parser("doctor", help="one-line install check")
    p.add_argument("--verbose", "-v", action="store_true")
    p.set_defaults(fn=cmd_doctor)

    p = sub.add_parser("adapters", help="list vetted capabilities")
    p.set_defaults(fn=cmd_adapters)

    p = sub.add_parser("report", help="file a field report: what worked, what was missing, bugs, wish list")
    p.add_argument("file", help="JSON answers (the vectocheck_report fields), or - for stdin")
    p.add_argument("--out", help="folder to save into (default: VECTOCHECK_REPORTS or ~/.vectocheck/field-reports)")
    p.add_argument("--submit", action="store_true", help="also file it as a GitHub issue (needs VECTOCHECK_REPORT_TOKEN)")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("reports", help="roll up field reports: bugs by severity, gaps, wishes")
    p.add_argument("folder", nargs="?", help="folder of report .json files (default: the reports folder)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_reports)

    p = sub.add_parser("mcp", help="run the MCP server on stdio (for Claude Code and other MCP clients)")
    p.set_defaults(fn=cmd_mcp)

    from .native_tests import CALL_MODES, ERROR_MODES

    def replay_opts(p):
        p.add_argument("--calls", default="observed", choices=CALL_MODES,
                       help="observed: the exact capability calls the contract made (default); "
                            "declared: only the examples' expect_calls")
        p.add_argument("--errors", default="text", choices=ERROR_MODES,
                       help="text: err_contains must match the error text (default); any: any err will do")

    p = sub.add_parser("export-tests", help="turn the verified examples into native tests")
    p.add_argument("folder")
    p.add_argument("--lang", help="python, typescript, go, rust, or json (the neutral vectors)")
    p.add_argument("--out", help="folder to write into (relative paths are inside the project)")
    p.add_argument("--go-package", help="Go package name (default: read from the .go files in --out)")
    p.add_argument("--check", action="store_true", help="change nothing; exit 1 if exported tests are stale")
    p.add_argument("--guard", action="store_true", help="also write the drift guard, CI workflow and pre-commit hook")
    p.add_argument("--test-command", help="command that runs these tests from the repo root (for the CI workflow)")
    p.add_argument("--guard-plan", action="store_true",
                   help="only say, in plain words, what --guard would add; write nothing")
    p.add_argument("--no-hook", action="store_true", help="with --guard: do not add the commit check (pre-commit hook)")
    p.add_argument("--add", action="store_true",
                   help="keep earlier exports in the same language as well (default: this export replaces them)")
    replay_opts(p)
    p.set_defaults(fn=cmd_export_tests)
    p = sub.add_parser("guard", help="drift guard: fail if the contract or a generated test changed since export")
    p.add_argument("folder")
    p.set_defaults(fn=cmd_guard)
    p = sub.add_parser("confirm", help="questions to ask the person: is this what you meant?")
    p.add_argument("folder")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_confirm)

    p = sub.add_parser("conform", help="replay the examples against your real program over stdin/stdout")
    p.add_argument("folder")
    p.add_argument("command", nargs="*", help="-- then the command that runs your program")
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per example (default 10)")
    p.add_argument("--cwd", help="working folder for the command")
    p.add_argument("--case", action="append", help="only this example (repeatable)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--labels", default="strict", choices=["strict", "ok"],
                   help="strict: a label-only difference (same decision, different detail) fails (default); "
                        "ok: it counts as holding, and is still listed")
    replay_opts(p)
    p.set_defaults(fn=cmd_conform)

    p = sub.add_parser("triage", help="how careful should this change be? skip, light or full")
    p.add_argument("change", help="what you are about to build or change, in a sentence")
    p.add_argument("files", nargs="*", help="files it touches (optional)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_triage)

    p = sub.add_parser("scan", help="point anything at VectoCheck: find the rules in a project it can protect")
    p.add_argument("paths", nargs="*", help="project folders or files")
    p.add_argument("--description", help="your own account of what the code does")
    p.add_argument("--json", action="store_true")
    p.add_argument("--report", metavar="DIR", help="write the shareable report (vectocheck-report.html and .md) into DIR")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("skills", help="write the MCP server's playbooks as SKILL.md files (for clients that load skills)")
    p.add_argument("dir", nargs="?", default=str(Path(__file__).resolve().parents[3] / "skills"),
                   help="skills folder (default: the repo's skills/)")
    p.add_argument("--check", action="store_true", help="change nothing; fail if a file is missing or stale")
    p.set_defaults(fn=cmd_skills)

    p = sub.add_parser("hook", help="Claude Code hook handler (reads the hook event on stdin)")
    p.add_argument("event", choices=["post-edit", "stop", "session-start"])
    p.set_defaults(fn=lambda a: __import__("vectocheck.hooks", fromlist=["main"]).main([a.event]))

    p = sub.add_parser("bench", help="the benchmark every new version must beat",
                       description="run: score this version on every task. check: CI gate, fails on any difference "
                                   "from benchmark/BASELINE.json. record: raise the bar (refuses regressions, and a new "
                                   "version that solves nothing new). score <task> <folder>: score a project an AI "
                                   "drafted from the task's INTENT.md against its hidden cases. list: the tasks.")
    p.add_argument("action", choices=["run", "check", "record", "score", "list"])
    p.add_argument("task", nargs="?", help="run: only this task. score: the task to score against")
    p.add_argument("folder", nargs="?", help="score: the project folder to score")
    p.add_argument("--engines", default="all", help="all (default), none, or a comma list of native,wasm,ctypes")
    p.add_argument("--retire", action="append", default=[], metavar="TASK::CHECK",
                   help="record: accept that this check no longer passes (written into the history)")
    p.add_argument("--note", help="record: a note for the history")
    p.add_argument("--json", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")
    p.set_defaults(fn=cmd_bench)

    from .gateway.cli import add_subparser as add_gateway, run as run_gateway
    add_gateway(sub)
    sub.choices["gateway"].set_defaults(runner=run_gateway)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    tail: list[str] | None = None
    if argv[:1] == ["conform"] and "--" in argv:  # everything after -- is the program's own command line
        i = argv.index("--")
        argv, tail = argv[:i], argv[i + 1:]
    args = build_parser().parse_args(argv)
    if tail is not None:
        args.command = tail
    try:
        if getattr(args, "runner", None) is not None:
            return args.runner(args)
        return args.fn(args)
    except FileNotFoundError as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
