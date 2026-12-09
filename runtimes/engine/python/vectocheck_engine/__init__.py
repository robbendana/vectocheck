"""Python binding for the VectoCheck engine (the Rust interpreter), standard library only.

It loads the engine's native shared library with `ctypes` (build it with
`runtimes/engine/build.sh`) and runs verified `.air` contracts through the same C ABI the
WebAssembly module exports, so a contract behaves identically in Python, JavaScript and Rust.

    from vectocheck_engine import Engine, v
    engine = Engine()                                   # finds dist/libvectocheck_engine.*
    contract = engine.contract(source, {"user.confirm": lambda q: v.ok(True),
                                        "connector.run": lambda name: v.ok("done")})
    contract.call("review_and_run", "list_labels")      # {'$variant': 'Ok', 'args': ['done']}

Values use the "vectocheck-value/1" JSON encoding (see verifiers/rust/src/json.rs): int, bool,
str, None for Unit, list, {"$variant", "args"}, {"$record", "fields"}, {"$map": [[k, v], ...]}.

Why not load the .wasm from Python? Running WebAssembly in Python needs a third-party runtime
(wasmtime, wasmer), which this repository does not allow. The native library is the same Rust
code built for the host instead of for Wasm. Python programs can also use the reference
interpreter in runtimes/python directly.
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
import weakref
from pathlib import Path
from typing import Any, Callable, Mapping

__all__ = ["Engine", "Contract", "ContractError", "v", "find_library"]

_MAX_FUEL = 0xFFFF_FFFE

_HOST_CB = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
)


class _V:
    """Value helpers (vectocheck-value/1)."""

    @staticmethod
    def variant(name: str, *args: Any) -> dict:
        return {"$variant": name, "args": list(args)}

    def ok(self, x: Any) -> dict:
        return self.variant("Ok", x)

    def err(self, e: Any) -> dict:
        return self.variant("Err", e)

    def some(self, x: Any) -> dict:
        return self.variant("Some", x)

    def none(self) -> dict:
        return self.variant("None")

    unit = None

    @staticmethod
    def record(type_name: str, fields: Mapping[str, Any]) -> dict:
        return {"$record": type_name, "fields": dict(fields)}

    @staticmethod
    def map(entries) -> dict:
        return {"$map": [list(p) for p in entries]}

    @staticmethod
    def is_ok(x: Any) -> bool:
        return isinstance(x, dict) and x.get("$variant") == "Ok"


v = _V()


class ContractError(Exception):
    """The contract failed verification, or the capabilities do not match the declared caps."""

    def __init__(self, code: str, message: str, line: int):
        super().__init__(f"[{code}] (line {line}): {message}")
        self.code, self.message, self.line = code, message, line


def find_library() -> str:
    env = os.environ.get("VECTOCHECK_ENGINE_LIB")
    if env:
        return env
    dist = Path(__file__).resolve().parents[2] / "dist"
    names = {"win32": ["vectocheck_engine.dll"], "darwin": ["libvectocheck_engine.dylib"]}.get(sys.platform, ["libvectocheck_engine.so"])
    for n in names:
        if (dist / n).is_file():
            return str(dist / n)
    raise FileNotFoundError(f"engine library not found in {dist}; run runtimes/engine/build.sh or set VECTOCHECK_ENGINE_LIB")


def _fault_text(exc: BaseException) -> str:
    # Same text the Python interpreter puts after "HostCapabilityFault(<cap>): ".
    return f"{type(exc).__name__}: {str(exc)[:256]}"


class Engine:
    def __init__(self, library: str | None = None):
        lib = ctypes.CDLL(library or find_library())
        lib.vectocheck_alloc.restype = ctypes.c_void_p
        lib.vectocheck_alloc.argtypes = [ctypes.c_size_t]
        lib.vectocheck_free.restype = None
        lib.vectocheck_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.vectocheck_output_ptr.restype = ctypes.c_void_p
        lib.vectocheck_output_len.restype = ctypes.c_size_t
        lib.vectocheck_check.restype = ctypes.c_uint32
        lib.vectocheck_check.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.vectocheck_load.restype = ctypes.c_uint32
        lib.vectocheck_load.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
        lib.vectocheck_call.restype = ctypes.c_int32
        lib.vectocheck_call.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        lib.vectocheck_set_host.restype = ctypes.c_int32
        lib.vectocheck_set_host.argtypes = [ctypes.c_uint32, _HOST_CB, ctypes.c_void_p]
        lib.vectocheck_drop.restype = None
        lib.vectocheck_drop.argtypes = [ctypes.c_uint32]
        self._lib = lib

    def _output(self) -> Any:
        n = self._lib.vectocheck_output_len()
        raw = ctypes.string_at(self._lib.vectocheck_output_ptr(), n) if n else b"null"
        return json.loads(raw.decode("utf-8"))

    def verify(self, source: str) -> dict:
        if not isinstance(source, str):
            raise TypeError("source must be a str")
        b = source.encode("utf-8")
        ok = self._lib.vectocheck_check(b, len(b))
        out = self._output()
        if not ok:
            e = out["error"]
            raise ContractError(e["code"], e["message"], e["line"])
        return out["ok"]

    def contract(self, source: str, capabilities: Mapping[str, Callable[..., Any]] | None = None, fuel: int = 100_000) -> "Contract":
        if not isinstance(source, str):
            raise TypeError("source must be a str")
        if type(fuel) is not int:
            raise TypeError("fuel must be an int")
        if fuel < 0 or fuel > _MAX_FUEL:
            raise ValueError(f"fuel must be between 0 and {_MAX_FUEL}")
        caps = dict(capabilities or {})
        b = source.encode("utf-8")
        names = json.dumps(list(caps), allow_nan=False).encode("utf-8")
        cid = self._lib.vectocheck_load(b, len(b), names, len(names), fuel)
        out = self._output()
        if not cid:
            e = out["error"]
            raise ContractError(e["code"], e["message"], e["line"])
        return Contract(self, cid, out["ok"], caps)


class Contract:
    def __init__(self, engine: Engine, cid: int, info: dict, caps: dict):
        self._engine, self.id, self.info, self._caps = engine, cid, info, caps
        self._call_depth = 0
        self._pending_close = False
        lib = engine._lib
        self_ref = weakref.ref(self)

        def answer(text: str, out_ptr, out_len) -> None:
            data = text.encode("utf-8")
            p = lib.vectocheck_alloc(len(data)) if data else None
            if data:
                ctypes.memmove(p, data, len(data))
            out_ptr[0] = p
            out_len[0] = len(data)

        def host(_user, cap_p, cap_n, args_p, args_n, out_ptr, out_len) -> int:
            try:
                inst = self_ref()
                if inst is None:
                    raise RuntimeError("contract closed")
                cap = ctypes.string_at(cap_p, cap_n).decode("utf-8")
                args = json.loads(ctypes.string_at(args_p, args_n).decode("utf-8"))
                fn = inst._caps.get(cap)
                if fn is None:
                    raise KeyError(cap)
                answer(json.dumps(fn(*args), ensure_ascii=False, allow_nan=False), out_ptr, out_len)
                return 0
            except Exception as exc:   # becomes Err("HostCapabilityFault(cap): ...") in the contract
                try:
                    answer(_fault_text(exc), out_ptr, out_len)
                except Exception:
                    return 2
                return 1

        self._cb = _HOST_CB(host)   # keep a reference for as long as the contract lives; weakref breaks cycle
        if lib.vectocheck_set_host(cid, self._cb, None) != 0:
            lib.vectocheck_drop(cid)
            self.id = 0
            raise RuntimeError("could not register the host callback")

    def call(self, fn: str, *args: Any) -> Any:
        """Runs `fn(*args)`. Contract faults come back as Err values, never as exceptions."""
        if not self.id or self._pending_close:
            raise ValueError("contract is closed")
        n = fn.encode("utf-8")
        a = json.dumps(list(args), ensure_ascii=False, allow_nan=False).encode("utf-8")
        self._call_depth += 1
        try:
            rc = self._engine._lib.vectocheck_call(self.id, n, len(n), a, len(a))
        finally:
            self._call_depth -= 1
            if self._call_depth == 0 and self._pending_close:
                cid = self.id
                self.id = 0
                if cid:
                    self._engine._lib.vectocheck_drop(cid)
        out = self._engine._output()
        if rc != 0:
            raise ValueError(out.get("error"))
        return out

    def close(self) -> None:
        if self.id:
            if self._call_depth > 0:
                self._pending_close = True
                return
            cid = self.id
            self.id = 0
            self._engine._lib.vectocheck_drop(cid)

    def __del__(self) -> None:
        try:
            if getattr(self, "id", 0) and getattr(self, "_engine", None) is not None:
                self.close()
        except Exception:
            pass

    def __enter__(self) -> "Contract":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
