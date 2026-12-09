//! C ABI for embedding the engine: the same functions are exported by the native shared
//! library (`libvectocheck_validator.so` / `.dylib` / `.dll`) and by the WebAssembly module
//! (`vectocheck_engine.wasm`). Everything crosses the boundary as UTF-8 JSON in linear memory.
//!
//! ```text
//! vectocheck_alloc(len) -> ptr                 memory the host fills before a call
//! vectocheck_free(ptr, len)
//! vectocheck_check(src, src_len) -> 1 verified, 0 rejected (output as for vectocheck_load)
//! vectocheck_load(src, src_len, caps, caps_len, fuel) -> id (0 = failed; u32::MAX = default 100,000)
//!     caps: JSON array of the capability names the host binds (must equal the declared caps)
//!     output: {"ok": {"module", "version", "capabilities", "signatures", "functions"}}
//!             or {"error": {"code", "message", "line"}}
//! vectocheck_call(id, fn, fn_len, args, args_len) -> 0 ok, 1 bad request
//!     args: JSON array of values (see `json.rs`); output: the result value as JSON,
//!     or {"error": "..."} when the request itself was malformed
//! vectocheck_drop(id)
//! vectocheck_output_ptr() / vectocheck_output_len()   the JSON written by the last load/call
//! ```
//!
//! Host capabilities: when the contract calls `kb.write("a", "b")`, the engine calls the host
//! callback with the capability name and the JSON array of arguments. The host answers with
//! status 0 and a JSON value, or status 1 and a fault message (an exception on its side). The
//! answer buffer must come from `vectocheck_alloc`; the engine frees it.
//!
//! * WebAssembly: the module imports `env.vectocheck_host_call(id, cap, cap_len, args, args_len,
//!   out_ptr_ptr, out_len_ptr) -> status` and the host writes the answer's pointer and length
//!   (two little-endian u32) at `out_ptr_ptr` / `out_len_ptr`.
//! * Native: the host registers the same callback with `vectocheck_set_host(id, cb, user)`; the
//!   first argument is then the `user` pointer instead of the id.
//!
//! The engine is single-threaded; on native targets state is per thread. A callback may call
//! `vectocheck_alloc`, and may run other engines, but calling into the engine that is currently
//! running reports "engine busy" instead of re-entering it.

use crate::json::{self, Json};
use crate::runtime::{Engine, Host, Instance, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

/// Status a host callback returns.
pub const HOST_OK: i32 = 0;
pub const HOST_FAULT: i32 = 1;
const DEFAULT_FUEL_SENTINEL: u32 = u32::MAX;

#[cfg(not(target_arch = "wasm32"))]
pub type HostCallback = unsafe extern "C" fn(
    user: *mut std::ffi::c_void,
    cap: *const u8,
    cap_len: usize,
    args: *const u8,
    args_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32;

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    fn vectocheck_host_call(
        id: u32,
        cap: *const u8,
        cap_len: usize,
        args: *const u8,
        args_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;
}

struct FfiHost {
    #[allow(dead_code)]
    id: u32,
    #[cfg(not(target_arch = "wasm32"))]
    cb: Option<(HostCallback, *mut std::ffi::c_void)>,
}

impl FfiHost {
    #[cfg(target_arch = "wasm32")]
    fn raw_call(&mut self, cap: &str, args: &str, out_ptr: &mut *mut u8, out_len: &mut usize) -> Result<i32, String> {
        Ok(unsafe { vectocheck_host_call(self.id, cap.as_ptr(), cap.len(), args.as_ptr(), args.len(), out_ptr, out_len) })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn raw_call(&mut self, cap: &str, args: &str, out_ptr: &mut *mut u8, out_len: &mut usize) -> Result<i32, String> {
        match self.cb {
            Some((cb, user)) => Ok(unsafe { cb(user, cap.as_ptr(), cap.len(), args.as_ptr(), args.len(), out_ptr, out_len) }),
            None => Err("RuntimeError: no host callback registered (vectocheck_set_host)".into()),
        }
    }
}

impl Host for FfiHost {
    fn call(&mut self, capability: &str, args: &[Value]) -> Result<Value, String> {
        let jargs: Vec<Json> = args
            .iter()
            .map(json::try_value_to_json)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("RuntimeError: {}", e))?;
        let args_json = json::try_write(&Json::Arr(jargs)).map_err(|e| format!("RuntimeError: {}", e))?;
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let status = self.raw_call(capability, &args_json, &mut out_ptr, &mut out_len)?;
        let bytes = if out_ptr.is_null() {
            Vec::new()
        } else {
            let cap = ALLOCS.with(|a| a.borrow_mut().remove(&(out_ptr as usize)));
            match cap {
                Some(cap) => {
                    if out_len == 0 {
                        // SAFETY: `out_ptr` came from `vectocheck_alloc(cap)`; free without UB.
                        unsafe { drop(Vec::from_raw_parts(out_ptr, 0, cap)) };
                        Vec::new()
                    } else if out_len <= cap {
                        // SAFETY: `out_ptr` came from `vectocheck_alloc(cap)` and host wrote `out_len` bytes.
                        unsafe { Vec::from_raw_parts(out_ptr, out_len, cap) }
                    } else {
                        unsafe { drop(Vec::from_raw_parts(out_ptr, 0, cap)) };
                        return Err("RuntimeError: host answer length exceeds allocated buffer".into());
                    }
                }
                None => return Err("RuntimeError: host answer pointer was not allocated with vectocheck_alloc".into()),
            }
        };
        let text = String::from_utf8(bytes).map_err(|_| "RuntimeError: host answer is not UTF-8".to_string())?;
        match status {
            HOST_OK => {
                let j = json::parse(&text).map_err(|e| format!("RuntimeError: host answer is not valid JSON: {}", e))?;
                json::value_from_json(&j).map_err(|e| format!("RuntimeError: host answer is not a value: {}", e))
            }
            HOST_FAULT => Err(text),
            other => Err(format!("RuntimeError: host callback returned status {}", other)),
        }
    }
}

enum Slot {
    Ready(Box<Instance<FfiHost>>),
    Busy,
}

thread_local! {
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ENGINES: RefCell<BTreeMap<u32, Slot>> = const { RefCell::new(BTreeMap::new()) };
    static NEXT_ID: RefCell<u32> = const { RefCell::new(1) };
    static ALLOCS: RefCell<HashMap<usize, usize>> = RefCell::new(HashMap::new());
}

fn set_output(j: &Json) {
    let s = match json::try_write(j) {
        Ok(s) => s,
        Err(e) => json::write(&Json::obj(vec![("error", Json::Str(e))])),
    };
    OUTPUT.with(|o| *o.borrow_mut() = s.into_bytes());
}

unsafe fn read_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err("null pointer".into());
    }
    std::str::from_utf8(std::slice::from_raw_parts(ptr, len)).map_err(|_| "input is not UTF-8".to_string())
}

struct RestoreSlot {
    id: u32,
    inst: Option<Box<Instance<FfiHost>>>,
}

impl Drop for RestoreSlot {
    fn drop(&mut self) {
        if let Some(inst) = self.inst.take() {
            ENGINES.with(|e| {
                if let Some(slot) = e.borrow_mut().get_mut(&self.id) {
                    *slot = Slot::Ready(inst);
                }
            });
        }
    }
}

/// Allocates `len` bytes for the host to write into. Returns null for `len == 0`.
#[no_mangle]
pub extern "C" fn vectocheck_alloc(len: usize) -> *mut u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if len == 0 {
            return std::ptr::null_mut();
        }
        let mut v: Vec<u8> = Vec::with_capacity(len);
        let p = v.as_mut_ptr();
        std::mem::forget(v);
        ALLOCS.with(|a| a.borrow_mut().insert(p as usize, len));
        p
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Frees a buffer from [`vectocheck_alloc`].
///
/// # Safety
/// `ptr` must come from `vectocheck_alloc(len)` with the same `len`, and not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn vectocheck_free(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() && len > 0 {
            if let Some(cap) = ALLOCS.with(|a| a.borrow_mut().remove(&(ptr as usize))) {
                drop(Vec::from_raw_parts(ptr, 0, cap));
            }
        }
    }));
}

#[no_mangle]
pub extern "C" fn vectocheck_output_ptr() -> *const u8 {
    catch_unwind(AssertUnwindSafe(|| OUTPUT.with(|o| o.borrow().as_ptr()))).unwrap_or(std::ptr::null())
}

#[no_mangle]
pub extern "C" fn vectocheck_output_len() -> usize {
    catch_unwind(AssertUnwindSafe(|| OUTPUT.with(|o| o.borrow().len()))).unwrap_or(0)
}

fn report_json(engine: &Engine, id: u32) -> Json {
    let r = engine.report();
    let strs = |v: &[String]| Json::Arr(v.iter().map(|s| Json::str(s)).collect());
    let sigs = Json::Obj(engine.capability_signatures().into_iter().map(|(k, s)| (k, Json::Str(s))).collect());
    Json::obj(vec![
        ("id", Json::Int(id as i64)),
        ("module", Json::str(&r.module_name)),
        ("version", Json::str(&r.version)),
        ("capabilities", strs(&r.capabilities)),
        ("signatures", sigs),
        ("functions", strs(&r.functions)),
    ])
}

fn failure_json(code: &str, message: String, line: usize) -> Json {
    Json::obj(vec![(
        "error",
        Json::obj(vec![("code", Json::str(code)), ("message", Json::Str(message)), ("line", Json::Int(line as i64))]),
    )])
}

/// Verifies `src` without creating an engine. Returns 1 if it verifies, 0 if not; the output
/// holds `{"ok": {...}}` (with `"id": 0`) or `{"error": {...}}` as for `vectocheck_load`.
///
/// # Safety
/// The pointer must be valid for the given length.
#[no_mangle]
pub unsafe extern "C" fn vectocheck_check(src: *const u8, src_len: usize) -> u32 {
    catch_unwind(AssertUnwindSafe(|| {
        let src = match read_str(src, src_len) {
            Ok(s) => s,
            Err(e) => {
                set_output(&failure_json("E_BAD_REQUEST", e, 0));
                return 0;
            }
        };
        match Engine::load(src) {
            Ok(e) => {
                set_output(&Json::obj(vec![("ok", report_json(&e, 0))]));
                1
            }
            Err(f) => {
                set_output(&failure_json(f.code, f.message, f.line));
                0
            }
        }
    }))
    .unwrap_or_else(|_| {
        let _ = catch_unwind(AssertUnwindSafe(|| set_output(&failure_json("E_INTERNAL", "internal panic".into(), 0))));
        0
    })
}

/// Verifies `src` and creates an engine bound to the capability names in `caps`.
///
/// # Safety
/// The pointers must be valid for the given lengths.
#[no_mangle]
pub unsafe extern "C" fn vectocheck_load(src: *const u8, src_len: usize, caps: *const u8, caps_len: usize, fuel: u32) -> u32 {
    catch_unwind(AssertUnwindSafe(|| {
        let err = |code: &str, message: String, line: usize| {
            set_output(&failure_json(code, message, line));
            0
        };
        let src = match read_str(src, src_len) {
            Ok(s) => s,
            Err(e) => return err("E_BAD_REQUEST", e, 0),
        };
        let caps_text = match read_str(caps, caps_len) {
            Ok(s) => s,
            Err(e) => return err("E_BAD_REQUEST", e, 0),
        };
        let bound: Vec<String> = match json::parse(if caps_text.is_empty() { "[]" } else { caps_text }) {
            Ok(Json::Arr(items)) => {
                let names: Option<Vec<String>> = items.iter().map(|x| x.as_str().map(str::to_string)).collect();
                match names {
                    Some(n) => n,
                    None => return err("E_BAD_REQUEST", "caps must be a JSON array of strings".into(), 0),
                }
            }
            _ => return err("E_BAD_REQUEST", "caps must be a JSON array of strings".into(), 0),
        };
        let engine = match Engine::load(src) {
            Ok(e) => Rc::new(e),
            Err(f) => return err(f.code, f.message, f.line),
        };
        let id = ENGINES.with(|e| {
            let map = e.borrow();
            NEXT_ID.with(|n| {
                let mut next = n.borrow_mut();
                let start = (*next).max(1);
                let mut cand = start;
                loop {
                    if cand != 0 && !map.contains_key(&cand) {
                        *next = cand.wrapping_add(1).max(1);
                        return Some(cand);
                    }
                    cand = cand.wrapping_add(1).max(1);
                    if cand == start {
                        return None;
                    }
                }
            })
        });
        let id = match id {
            Some(id) => id,
            None => return err("E_HOST_BINDINGS", "too many open engines".into(), 0),
        };
        let host = FfiHost {
            id,
            #[cfg(not(target_arch = "wasm32"))]
            cb: None,
        };
        let fuel = if fuel == DEFAULT_FUEL_SENTINEL { crate::runtime::DEFAULT_FUEL } else { fuel as i64 };
        let inst = match engine.instantiate(host, &bound, fuel) {
            Ok(i) => i,
            Err(m) => return err("E_HOST_BINDINGS", m, 0),
        };
        set_output(&Json::obj(vec![("ok", report_json(&engine, id))]));
        ENGINES.with(|e| e.borrow_mut().insert(id, Slot::Ready(Box::new(inst))));
        id
    }))
    .unwrap_or_else(|_| {
        let _ = catch_unwind(AssertUnwindSafe(|| set_output(&failure_json("E_INTERNAL", "internal panic".into(), 0))));
        0
    })
}

/// Registers the native host callback for engine `id`. Returns 0, or 1 for an unknown id.
///
/// # Safety
/// `cb` must stay valid, and safe to call with `user`, for as long as the engine is used.
#[cfg(not(target_arch = "wasm32"))]
#[no_mangle]
pub unsafe extern "C" fn vectocheck_set_host(id: u32, cb: HostCallback, user: *mut std::ffi::c_void) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        ENGINES.with(|e| match e.borrow_mut().get_mut(&id) {
            Some(Slot::Ready(inst)) => {
                inst.host().cb = Some((cb, user));
                0
            }
            _ => 1,
        })
    }))
    .unwrap_or(1)
}

/// Calls `fn_name(*args)` on engine `id`. The result value (always a value, usually `Ok`/`Err`)
/// is written to the output buffer as JSON.
///
/// # Safety
/// The pointers must be valid for the given lengths.
#[no_mangle]
pub unsafe extern "C" fn vectocheck_call(id: u32, fn_name: *const u8, fn_len: usize, args: *const u8, args_len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let bad = |m: String| {
            set_output(&Json::obj(vec![("error", Json::Str(m))]));
            1
        };
        let name = match read_str(fn_name, fn_len) {
            Ok(s) => s.to_string(),
            Err(e) => return bad(e),
        };
        let args_text = match read_str(args, args_len) {
            Ok(s) => s,
            Err(e) => return bad(e),
        };
        let vals = match json::parse(if args_text.is_empty() { "[]" } else { args_text }) {
            Ok(Json::Arr(items)) => match items.iter().map(json::value_from_json).collect::<Result<Vec<_>, _>>() {
                Ok(v) => v,
                Err(e) => return bad(format!("bad argument: {}", e)),
            },
            Ok(_) => return bad("args must be a JSON array".into()),
            Err(e) => return bad(format!("bad args JSON: {}", e)),
        };
        // Take the instance out while it runs, so a re-entrant call cannot alias it.
        let taken = ENGINES.with(|e| {
            let mut map = e.borrow_mut();
            match map.get_mut(&id) {
                Some(slot @ Slot::Ready(_)) => match std::mem::replace(slot, Slot::Busy) {
                    Slot::Ready(i) => Ok(i),
                    Slot::Busy => Err("engine busy"),
                },
                Some(Slot::Busy) => Err("engine busy"),
                None => Err("unknown engine id"),
            }
        });
        let inst = match taken {
            Ok(i) => i,
            Err(m) => return bad(m.to_string()),
        };
        let mut guard = RestoreSlot { id, inst: Some(inst) };
        let result = guard.inst.as_mut().unwrap().call(&name, vals);
        drop(guard);
        match json::try_value_to_json(&result) {
            Ok(j) => {
                set_output(&j);
                0
            }
            Err(e) => bad(e),
        }
    }))
    .unwrap_or_else(|_| {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            set_output(&Json::obj(vec![("error", Json::Str("internal panic".into()))]));
        }));
        1
    })
}

/// Frees engine `id`. Dropping a running engine takes effect when its call returns.
#[no_mangle]
pub extern "C" fn vectocheck_drop(id: u32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        ENGINES.with(|e| e.borrow_mut().remove(&id));
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_slot_recovers_ready_state_on_panic_unwind() {
        let engine = Rc::new(
            Engine::load("module m version \"0.6\"\nfn f() -> Result[Int32, String] effects [] { return Ok(9) }\n")
                .unwrap(),
        );
        let inst = engine.instantiate(FfiHost { id: 77, cb: None }, &[], 100).unwrap();
        ENGINES.with(|e| {
            e.borrow_mut().insert(77, Slot::Ready(Box::new(inst)));
        });
        let taken = ENGINES.with(|e| {
            let mut map = e.borrow_mut();
            match map.get_mut(&77) {
                Some(slot @ Slot::Ready(_)) => match std::mem::replace(slot, Slot::Busy) {
                    Slot::Ready(i) => i,
                    Slot::Busy => unreachable!(),
                },
                _ => unreachable!(),
            }
        });
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _guard = RestoreSlot { id: 77, inst: Some(taken) };
            panic!("simulated internal panic");
        }));
        assert!(panicked.is_err());
        let is_ready = ENGINES.with(|e| matches!(e.borrow().get(&77), Some(Slot::Ready(_))));
        assert!(is_ready, "RestoreSlot Drop must restore Slot::Ready after panic unwind");
        let rc = unsafe { vectocheck_call(77, b"f".as_ptr(), 1, b"[]".as_ptr(), 2) };
        assert_eq!(rc, 0);
        let out = OUTPUT.with(|o| String::from_utf8(o.borrow().clone()).unwrap());
        assert_eq!(out, r#"{"$variant":"Ok","args":[9]}"#);
        vectocheck_drop(77);
    }
}
