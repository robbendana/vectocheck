"""VectoCheck v0.3 execution: the interpreter and the host driver.

The front end (lexer, parser, checker) lives in the verifier package `vectocheck_py`, so the
program that CI verifies and the program this package runs come from one parser. This package
therefore needs `vectocheck_py` importable (both are first-party and dependency-free).
"""
from vectocheck_py.checker import CheckedModule, check_module, load_air
from vectocheck_py.errors import AirError
from vectocheck_py.parser import parse_module

from .host import (
    ContractHarness, bindings_from_capabilities, execute_step, run_verified_episode, state_from_air,
    state_to_air, trace_event_to_dict,
)
from .interpreter import UNIT, Err, FrozenMap, Interpreter, Ok, Record, Variant

__all__ = [
    "AirError", "CheckedModule", "ContractHarness", "Err", "FrozenMap", "Interpreter", "Ok", "Record",
    "UNIT", "Variant", "bindings_from_capabilities", "check_module", "execute_step", "load_air",
    "parse_module", "run_verified_episode", "state_from_air", "state_to_air", "trace_event_to_dict",
]
