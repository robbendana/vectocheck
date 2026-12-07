# `vectocheck_py`: VectoCheck static verifier (v0.3)

Zero-dependency Python 3.10+ front end for `.air`: a lexer (`lexer.py`), a recursive-descent parser (`parser.py`) and an AST checker (`checker.py`). Nothing is matched with regular expressions. The runtime imports this package, so the program that is verified is the program that runs.

```python
from vectocheck_py.checker import load_air
from vectocheck_py.errors import AirError

try:
    checked = load_air(source)          # CheckedModule: .name .version .module .topological_order
except AirError as err:
    print(err.code, err)                # stable code, e.g. E_AMBIENT_AUTHORITY_VIOLATION
```

## Run Tests & CLI
```bash
python3 -m unittest discover -s tests -v
python3 -m vectocheck_py.cli path/to/agent_harness.air --json
```
