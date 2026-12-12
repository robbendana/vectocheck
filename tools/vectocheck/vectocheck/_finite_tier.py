"""Bounded AIR AST queries shared by the offline verifier and proof checker."""
from vectocheck_py.parser import Block, RecordDef, UnionDef


class OutsideTierScope(Exception):
    pass


def tier_partitions(module, params, step):
    """Return the single enum's input path and its declared variants, or no split."""
    found = None

    def visit(t, path):
        nonlocal found
        step()
        if len(path) > 25:
            raise OutsideTierScope("unsupported input type depth")
        decl = module.types.get(t.name)
        if decl is None:
            return
        d = decl.definition
        if isinstance(d, RecordDef):
            for name, field in d.fields:
                visit(field, (*path, name))
        elif isinstance(d, UnionDef):
            if found is not None:
                raise OutsideTierScope("more than one enum input outside proof scope")
            if not 1 <= len(d.variants) <= 8 or any(args for _, args in d.variants):
                raise OutsideTierScope("enum requires one to eight variants without payloads")
            found = (path, tuple(name for name, _ in d.variants))

    for p in params:
        visit(p.type, (p.name,))
    return found if found is not None else (None, (None,))


def select_tier_arm(match, tag, variants, step):
    """Select a named block arm according to the interpreter's first-match order."""
    selected = None
    for index, arm in enumerate(match.arms):
        step()
        p = arm.pattern
        if (p.kind != "ctor" or p.name not in variants or p.args
                or not isinstance(arm.body, Block)):
            raise OutsideTierScope("expected explicit enum block arms without payloads")
        if p.name == tag and selected is None:
            selected = index, arm.body
    if selected is None:
        raise OutsideTierScope("missing block arm for declared enum variant")
    return selected
