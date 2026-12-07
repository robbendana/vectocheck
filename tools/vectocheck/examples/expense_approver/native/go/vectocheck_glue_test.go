// Glue between the VectoCheck contract tests and expenses.go. Written once; this file is ours.
// It is a _test.go file, so it is only compiled into tests.
package expenses

import (
	"errors"
	"fmt"
)

type capsWorld struct{ caps *Caps }

func (w capsWorld) use(name string, args ...any) (any, error) {
	r := w.caps.Call(name, args...)
	if e, bad := r["err"]; bad {
		return nil, errors.New(fmt.Sprint(e))
	}
	return r["ok"], nil
}

func (w capsWorld) Approve(prompt string) (bool, error) {
	v, err := w.use("boss.approve", prompt)
	b, _ := v.(bool)
	return b, err
}

func (w capsWorld) Today() (string, error) {
	v, err := w.use("clock.today")
	s, _ := v.(string)
	return s, err
}

func (w capsWorld) Save(key, value string) error {
	_, err := w.use("ledger.save", key, value)
	return err
}

func (w capsWorld) Load(key string) (*string, error) {
	v, err := w.use("ledger.load", key)
	if s, ok := v.(string); ok {
		return &s, err
	}
	return nil, err
}

func VectoCheckRun(entry string, args map[string]any, caps *Caps) map[string]any {
	w := capsWorld{caps}
	switch entry {
	case "submit_expense":
		amount, _ := args["amount"].(float64)
		tag, detail, err := SubmitExpense(int(amount), args["category"].(string), args["note"].(string), w)
		if err != nil {
			return map[string]any{"err": err.Error()}
		}
		return map[string]any{"ok": map[string]any{"tag": tag, "args": []any{detail}}}
	case "lookup_expense":
		v, err := LookupExpense(args["key"].(string), w)
		if err != nil {
			return map[string]any{"err": err.Error()}
		}
		if v == nil {
			return map[string]any{"ok": nil}
		}
		return map[string]any{"ok": *v}
	}
	return map[string]any{"err": "unknown entrypoint " + entry}
}
