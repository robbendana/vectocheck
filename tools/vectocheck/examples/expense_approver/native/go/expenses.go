// Package expenses is a hand-written expense approver: the "real code" the contract's examples check.
// The outside world comes in as World, so production passes real services and tests pass mocks.
package expenses

import (
	"errors"
	"fmt"
	"strconv"
)

type World interface {
	Approve(prompt string) (bool, error)
	Today() (string, error)
	Save(key, value string) error
	Load(key string) (*string, error)
}

const approvalOver = 500

var categories = map[string]bool{"travel": true, "meals": true, "equipment": true}

// SubmitExpense returns the outcome (Saved, Rejected or Denied) and its detail.
func SubmitExpense(amount int, category, note string, w World) (string, string, error) {
	if amount < 1 || amount > 100000 {
		return "", "", errors.New("amount must be between 1 and 100000")
	}
	if note == "" {
		return "", "", errors.New("RequiresViolated: every expense needs a note")
	}
	if !categories[category] {
		return "Rejected", "unknown category: " + category, nil
	}
	if amount > approvalOver {
		ok, err := w.Approve(fmt.Sprintf("Approve $%d for %s", amount, note))
		if err != nil {
			return "", "", err
		}
		if !ok {
			return "Denied", note, nil
		}
	}
	day, err := w.Today()
	if err != nil {
		return "", "", err
	}
	key := day + "/" + note
	if err := w.Save(key, strconv.Itoa(amount)); err != nil {
		return "", "", err
	}
	return "Saved", key, nil
}

func LookupExpense(key string, w World) (*string, error) {
	return w.Load(key)
}
