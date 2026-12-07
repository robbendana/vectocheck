# Intent

A small tool for my team's expenses. People submit an amount, a category and a note. Anything
over $500 needs my approval before it's recorded. Only travel, meals and equipment count.

# Assumptions

- Amounts are whole dollars from $1 to $100,000.
- "Over $500" means strictly more than 500; exactly $500 needs no approval.
- Expenses are saved under the key "<today's date>/<note>".
