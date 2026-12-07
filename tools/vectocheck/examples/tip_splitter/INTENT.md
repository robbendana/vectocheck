# Intent

A tiny tip splitter for my team: someone enters the bill total as text like ' 120 ' and the number
of people (1 to 20). It returns each person's share in whole dollars and the leftover dollars.
Reject bad numbers.

# Assumptions

- The bill is whole dollars only. Spaces around it are ignored; cents ("120.50"), a dollar sign,
  commas or words are rejected.
- The bill must be at least $1. Zero and negative bills are rejected.
- A bill above 2,147,483,647 is rejected (the largest number the language handles).
- A bad bill gives a normal "Rejected" answer with a message. A bad number of people (below 1 or
  above 20) is refused outright with an error before anything runs.
- Each share is the bill divided by the people, rounded down; the leftover is what remains, always
  less than the number of people. Shares times people plus leftover always equals the bill.
- The app does arithmetic only: it stores nothing, sends nothing and asks nobody.
