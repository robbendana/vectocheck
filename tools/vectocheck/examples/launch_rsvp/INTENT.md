# Intent

RSVPs for my launch party. People sign up with their name and email. There are 50 spots. Once it's full, new people go on a waitlist instead. Nobody can sign up twice with the same email. I want to be able to see how many spots are left.

# Change requested

Let people bring up to 2 guests. Guests take up spots too, so the 50 spots are for people including guests. If someone's group doesn't fit, the whole group goes on the waitlist.

# Assumptions

- Each person may bring 0, 1 or 2 guests; each guest takes one of the 50 spots.
- If a group doesn't fit in the spots left, the whole group goes on the waitlist (groups are never split).
- Waitlist places count groups, not people: a person with 2 guests is one place in line.
- Emails are compared exactly as typed: "Ana@x.com" and "ana@x.com" count as different people (the language has no lowercase function).
- Sign-ups made before this change keep their spot and still count; they are treated as having no guests.
- Nobody is moved off the waitlist automatically; you'd do that yourself.
