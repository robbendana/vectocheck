# Intent

A tool for my newsletter. When I give it a draft's file name, it reads the draft from my drafts folder, asks Claude to check it for typos and tone, and shows me the feedback. If I approve, it saves a final copy to my ready folder. It must never touch anything outside those two folders. Drafts over 20,000 characters should be rejected.

# Assumptions

- The drafts folder is "drafts" and the ready folder is "ready", both inside the project folder.
- "Final copy" means the draft exactly as it is, saved under the same file name in the ready folder. Claude's feedback is only shown to you; it never edits the text.
- Over 20,000 characters means more than 20,000; a draft of exactly 20,000 characters is accepted.
- If Claude can't be reached, nothing is saved and the error is shown.
- If you don't approve (or nobody is there to answer), nothing is saved.
