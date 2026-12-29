# Build step 4 report

**Date:** Friday, December 11, 2026

## Result: step 4 is complete

All **57 checks pass** in headless Chrome with the page opened as a local file and its security policy fully on. Nothing was skipped. The run takes about 8 seconds. That's 47 earlier checks plus 10 new ones. The new planted-data check reports: **"36 of 36 planted items found as expected in 3 sets; 0 false alarms in 5 clean sets."**

The files are in the project as **step4/index.html, step4/app.js, step4/styles.css**, plus **step4/spec.md** (the updated spec). Your current files were not changed. All three code files changed.

## What I used from Redactor (MIT license, credited in the code and the spec)
- **Its testing approach.** Positive test sets have every planted item marked with what the tool must do with it. Clean test sets must produce no findings at all. Both are built into the self-test, using synthetic school data.
- **Its email pattern**, unchanged.
- **Its US Social Security number rule.** I extended it to allow spaces as well as dashes, and made it a blocker as you chose.
- I checked that the test sets really catch mistakes. When I broke the SSN rule and the "everyday word" rule on purpose, the check failed and named each miss.

## What step 4 adds
- **"Free text (scan for PII)" column type.** Comment and note columns are suggested as Free text. The tool looks inside sentences for every name, ID, and email from the other columns, plus your extra words. Full names are found as one match first.
- **"Extra words to mask" box**, under "More options" in step 2.
- **Free-text review in step 3.** It sorts matches into "Needs a look" and "Confident", with checkboxes and "Apply checked".
- **Leak check in step 3:**
  - Blockers: real values still in the file, non-label emails, and SSNs. Each one has three fix buttons: "Mask it everywhere", "Remove this column", and "Go back to column types".
  - Warnings grouped by column: 5+ digit numbers, common names (from 1,133 first names and 1,183 surnames), ID-like columns, and kept columns that look like PII.
- **The reminder and the required checkbox, "I have reviewed the warnings above".** Downloads stay off until there are no blockers and the box is ticked.
- **Speed:** a 50,000-row, 20 MB file with two free-text columns masked in about 11 seconds. The page never froze for more than about a quarter second.

## Changes to existing checks (none weakened)
- **"Column types are suggested"** now expects Comments to be Free text.
- **"Mask then unmask the sample"** now also checks that free-text cells restore to their canonical names.
- **The helper that masks the sample for the step 3 key checks** now fixes the sample's planted leak and ticks the review box first, because downloads now require it.

## Choices waiting for your approval
The spec didn't settle these. I chose the reading that fits its own tests; tell me if you want any changed. Proposed spec text is in italics.

1. **Places you leave unchecked in the free-text review are not blockers.** Without this, the spec's own example ("They will finish...") could never be downloaded. *Add to the Blockers list: "Free-text places the user left unchecked in the Replacement Review are treated as reviewed and are not blockers."*
2. **In columns kept as-is, a key name used like an everyday word** (lowercase, or starting a sentence, like "will") is a **warning**, not a blocker. *Add: "In columns kept as-is, a match that would be 'Needs a look, unchecked by default' in free text is a warning, not a blocker."*
3. **"Mask it everywhere" also replaces the value in columns kept as-is and in the header row.** Otherwise a blocker in a kept column could never be fixed. *Add after "Mask it everywhere": "It also replaces the value in columns kept as-is and in the header row."*
4. **Extra words box format.** Each line starts with First:, Last:, or Other:. A line without a tag is Other. An unknown tag like "Teacher:" stops masking with a clear message. *Add: "Each line starts with First:, Last:, or Other: (no tag means Other)."*
5. **Smaller choices:**
   - A name inside an unknown email address is not masked, because the whole address is the blocker.
   - "May", "June", "April", and "August" used as months are not name warnings.
   - Changed free-text checkboxes must be applied before downloading.
   - Any fix or applied change clears the "reviewed" box, so you review the new result.
   - The sample's planted cell now says "Call the García family at ...", so the spec's "label in the same cell" test happens through a real fix.

## Addition (same day): five warnings inspired by Shush
After reviewing Shush (MIT), five leak-check warnings were added, in free-text and kept columns: phone numbers, street addresses, birthdates after a cue word, short IDs after a cue word, and names after a title. The patterns are this tool's own; Shush is credited in the code and the spec. Only **step4/app.js** and **step4/spec.md** changed. The self-test still passes **57 of 57**, now reporting **"60 of 60 planted items found as expected in 4 sets; 0 false alarms in 6 clean sets."** Breaking the phone or title rule on purpose made that check fail. Speed on a 50,000-row file was unchanged (about 11 seconds).

## Your Chrome checklist
Open **step4/index.html**, with xlsx.full.min.js in the same folder as usual.
1. **Self-test.** *Working:* "All 57 checks passed". The planted-data line says "36 of 36 ... 0 false alarms".
2. **Load sample data**, tick the confirm box, and click **Mask the file**. *Working:* in step 3, "Needs a look" shows "joe" checked and "Will" unchecked. The leak check shows 3 blockers in Parent Contact: García, 000789, and the email. Step 4's buttons are greyed out, with a message saying why.
3. **Click "Mask it everywhere" on García.** *Working:* 2 blockers remain (the ID and the email), even though that cell now holds a label.
4. **Fix the other two the same way, then tick "I have reviewed the warnings above".** *Working:* both download buttons turn on. In the downloaded file, the Parent Contact cell has only labels.
5. **Warnings.** *Working:* they list Birthdate, Reading Points (12450), Comments ("Lincoln" and "Joey"), and Parent Contact.
6. **Uncheck "joe" and click "Apply checked".** *Working:* downloads turn off until you tick the review box again. "Check on joe" stays as it is, and it is not a blocker.
7. **Extra words.** Under "More options" in step 2, type "Teacher: Ms. Rivera" and mask. *Working:* a clear message about the unknown tag. Then change the line to "First: Joey" and mask again. *Working:* "Joey" is masked in Comments.
