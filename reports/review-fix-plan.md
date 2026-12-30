# Fix plan from the ChatGPT review

**Date:** Tuesday, December 29, 2026. **Status: APPROVED AND BUILT on December 29, 2026. See the step 8, 9, and 10 reports.**

## Owner's decisions (December 29)
1. The key must be downloaded before the masked file.
2. Both downloads share a short matching code in their names, and Unmask shows the key's code.
3. Unrecognized columns still start as "Keep as-is", but every kept column is listed before download.
4. Formula-like text in kept CSV cells gets a warning and is not changed.

## Step 8: stop wrong names and leaks

**8a. Labels stay put when a leak is fixed.** Confirmed problem: a masked file from before a leak fix, unmasked with the key from after it, restored 9 of 10 names wrongly with no warning.
Proposed spec text (Placeholder labels): *"While the same file is loaded, a value keeps its label every time the file is masked again (leak fixes, un-merging, changed column types). New values get numbers after the highest number used so far for that type. A number is never given to a different value, even if its value is no longer masked."*
The "old ones no longer match" messages change to say that the key and masked file should be downloaded again so they include the fix.

**8b. Malformed CSV files stop.** Confirmed problem: `Ana, "Lopez, Ruiz"` put "Ruiz" in the next column, unmasked.
Proposed spec text (Reading and writing files, CSV): *"Stop and name the row when: text other than spaces follows a closing quotation mark; a cell starts with spaces and then a quotation mark that is not closed before the next comma; or, in Mask, a row has non-blank cells beyond the last header column. The message suggests opening the file in Excel or Google Sheets, checking that row, and saving it as CSV UTF-8. Quotation marks inside an unquoted cell (such as 6'2") are kept as they are. In Unmask, a row with cells beyond the first row's columns is a warning, not a stop."*

**8c. Headers get the leak-check warnings.** Confirmed problem: "John Doe", "Mrs. Garcia", and a phone number in headers gave no warning.
Proposed spec text (Leak check, Warnings): *"The header of every column in the masked file is also checked for the text warnings (phone numbers, addresses, birthdates, short IDs, titled names, digit strings, and common names). A header warning offers 'Mask it everywhere' and 'Remove this column'."* Ordinary headers such as "Student Name" must produce nothing.

**New self-tests:** old masked file with the newer key; numbers never reused; malformed and harmless CSV examples; known, unknown, and ordinary headers.

## Step 9: safer downloads

**9a. Key first.** In step 4 the key section moves above the masked file.
Proposed spec text (Downloads): *"The masked file's download button stays disabled until the key for the current result has been downloaded. Any change to the result requires downloading the key again. The tool can't tell where the browser saved the key, and says so."*
Proposed page text: "Download the key first. Without it, the data can't be unmasked." After the key downloads: "Check that the key is in your Downloads folder, then move it to private school storage."

**9b. Matching code.** Four random letters and digits from secure randomness, made once per file loaded, without look-alikes such as 0/O and 1/I.
- File names: `fall-roster_code-K7QF_MASKED.xlsx` and `fall-roster_code-K7QF.pmkey.json`.
- The code is stored as the end of the key's existing `projectLabel`. The key format does not change, and old keys keep working (Unmask says "This key has no matching code").
- When a key is reused, the new file gets its own new code in place of the old one. The newest key still unmasks the earlier files even though their codes differ. The README and the Unmask page must say this.
- The code is not written inside the masked file, and it does not block unmasking. It is a visual check for people.

**9c. Kept-column list.** Step 4 lists every column going out unmasked, with its name, and says how many there are. "No blockers found" adds: "This doesn't prove the file has no personal information." The page also asks the user to open the masked file and look through it before sharing it.

**9d. CSV formula warning.** Proposed spec text (Warnings): *"In a CSV file, unmasked text that starts like a formula (same rule as Mode 2, step 7). The text is not changed. The warning suggests using .xlsx, where text is never run as a formula."*

**New self-tests:** key-first gate, including after a leak fix; code in both names, on reuse, and with old keys; kept-column list; formula warning without changing the cell.

## Step 10: wording, README, and release
- Banner: *"Files are processed only on this device. Nothing is uploaded. Files you download are saved on your computer."*
- README: Content-Security-Policy as a server header for hosted copies; what the Network check can't prove; one key across files lets someone link the same student between them, so use separate keys for unrelated projects; matching codes; new self-test count.
- Release list: index.html, app.js, styles.css, xlsx.full.min.js, README.md. Leave out .git, reports, keys, and data files.
- Full self-test in Chrome, then README section 5 on a Chromebook, Chrome on Windows, and Edge (owner).

## Not changing
- Rejecting all unexpected quotation marks: it would refuse harmless files.
- Adding an apostrophe in masked CSVs: it would remain after unmasking.
- Splitting app.js: the spec calls for one file.
- Promising to catch every uncommon name: documented limit.
- An ID check that blocks unmasking: the AI often returns a new file, so the ID would be missing.
