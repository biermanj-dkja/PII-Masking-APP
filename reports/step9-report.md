# Build step 9 report: key first, matching codes, kept columns, formula warning

**Date:** Tuesday, December 29, 2026

## Status: COMPLETE
All **83 of 83** checks pass, twice, in headless Chrome, opened from a local folder with the real index.html and the owner's `xlsx.full.min.js`. A click-through with the sample data (mask, key, masked file, unmask) also worked, with no web requests. The new page layout has not been checked by eye with styles.css, and nothing has been run on a Chromebook, Windows, or Edge.

## Files
Changed: **app.js** and **index.html** (copies in `step9/`; the main copies were replaced). styles.css did not change.

## What changed
- **Key first.** In Mask step 4 the key is above the masked file, whose button stays off until this result's key downloads. Masking again, a leak fix, or "Apply checked" turns it off again.
- **Matching code.** Four characters at the end of the project label, such as `fall-roster_code-K7QF`. Look-alikes and vowels are left out. It is stored in the key's `projectLabel`, so the key format is unchanged.
- **Kept columns.** Step 4 lists every "Keep as-is" column.
- **Formula warning.** .csv only; the text is not changed.

## Details worth knowing
- Choosing a key to reuse after masking also gives a new code, because earlier downloads no longer match.
- Two sheets masked from the same loaded workbook share one code, because the spec makes one code per file loaded. A shared value has the same label in both, and no label stands for two values. But each key holds only its own sheet's values.
- The restored file's name also carries the code.

## Proof that the checks catch mistakes
12 rules were broken on purpose. 11 made a check fail (one only after a test case was added). The 12th, stripping a code the user types into the label box, is done in two places, so breaking one changed nothing.

## Next: step 10
Banner wording, README additions (including the check count, now 83, and the key-first order in README sections 5 and 6), and the release list.
