# Build step 8 report: stable labels, CSV checks, header warnings

**Date:** Tuesday, December 29, 2026

## Status: BUILT, NOT YET COMPLETE
The full self-test (now 80 checks) still has to pass with `xlsx.full.min.js` present. That file wasn't available on the build machine. The new code is in `step8/app.js`; the main `app.js` is still the step 7 version. Only app.js changed. `spec.md` was updated on December 29 with the approved wording for steps 8 to 10.

## What was tested (headless Chrome, no Excel library, a cut-down test copy of index.html)
- The 3 new checks pass.
- With the sample data fed in as CSV, 67 of 80 checks pass. The other 13 also fail in the step 7 code in this setup. They cover Excel files, or need the real sample file. **They have not been run against step 8.**
- 13 deliberate breaks, one per new rule; the matching check failed each time. (One was missed at first, so a header example was added to the check.)

## What changed in app.js
- **Labels stay put.** Labels given out are remembered while a file is loaded (in memory only). `labelMemory`, `assignLabels`.
- **CSV.** Unclear quotation marks stop the read with the row named. Rows with extra cells stop masking and give a warning in Unmask. `parseCsvChunk`, `rowsWithExtraCells`.
- **Headers.** Every header gets the text warnings, with "Mask it everywhere" and "Remove this column". `headerValuesToMask`.

## Also fixed
- **Header row guess.** In a narrow CSV, a malformed long row could be taken for the header row, and the real headers and rows above it were dropped. `detectCsvHeaderRow`.
- **Everyday-word names in headers.** For a known name like "Will" in a header, "Mask it everywhere" did nothing. It now works.

## Choice approved by the owner on December 29 (now in spec.md)
Choosing a key to reuse AFTER masking the same file must change some labels, because the reused key's labels come first. The page now says to delete files already downloaded. *Spec text added to the step 8 line in "Placeholder labels":* "The one exception is choosing a key to reuse after masking: that key's labels come first, and the page says to delete any masked file or key already downloaded for this file."

## Next
1. Full self-test with the library: 80 of 80.
2. Replace the main app.js with step8/app.js.
3. Step 9. The README's check count (77) is updated in step 10.
