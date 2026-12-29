# Build step 5 report: XLSX support

**Date:** Sunday, December 13, 2026

## Result: step 5 is complete

- **Before:** your current files (root app.js, index.html, styles.css) pass **57 of 57**, so step 4 was complete.
- **After:** the step 5 build passes **67 of 67**, with nothing skipped, in two separate runs (about 8 seconds each). The test ran in headless Chrome, with the page opened as a local file and its security policy on.
- **Planted-data check:** it still reads "60 of 60 planted items found as expected in 4 sets; 0 false alarms in 6 clean sets."

Both step 5 checks that the spec lists as required pass:
- Dates stay dates, the percentage keeps full precision, blank cells stay blank, and leading zeros in original IDs restore exactly.
- A corrupted .xlsx (truncated bytes) gives a clear error, not a crash.

The other XLSX rules from the spec also have their own checks, and they pass:
- the sheet picker, including hidden sheets
- rejecting .xlsm and other macro files
- formulas without a saved result, or with an error
- the new workbook with one sheet called "Data"
- no formulas, comments, hyperlinks, named ranges, or properties in the output
- masked cells written as text
- restored labels written as text

**Proof that the checks catch mistakes:** I broke rules on purpose, one at a time. Each time, the self-test failed and named the problem. The rules I broke:
- writing kept cells as text
- writing a cell starting with "=" as a formula
- missing a formula that has no saved result
- reading the stored value instead of the text Excel shows
- copying comments and hyperlinks into the output

## Files

Saved in the project as **step5/index.html, step5/app.js, step5/styles.css**, and **step5/spec.md**. Your current files were not changed. **All three code files changed.** xlsx.full.min.js (SheetJS 0.20.3) was used as attached and not changed.

**step5/spec.md** is your spec plus the four approved Step 5 decisions:
- the .csv/.xlsx-only rule
- the displayed-text rule
- the .xlsx sample in Build order step 5
- the Unmask .xlsx rule in Mode 2, step 2

Nothing else in the spec changed.

## What step 5 adds
- **.xlsx files in Mask and Unmask.** The tool reads each cell as Excel shows it. An ID stored as 123 with the format 00000 becomes "00123" everywhere: in the preview, the key, the leak check, and the restored file.
- **Sheet choice.** A workbook with several sheets gets a "Sheet to mask" list (and "Sheet to unmask" in Unmask). Hidden sheets are marked "(hidden)". The page says that the other sheets are not included. For a one-sheet file, the sheet name sits under "More options".
- **Output.** The masked file is `<label>_MASKED.xlsx` and the restored file is `<label>_RESTORED.xlsx`. Each one is a new workbook with one sheet called "Data".
  - A cell the tool didn't change keeps its value, type, and number format.
  - Masked and restored values are plain text cells.
  - Only value, type, and format are ever copied, so comments, links, formulas, and styles can't come along.
- **Formulas.** The tool uses each formula's saved result. A formula with no saved result, or with an error, is listed in a red box in step 2 (for example "Cell D3 (column "Average"): shows an error (#DIV/0!)"). Downloads stay off until those columns are removed or the file is saved again. In Unmask, such a sheet stops at loading, with the list of cells.
- **File types.**
  - Only .xlsx and .csv are accepted. .xls, .xlsb, .ods, and .numbers get the approved message.
  - .xlsm and other macro files are rejected, even if renamed to .xlsx (the tool looks inside the file).
  - Old or password-protected files, and damaged or half-downloaded files, each get their own plain message.
- **Sample data is now an .xlsx file.** It has:
  - IDs stored as numbers that display with leading zeros
  - real dates
  - a percentage stored as 0.8765432 that shows as 87.7%
  - a formula with a saved result
  - a cell comment

  The comment mentions a made-up name, so the test can check that comments never reach the output.
- **Help text.** "What reversible means" now says that the apostrophe protection applies to .csv, and that .xlsx files use plain text cells. It also explains the "00123" example.

## Changes to existing checks (none deleted or weakened)
- **The sample checks now read the .xlsx sample** through the real Excel reader instead of a CSV version. Every value they look at reads the same as before, except Percent Correct, which now shows as a percentage.
- **"Leak check on the sample..."** used to search the downloaded file's text for the fixed values. An .xlsx file is compressed, so that search would always pass. It now opens the file and checks every cell, which is stricter.

## Step 5 choices waiting for your approval
The spec didn't settle these. In each case I chose the safer reading. Tell me if you want any of them changed. Proposed spec text is in italics.

1. **Long numbers shown as 1.23457E+11 stop masking.** Excel shows a 12-digit number in "General" format this way, and the displayed-text rule would then give two different IDs the same label. So if a column you chose to mask has such a number, masking stops. The message lists the cells and says how to fix them (format the column as Text or as a whole number, or keep or remove the column). This follows the spec's "fail safely" principle, but it is a new stop. *Under XLSX, add: "If a column to be masked holds a number that Excel shows in scientific notation (such as 1.23457E+11), stop masking and list those cells, because different values could look the same."*
2. **Where formula problems block.** In Mask, the problem list shows in step 2. Masking can still run, so you can see the review, but both downloads stay off. Unmask has no "remove column" choice, so it stops at loading. *Add to "Formulas in the input": "In Unmask, a sheet with such cells is not loaded; the message lists the cells."*
3. **An error value typed directly** (like #N/A with no formula) is treated the same as a formula's error result. *Change "or the result is an error type" to "or the cell holds an error value (from a formula or typed in)".*
4. **A text formula whose saved result is empty** can't be told apart from one with no saved result, because the file looks the same. It is treated as blank, which is what Excel shows. Formulas that give numbers are checked fully. *Add to the README's Known limitations: "A text formula with an empty saved result is treated as a blank cell."*
5. **Workbooks that use the 1904 date system** (some older Mac files) have their dates moved, so they show the same dates in the new workbook. *Under XLSX, add: "Dates from a workbook that uses the 1904 date system are converted so they show the same dates."*
6. **File information in the output.** No properties are set: author, title, and dates are empty. The library still writes one small information file, which names "SheetJS" as the creating program and lists the sheet name "Data". *Under XLSX, add: "The only file information is what the library writes automatically (the program name and the sheet name)."*
7. **Smaller choices.**
   - Files ending in .tsv, .txt, or .xltx also get the "save it as .xlsx or .csv" message.
   - Any other file type gets "This tool reads .xlsx and .csv files. The file you chose isn't one of these."
   - The sheet picker starts on the first visible sheet.

## The five open step 3 questions (still not in spec.md)
The code already follows the proposed reading for all five, and I recommend approving all five as written in `claude/overnight-report.md`:
1. **Two "not encrypted" warnings.** Show only the longer one beside the key button, because it already says everything the shorter one says.
2. **Which unlock failures get the "couldn't be unlocked" message.** "Not supported" means passphrase protection is unavailable; every other failure gets the combined message. This matches the spec's non-negotiable rules.
3. **Extra fields in a key file.** They are rejected as damaged. The tool never writes extra fields, and being strict is safer.
4. **Strict base64.** Odd but technically decodable base64 is rejected. The tool never writes it, and accepting it would let two different texts mean the same bytes.
5. **"Page is in a secure context" check.** It fails, rather than being skipped, on a page without encryption. That is the honest answer, since the page isn't fully working.

## Extra checks outside the self-test
- **Clicked through like a person**, with real downloads:
  - I loaded the sample, fixed the 3 blockers with "Mask it everywhere", ticked the box, and downloaded the masked .xlsx and the key.
  - In Unmask, I chose both files, applied, and downloaded the restored .xlsx.
  - The page made no network requests, and storage was empty afterwards.
- **A separate program (Python's openpyxl) read both files.** Each had one sheet, "Data". It found 0 formulas, 0 comments, 0 links, and 0 named ranges. Dates were real dates, 0.8765432 kept its 0.0% format, and "004512" came back as text.
- **50,000-row .xlsx (8 MB, 10 columns, long comments):** reading took 1.8 s, masking 5.5 s, and writing 1.3 s on the test machine.
  - The page paused for up to 1.6 s while the library read or wrote the workbook. The library does that in one step, which the tool can't split. A background helper could, but browsers block one on a page opened from a local folder. "Reading file..." shows before the pause.
  - On a Chromebook the pause may be a few seconds. The step 7 performance check will need to decide whether that's acceptable for .xlsx.

## Your Chrome checklist
Open **step5/index.html** with xlsx.full.min.js in the same folder.
1. **Self-test.** *Working:* "All 67 checks passed", and the planted-data line says "60 of 60 ... 0 false alarms".
2. **Load sample data.** *Working:*
   - The file box says "Sheet: Roster".
   - Under "More options" it says the file has only one sheet.
   - Student ID shows 004512, Birthdate shows 2015-01-01, and Percent Correct shows values like 60%.
3. **Mask the sample.** Fix the 3 blockers with "Mask it everywhere", tick "I have reviewed", and download. *Working:* the file is named `masked-<date>_MASKED.xlsx`. Opened in Excel or Google Sheets:
   - There is one sheet, "Data", and no title row.
   - Birthdates are real dates.
   - Row 6 of Percent Correct shows 87.7%, and clicking it shows 0.8765432.
   - Reading Points in row 2 is 850, with no formula.
   - There is no comment marker.
4. **Unmask it.** Download the key, go to Unmask, and choose the key and then the masked .xlsx. Click **Apply checked**, then download. *Working:*
   - The summary says Excel cells are written as plain text.
   - The file is `_RESTORED.xlsx`, and the names are back.
   - Student IDs read 004512. Excel may show a small green triangle ("number stored as text"); that is expected.
5. **Several sheets.** In Excel or Sheets, make a made-up workbook with 3 sheets and hide one. Choose it. *Working:* a "Sheet to mask" list appears with the hidden one marked "(hidden)", and picking a sheet loads it.
6. **Formula problem.** In a made-up sheet, type `=1/0` in a column, save as .xlsx, and choose it. *Working:* a red box in step 2 names the cell and "#DIV/0!", and downloads stay off. Set that column to "Remove column entirely", and the box goes away.
7. **Wrong files.** Try a file named .xlsm or .xls, and a text file renamed to .xlsx. *Working:* each one gets a plain message, and nothing crashes.

## Things I wasn't sure about
- **Restored IDs are text.** The spec says restored values are text cells, so Excel may mark them "number stored as text". That matches the spec and keeps leading zeros.
- **A kept cell is copied with its original value only when its text didn't change.** If "Mask it everywhere" changes part of a kept number cell, the whole cell becomes text. That is correct, because it now holds a label.
- **The header row keeps its types too.** For example, a year typed as a number in a header stays a number.
- **How I got your files onto the test machine.** I used the project copies. app.js came over as an exact file. I rewrote index.html and styles.css from their text, and they passed 57 of 57 before any change.
