# Build step 6 report: key reuse, label-like check, View key, AI instructions, drop-both-files

**Date:** Tuesday, December 15, 2026

## Result: step 6 is complete

- **Before:** your current files pass **67 of 67**, so step 5 was complete.
- **After:** the step 6 build passes **73 of 73**, with nothing skipped, in two separate runs (about 12 seconds each). The test ran in headless Chrome, with the page opened as a local file and its security policy on.
- **Planted-data check:** it still reads "60 of 60 planted items found as expected in 4 sets; 0 false alarms in 6 clean sets."

All the checks marked (step 6) in the spec pass:
- **Both key formats, View key and reuse.** View key shows the same 119 entries for both formats. Reusing either format keeps every existing label and numbers new values on from the highest one.
- **Defaults and fields, View key part.** An unencrypted key loads in View key without asking for a passphrase.
- **Reuse modes:**
  - A reused encrypted key starts checked and saves encrypted, with a new salt and IV, the same "created" time, and the same passphrase.
  - Unchecking shows the downgrade warning, and only then does the key save unencrypted.
  - A reused unencrypted key starts unchecked.

The other step 6 features have their own new checks, and they pass:
- the label-like text check
- the View key tab (search, no export, cleared when you leave)
- Copy AI instructions (exact spec text)
- drop-both-files unmasking

**Proof that the checks catch mistakes.** I broke 15 rules on purpose, one at a time. Each time the self-test failed and named the problem. The rules I broke:
- no continued numbering
- reuse ignoring the old labels
- a reused encrypted key starting unchecked
- no downgrade warning
- "created" not kept
- the tool unchecking protection on its own
- View key not cleared when you leave the tab
- search not ignoring accents
- the label-like check missing, or caring about capitals
- the AI instructions changed by one word
- dropped keys detected by name only
- reused email labels reported as leaks
- the damaged-key message without its reason
- a reused encrypted key asking for a new passphrase

## Files

Saved in the project as **step6/index.html, step6/app.js, step6/styles.css**, and **step6/spec.md**. Your current files were not changed. **All three code files changed.** xlsx.full.min.js (SheetJS 0.20.3) was used as attached and not changed.

**step6/spec.md** is your spec plus the decisions you approved:
- **Step 3 questions 1 to 5:**
  - only the longer "not encrypted" warning
  - "not supported" means protection is unavailable
  - extra fields rejected as damaged
  - strict base64 padding bits
  - the secure-context check fails rather than being skipped
- **Question 3 includes the reason you asked for.** The message names the extra field and says that a key saved by this tool contains only the parts its format needs, so an extra part means the file was edited or made by another program, and the tool can't tell what it was meant to do. The code now shows that reason, and the self-test checks for it.
- **Step 5 choices 1 to 7:**
  - scientific-notation numbers stop masking
  - Unmask doesn't load a sheet with formula problems
  - typed-in error values count as errors
  - the README limitation about empty text formulas
  - 1904 dates
  - the file information in the output
  - the .tsv/.txt/.xltx message, the "other file type" message, and the sheet list starting on the first visible sheet

Nothing else in the spec changed.

## What step 6 adds
- **Reuse an existing key** (Mask step 2, under "More options"):
  - Choose a key. A protected key asks for its passphrase; an unencrypted one doesn't.
  - The page shows what's in the key and where new numbers will start (for example "new ones start at First-30").
  - Values already in the key keep their labels. New values get new numbers, still in shuffled order.
  - The key you download contains the old entries unchanged plus the new ones.
  - "Stop reusing this key" goes back to a new key.
- **Protection with a reused key** (step 4):
  - An encrypted key starts checked, with no passphrase boxes and a note that the same passphrase is used.
  - Unchecking shows the spec's downgrade warning next to the download button.
  - An unencrypted key starts unchecked.
- **Label-like text check.** Before masking, every cell that would go into the masked file is checked for text like Last-3, last-3, ID-77, or Email-2. If any is found, masking stops. A red box in step 2 lists each place (row, column, and the text with the match highlighted) and how to fix it.
- **View key tab:**
  - Choose a key, and type the passphrase if it has one.
  - A table shows type, label, original, and other spellings, with a search box. The search ignores capitals and accents, so "jose" finds José.
  - There is no download, export, or copy button.
  - Leaving the tab clears the table, the key, and any typed passphrase.
- **AI instructions** (Mask step 4). The exact spec text is shown on the page with a "Copy AI instructions" button.
- **Dropping files in Unmask:**
  - Drop the key and the file anywhere on the Unmask tab, together or one at a time. A "Choose the key and the file together" button does the same for keyboard users.
  - The tool looks inside each file to tell which one is the key.
  - An encrypted key asks for its passphrase while the file waits.
  - Two keys, two files, more than two files, or a wrong file type each get a clear message.
- **Leak check fix for reuse.** A reused key's email labels count as labels, not leaks, even if they use a different domain than the current one. Without this, reusing a key after changing the email domain would have blocked downloads.

## Changes to existing checks (none deleted or weakened)
- **"Defaults and fields"** now also loads the unencrypted key in View key, as the spec asks for step 6.
- **"Invalid keys in either format"** now also checks that the extra-field message gives its reason.
- The self-test note now says that running it clears the View key tab too.

## Step 6 choices waiting for your approval
The spec didn't settle these. In each case I chose the safer reading. Proposed spec text is in italics.

1. **Where the label-like check looks.** It checks the header row and every data row in columns that are not removed. It skips rows above the header and removed columns, since they never reach the masked file; setting a column to "Remove" fixes the problem. *Under "Placeholder labels", change "scan the entire input" to: "scan every cell that will be in the masked file (the header row and the data rows, in columns that are not removed)".*
2. **Spellings with a reused key.**
   - A reused entry's label and original never change, so earlier masked files still unmask the same way.
   - A new spelling of an existing value (like "JOE " for Joe) joins that entry as an extra spelling.
   - The Merged spellings table shows reused entries this file uses, marked "from your reused key".
   - Un-merging one gives the other spellings new labels, and the key's original keeps its label.
   - Spellings the old key already keeps apart stay apart and can't be merged.

   *Under "Merged spellings", add: "For a reused key, existing entries keep their label and original. Un-merging gives the other spellings new labels. Spellings the reused key already lists separately stay separate."*
3. **Project label.** When you reuse a key and the label box still shows the default, it takes the old key's project label. A label you typed yourself is kept. *Add under "Reuse an existing key": "If the project label is still the default, use the reused key's project label."*
4. **Masking waits for the passphrase.** If you chose a protected key to reuse but haven't unlocked it, "Mask the file" stops with a message. Otherwise it would make all-new labels while you think the key is being reused. *Add: "Masking stops until a chosen key is unlocked or no longer reused."*
5. **Protection becomes unavailable while reusing an encrypted key.** This happens only if the browser refuses encryption after unlocking. The box stays checked and the key download turns off, because the tool must never remove encryption on its own. *Add to "When passphrase protection is unavailable": "If a reused encrypted key is loaded, the box stays checked and the key can't be downloaded."*
6. **How a dropped key is detected.** A file whose contents are JSON with this tool's format name is a key, whatever it's named. A file named .json is always treated as a key, so a damaged key gets the key's own error message. At most two files can be dropped at once. Outside the Unmask tab, dropped files are ignored, so a key can't accidentally open in the browser. *Under Mode 2, step 1, add: "A file is the key if its contents are a key file (JSON with this tool's format name), whatever its name."*
7. **View key details.**
   - A fourth column shows "Other spellings seen".
   - Search also ignores accents.
   - Big keys show 200 rows at a time, with "Show more".
   - There's a Start over button.
   - If you leave the tab while a key is unlocking, the result is thrown away.

   *Under Mode 3, add: "Search ignores capitalization and accents."*
8. **A hand-edited key with two entries for the same value written with different spaces** (like "Joe" and "Joe ") can't be reused, with a plain message. The tool never writes such keys. *Add to reuse: "A key whose entries can't be matched to one value each is not reused."*

## Things I wasn't sure about
- **The AI instructions always say "Email-1@masked.example"**, as the spec text does, even if you changed the email domain. The spec says to copy "this text", so I kept it exact. Tell me if you want the example to follow your domain.
- **New email labels use the current domain field**, even when the reused key's emails use another one. Numbers never clash, and both kinds unmask.
- **The passphrase you typed to unlock a reused key stays in memory** while you work, because the spec says to save the new key with it. Start over, "Stop reusing this key", and closing the page forget it.
- **How I got your files onto the test machine.** app.js came over as an exact file. I rewrote index.html, styles.css, and spec.md from their text, and the "before" run passed 67 of 67.

## Extra checks outside the self-test
- **Clicked through like a person** in headless Chrome at 1366x768, with real file choosers and downloads:
  - I masked the sample, copied the AI instructions, and downloaded the masked .xlsx and a protected key.
  - I reused that key on a new masking: it asked for the passphrase, then the box started checked.
  - I opened the key in View key, searched, and left and came back: the table was gone.
  - In Unmask, I chose both files at once and unlocked the key.
  - No errors, no network requests, and storage was empty afterwards.
- **Layout.** Screenshots at 1366x768 and phone width look right.
- **Code checks.** No inline scripts, styles, or handlers. Every element the code uses exists. No innerHTML, storage, network, or Math.random.

## Your Chrome checklist
Open **step6/index.html** with xlsx.full.min.js in the same folder.
1. **Self-test.** *Working:* "All 73 checks passed", with the line "60 of 60 ... 0 false alarms".
2. **AI instructions.** Load sample data, mask it, remove "Parent Contact", and tick "I have reviewed". In step 4, click **Copy AI instructions** and paste into Notepad. *Working:* the exact text from the spec, and "Copied." appears.
3. **Download a protected key.** Download the masked file, then tick the protect box and download the key with a passphrase.
4. **Reuse.**
   - Click **Start over**, then **Load sample data**.
   - Under step 2's "More options", choose that key in "Reuse an existing key" and type the passphrase.
   - *Working:* "Reusing key" details with "new ones start at First-…", and the project label changes to the old one.
   - Mask it. *Working:* in step 4 the box is **checked**, there are **no passphrase boxes**, and the summary says "Reused key… New labels added: 0".
   - Uncheck it. *Working:* a yellow warning "This key was protected with a passphrase…" appears next to the button.
5. **Label-like text.** Make a made-up CSV with a cell "see Last-3 later", choose it, and mask. *Working:* masking stops, and a red box in step 2 names the row and column with "Last-3" highlighted.
6. **View key.**
   - Open the **View key** tab and choose your protected key. *Working:* it asks for the passphrase, then shows the table.
   - Type "jose" in Search. *Working:* José's rows show.
   - Click **Mask**, then **View key** again. *Working:* the table is gone, and you must choose the key again.
   - There is no download button anywhere on the tab.
7. **Drop both files.** Open **Unmask** and drag the masked file and the key together onto the page. *Working:* "Key: … File to unmask: …" appears. It asks for the passphrase; after you type it, step 3 shows the labels.
   - Then click **Start over** and drop them one at a time. *Working:* the same result.
8. **Wrong drops.** Drop two key files. *Working:* "Both files look like key files…". Drop a file outside the Unmask tab. *Working:* nothing happens, and the file doesn't open in the browser.

## Next step
Step 7: sample data completion, the full self-test list, the performance test, README, and polish.
