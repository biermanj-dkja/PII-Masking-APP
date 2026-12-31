# Fix after step 10: labels keep their original

**Date:** Wednesday, December 30, 2026

## Status: COMPLETE
All **84 of 84** checks pass in Chrome 159 on Linux, run from the unzipped release. Still to do, by the owner: README section 5 on a Chromebook, Chrome on Windows, and Edge; fill in the name in LICENSE.

**Project files:** the new app.js, spec.md, and README.md were sent to the owner in chat to replace the main copies (README is `step10/README.md`). If the main app.js has no check named "Labels keep their original (step 8)", it has not been replaced yet.

## Problems fixed (app.js)
1. **Spelling could change.** After masking a file again, a label could stand for another spelling (`First-1` Joe, then joe). An older masked file with the newer key restored the wrong capitalization, with no warning. Found by an outside review.
2. **Label could move to another person.** Mask a file, choose a key to reuse, mask, stop reusing it, mask again: `First-1` could go from Zelda to Ben. Found while fixing 1.

## How
`labelMemory.originals` remembers what each label number stands for (in memory only, while the file is loaded). It replaces `merged`. A remembered number is used only if its label still stands for that value. A reused key's label takes priority. The key format did not change.

## Also changed
- Merged spellings lists a spelling that is no longer masked as "from an earlier masking".
- spec.md: approved wording on originals, the new check, and the two license files in the release list.
- README: "If you mask the same file again", seven release files, check count 84.
- index.html and styles.css did not change.

## Known and documented
A newer key can leave out labels that are no longer used. Unmask lists them as "Not in your key".

## Tested
- New self-test "Labels keep their original (step 8)". It fails on the old code and on 5 deliberate breaks.
- Separate script: real downloads through the page, keys read outside the tool (protected keys decrypted with Python).
