# WebGuard Advanced 5.9.1

## URLhaus key from a file
- URLhaus needs a free abuse.ch Auth-Key. WebGuard now reads it from the URLHAUS_AUTH_KEY environment variable, or else from the first non-comment line of `urlhaus_key.txt` in the project folder. Paste your key there and restart.
- The key is checked before use (letters, digits, - and _ only, 8 to 128 characters), because it is placed in the feed address.
- The panel message now says what to do. Keep `urlhaus_key.txt` private: do not share it in a zip or screenshot.
- START_WEBGUARD.bat and VERSION show the current version.
