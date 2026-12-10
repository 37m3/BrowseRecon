fat_deleted_history.E01 - test fixture (no real data), made with ewfacquire (libewf) -f encase6 -c best.

Contents: a 16 MiB FAT16 file system with the folder
  Users/demo/AppData/Local/Google/Chrome/User Data/Default/
holding one deleted file, History (8,016 bytes: an SQLite header + random bytes).

  SHA-256 of the raw data in the E01:  141ccc2882126e1e2bb1260c4ee4df336d2b5450d51582d3c6d88d8e8d553f05
  SHA-256 of the deleted History file: b96fd8c4ef50831d0331c17a8d76d0d67d4ab79dc150564863ebf9178d58e2d2

Used to check that The Sleuth Kit build in use reads E01 images:
  browserecon disk --case <case> --image tests\fixtures\e01\fat_deleted_history.E01 --offset 0 --no-slack
should list 1 deleted Chrome entry and recover History with the hash above.
