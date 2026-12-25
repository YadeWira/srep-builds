# Changelog

## 4.04 — 2026-12-25

Same archive format, and the same bytes as 4.03. Errors only:

- **A read error is not the end of the input.** When the disk or the network failed half way
  through the input, srep took it for the end: it wrote a good archive of the first part and
  ended with exit 0. With `-delete` it then removed the input. This is as old as SREP itself,
  in every method, from a file or from stdin. It is exit 3 now, with no archive left behind.
  Decompression noticed
  already (exit 4); it now says that the file cannot be read (exit 3).
- **`-index=` on a disk that fills up at the last write** is exit 3. It was exit 0, and
  `-delete` removed the input.
- **Ctrl-C** no longer closes files that other threads are using, which crashed now and then,
  and a second Ctrl-C or SIGTERM no longer leaves the output half written.
- **Not enough memory** in the program is exit 5 without leftovers, not a crash that left the
  output ("terminate called after throwing std::bad_alloc").
- A full disk under `-vmfile=` or `-temp=` says so, instead of failing later on a checksum.
- **`-delete` with `-i` or `--verify`** no longer removes the archive: they write no output.
- **A write that fails once while unpacking** (blocks whose size is not a multiple of 4096) was
  exit 0 with a damaged output, and `-delete` removed the archive. It is exit 3.
- `-i -temp=` on an index-LZ archive crashed after printing its information; so did decoding one
  from stdin, instead of saying that it needs a file.
- After an error srep removes only regular files: run by root, it could remove `/dev/null`.
- `-i` and `-d` no longer read past the match list of some damaged index-LZ archives.

## 4.03 — 2026-12-24

Same archive format, and the same bytes as 4.02 with any number of threads.

- **`-m3`, `-m4` and `-m5` use several threads** (with `f`, `o` or none; all the cores by
  default, up to 16; `-t<N>` sets how many). Threads hash each block ahead and leave the
  main thread only the positions that can match; it takes every decision in the order it
  always did, so the archive does not change. How much faster depends on the data: from
  nothing on a short file with the default `-l` to 1.7 times (8 threads) and 2.6 times (16) with `-l64`. It takes
  more memory: about 150-300 MB with the default 8 MB blocks.
- With few threads the filter costs more than it saves, so `-m3` uses it from `-t4`, and `-m4`
  and `-m5` from `-t8` (`-t5` when the hash chunk, `-c`, is below 256: by default `-l` below 256 in `-m4`
  and below 512 in `-m5`). Below that, the search is 4.02's, and
  so it is for what the threads cannot do: blocks above 64 MB
  (16 MB in the 32-bit builds), `-a0`, `-c` below 8, `-a` above an eighth of `-c`, or not enough memory.
- **A crash fixed**, older than these builds: with a small `-l` and data that repeats one
  place very many times, the second pass wrote past the end of a buffer ("double free",
  crash): `-m3` to `-m5`, with `f` or no suffix; `o` has no second pass. The archives that
  crashed it with `f` may need srep 4.03 to decode; the ones without suffix do not.
- **The library** frees everything a failed compression took, and removes the output and
  temporary files when it runs out of memory.
- Damaged index-LZ footers are an error (exit 4); `-i` crashed on some.
- **Known, older than 4.03**: with `-index=`, a disk that fills up on the very last write of
  the index is not noticed (exit 0), so do not combine it with `-delete`. Ctrl-C while
  compressing can end in a crash instead of exit 3, more often than in 4.02 with a very small `-b`.
- `-m0`, `-m1`, `-m2` are as fast as before, and so is decompression.

## 4.02 — 2026-12-10

Same archive format and bytes as 4.01. One fix, Windows only:

- **File names in any script.** srep read its command line in the ANSI code page and
  opened files with `fopen`, so on a Western Windows a name in Japanese, Cyrillic, Greek or
  with an emoji (`D:\juegos\日本\x.bin`) could not be opened ("Can't open ..."). The
  program now reads its command line in Unicode, and every name it opens, removes, compares
  or checks (input, output, `-temp=`, `-index=`, `-vmfile=`, `-delete`) goes through the
  Unicode API. Checked on Windows 10, 7 (x64 and x86) and XP (x86).
- **The library** takes names in UTF-8. A name that is not valid UTF-8 is read in the ANSI
  code page, as before, so callers of 4.01 (ytool 0.9.9n) keep working.

## 4.01 — 2026-12-04

Same archive format and bytes as 4.00. One fix:

- **A block above 8 MB did not decode through a pipe.** The archive does not record
  `-b`; 3.98 read the first block's size from a file before decoding, but through a pipe
  srep still stopped with "decode with that -b". ytool decodes srep through a pipe, so
  `-srep:...:b16mb` (or `-dd5 -spb16mb`) made a `.ytp` that did not decode. The buffers
  now grow to the block's size (up to 1 GB, as from a file) when a larger block comes.
  The library too.

## 4.00 — 2026-12-04

Same archive format, and the same bytes as 3.99. The command line no longer takes a
wrong option silently:

- **`-m6` .. `-m9` were read as a size.** srep has the methods `-m0` .. `-m5`; anything
  else after `-m` fell to `-m<BYTES>`, so `-m9` (or OSREP's `-m6`) compressed with the
  default method and "keep no match longer than 9 bytes", exit 0. A single digit, with
  or without `f`/`o`, is a method now, and one that does not exist is an error (exit 2).
- **`-hash=foo`** says which hashes there are, not just "Invalid option".
- **Long options take two dashes too**: `--temp=`, `--index=`, `--hash=`, `--hash-`,
  `--vmfile=`, `--vmblock=`, `--mem`, `--delete`, `--mmap`, `--slp`, as OSREP spells
  `--temp=`. The one-dash spelling stays.
- **`-s1.5gb` was a progress interval** (1.5 s), with the input size left at 25 GB.
  Only digits and a dot are an interval now; `-s1.5gb` is an error.

## 3.99 — 2026-12-02

Same archive format. One fix:

- **A closed stderr corrupted the archive** (Linux, macOS). FreeArc runs a
  `<stdin> <stdout>` compressor with stderr closed (ytool issue #1). The next file srep
  opened, `srep-data.tmp` (the copy of stdin), took descriptor 2, and every progress line
  went into the data: srep exited 0 and the archive failed its checksums on decode. srep
  now opens the null device on a closed stdin, stdout or stderr before anything else.
  Windows was not affected (its C runtime does not reuse those descriptors; checked
  under FreeArc 0.67). libsrep is unchanged: it writes to the handles it is given.

## 3.98 — 2026-11-27

Same archive format. A bug-fix release: the encoder was fuzzed (random options
on odd inputs, under ASan/UBSan) and the library was called many times in one
process. What they found:

- **Archives srep wrote and could not decode** ("broken compressed data",
  "checksum ... is not the same"), every one an upstream bug:
  `-m3` with `-c` smaller than `-l` (`-m3 -l256 -c16`); `-l` that is not a power of 2
  with `-m3`/`-m4` (upstream printed "compressed file may be corrupt" and wrote it);
  `-m1`/`-m2` with `-l` above 512 together with `-c` (`-m1f -l1000 -c256`); `-m3` with a
  block size that is not a multiple of the chunk (`-b100000b`). Now L is a power of 2,
  the rounded format is used only when it can hold the matches, CDC stores lengths
  against its own minimum, and `-m3` blocks hold whole chunks.
- **`-index=F` never worked** with the default index-LZ methods (decode looked for the
  match list in the archive), and since 3.96 not with `f`/`o` either; a failed decode
  deleted the index file. All fixed, files and pipes.
- **Crashes and undefined behaviour on odd options**: `-m5` with `-l` below 16 (division
  by zero), `-l1`..`-l15` (match list overrun), `-aX/Y` with Y not a power of 2, above 64
  or above L (garbage, a 16 EB allocation, a read before the buffer), `-b` without a unit
  past 4 GB (wrapped). And four UBSan reports: `lb(0)`, a 32-bit shift by 32 in the
  slice hash (it also rejected real matches), unaligned loads in VMAC and SipHash.
- **Blocks above 8 MB**: the archive does not record `-b`, so anything made with
  `-b16mb` failed to decode without the same `-b`. Decode now reads the block size from
  the file; through a pipe the error says which `-b` to give.
- **libsrep, many calls in one process**: each call kept its buffers (RSS grew 120 MB per
  round of 11 methods; 2.4 GB in 20 rounds) and a descriptor on the input. Now a call
  frees everything it allocated, also when it fails: 50 rounds, RSS flat, no descriptor
  left, LSan clean (`tests/lib_loop.c`).
- Archives with the options that worked before are byte-identical to 3.97.
- `build/encfuzz.py`: the encoder fuzzer; 5,500 cases after the fixes, nothing found.
  `build/fuzz.py` gives each case its own folder (cases running at once shared one
  and saw each other's temporary files as leftovers).
  `tests/run.sh`: 330 checks.

## 3.97 — 2026-11-26

Same archive format. New: **libsrep**, srep as a library.

- `srep_run(argc, argv, in, out, err)` runs srep's own command line inside the
  calling process (`build/lib/srep_lib.h`): the same options, archives and exit
  codes, `-` meaning the handles given. Errors return their exit code instead of
  ending the caller; the output and temporary files are removed as the program
  does. Builds: `libsrep.so` (Linux x86-64, x86, arm64), `srep.dll` (Windows x64),
  `srep-x86.dll` (Windows x86), `libsrep.dylib` (macOS).
- ytool 0.9.9c uses it instead of starting srep when it finds it next to itself.
- The library writes the program's bytes (same seed), and the tests check it
  (`tests/lib_test.c`): files and pipes, a damaged archive returning 4, a seeded
  run after an unseeded one, two threads at once.
- Patch 28 makes the difference, all under `SREP_LIB`; the program is unchanged.

## 3.96 — 2026-11-26

Same archive format as 3.93a, 3.94 and 3.95.

- A failed run leaves nothing behind: the output, the `-temp=` copy, the index and
  the `-vmfile=` spill are removed on every error, Ctrl+C and SIGTERM (most
  errors exited before the cleanup and left them).
- Damaged archives always fail, found by fuzzing the decoder (100,000 mutated
  archives under ASan/UBSan, `build/fuzz.py`): a crash on a 0-length match, a
  division by zero on a v1 header, a damaged block header decoding to a short or
  empty file with exit 0, and a damaged hash number turning the checksums off with
  exit 0. After the fixes, 100,000 cases: no crash, hang or silent pass.
- `--verify`: decodes and checks every checksum, writing nothing.
- `--seed=HEX`: `SREP_SEED_HEX` on the command line. A seed shorter than the hash's
  key is an error (it was ignored); a longer one gives its first bytes, so 64 digits
  seed every hash.
- The same file under another name (`./a`, a hard link, other case on Windows) is
  refused as the output instead of being truncated; an input that changes while it
  is being compressed is an error.
- A closed pipe is exit 3 with a message (it was SIGPIPE); a failed final flush is an
  error; default temporary files carry the process ID, so two runs in one folder no
  longer share them.
- `tests/run.sh`: 288 checks, including a short fuzz pass.

## 3.95 — 2026-11-26

Same archive format as 3.93a and 3.94.

- New builds: Linux arm64 (static), macOS arm64, and Windows x86 now runs on
  Windows XP. CI builds and tests Linux x86-64/x86/arm64 and macOS arm64
  natively, and the Windows builds under wine.
- arm64: `-hash=vmac` archives did not cross between arm64 and x86 (VMAC took
  arm64 for big-endian); the CRC32-C chunking step uses arm64's instruction.
  Linux arm64 and x86-64 now write the same bytes.
- Windows x86 did not start on XP (Vista-only imports from GCC 14's libgcc):
  built with mingw's posix variant now.
- Command line: `-h`/`--help`/`-?`, `--version`/`-V`, `--decompress`, `--info`,
  a grouped help with examples and exit codes, a hint after an invalid option,
  and compressing a srep archive again needs `--recompress`.
- `tests/run.sh`: 250 checks, including arm64 under qemu and the XP import table.

## 3.94 — 2026-11-26

SREP 3.93a beta with fixes; the archive format is unchanged (3.93a and 3.94 decode each
other's archives, and with the same seed the 64-bit builds write the same bytes).

- Future-LZ/Index-LZ (`-m3f`..`-m5f`, `-m3`..`-m5`): a block could be written with
  another block's checksum, giving an archive that does not decompress, with exit 0.
- `-hash=sha1` archives from Linux i686 builds failed their own checksum.
- Linux i686 builds did not compile.
- `-vmfile=` and `-vmblock=` were rejected; `-hash=` with no name disabled checksums;
  `-s1e6` was read as a progress interval; a decode spill that cannot progress is an
  error instead of a hang.
- Version string: `SREP 3.94 (3.93a + ytool fixes)`.
- Builds: Linux x86-64, Linux i686 (new), Windows x64, Windows x86.
- `tests/run.sh`: 224 checks.

Details: `TOOL-FIXES.md`, `OMEGA-IMPROVEMENTS.md`.
