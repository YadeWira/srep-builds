#!/bin/bash
# srep test suite. Every case is a round-trip that must give the input back byte
# for byte, plus the failures each patch in build/patch_srep.py exists for.
#
#   bash tests/run.sh [quick]
#
# Builds dist/ first if a binary is missing. Uses dist/srep64 always; dist/srep32
# and the Windows builds (through wine) when they are there. "quick" skips the
# slow parts (the race probe and the cross-word-size matrix).
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
DIST="$ROOT/dist"
QUICK="${1:-}"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
pass=0; fail=0
ok()  { pass=$((pass+1)); }
bad() { fail=$((fail+1)); echo "   FAIL: $*"; }

# SREP=<binary> tests that one as the main build (the CI runs each platform's
# native binary that way); otherwise dist/srep64, built if missing.
if [ -n "${SREP:-}" ]; then
  S64="$(cd "$(dirname "$SREP")" && pwd)/$(basename "$SREP")"   # the pipe cases cd elsewhere
else
  [ -x "$DIST/srep64" ] || bash build/build.sh linux >/dev/null || { echo "build failed"; exit 3; }
  S64="$DIST/srep64"
fi
S32=""; [ -x "$DIST/srep32" ] && S32="$DIST/srep32"
WINE=""; command -v wine >/dev/null && WINE=wine
export WINEDEBUG=-all

echo "== corpus"
python3 - "$W" <<'PY'
import os, random, sys
d = sys.argv[1]; random.seed(20261126)
w = lambda n, b: open(os.path.join(d, n), 'wb').write(b)
w('empty.bin', b'')
w('one.bin', b'x')
w('random1m.bin', random.randbytes(1 << 20))
w('zeros4m.bin', bytes(4 << 20))
pieces = [random.randbytes(random.randint(2000, 200000)) for _ in range(40)]
out = bytearray()
while len(out) < 12 << 20:
    out += random.choice(pieces)
    if random.random() < 0.3:
        out += random.randbytes(random.randint(100, 50000))
w('dups12m.bin', bytes(out))
unit = bytes((i * 31 + 7) & 0xFF for i in range(4096))
w('unit300k.bin', unit * 75)          # the input omega-srep caught the digest race on
a = random.randbytes(400000)
w('far.bin', a + random.randbytes(3000000) + a + random.randbytes(500000) + a)
PY
FILES="empty.bin one.bin random1m.bin zeros4m.bin dups12m.bin unit300k.bin far.bin"

rt() { # srep_enc srep_dec "options" file -> round-trip through files
  local e="$1" d="$2" o="$3" f="$W/$4"
  rm -f "$W/a.s" "$W/a.out"
  $e $o "$f" "$W/a.s" >/dev/null 2>&1 || { bad "$o $4: encode exit $?"; return; }
  $d -d "$W/a.s" "$W/a.out" >/dev/null 2>&1 || { bad "$o $4: decode exit $?"; return; }
  cmp -s "$f" "$W/a.out" && ok || bad "$o $4: decoded to different bytes"
}

echo "== methods x containers (files)"
for m in 0 1 2 3 4 5; do for c in "" f o; do for f in $FILES; do
  rt "$S64" "$S64" "-m$m$c" "$f"
done; done; done

echo "== pipes, as ytool runs it (-m<N>f - -, -d - -)"
for m in 1 2 3 4 5; do for f in $FILES; do
  ( cd "$W" && $S64 -m${m}f -temp="$W/t.tmp" - - < "$f" > p.s 2>/dev/null \
    && $S64 -d - - < p.s > p.out 2>/dev/null ) && cmp -s "$W/$f" "$W/p.out" && ok \
    || bad "pipe -m${m}f $f"
done; done
compgen -G "$W/srep-data*.tmp" >/dev/null && bad "pipe encode left srep-data*.tmp in the working directory"

# The cases above give srep a file as its stdin, that it can seek. A real pipe it can't.
for m in 0 1 2 3 4 5; do for t in 1 8; do for f in $FILES; do
  cat "$W/$f" | $S64 -m${m}f -t$t -temp="$W/t.tmp" - - 2>/dev/null | cat > "$W/p.s"
  cat "$W/p.s" | $S64 -d - - 2>/dev/null | cat > "$W/p.out"
  [ -s "$W/p.s" ] && cmp -s "$W/$f" "$W/p.out" && ok || bad "real pipe -m${m}f -t$t $f"
done; done; done

echo "== hashes"
for h in vmac md5 sha1 sha512 siphash; do rt "$S64" "$S64" "-m3f -hash=$h" dups12m.bin; done
rt "$S64" "$S64" "-m3f -hash-" dups12m.bin

echo "== small blocks and threads"
for o in "-m5f -b64k -t16" "-m3f -b1mb -t1" "-m3 -b256k" "-m1f -b512k -t8"; do
  rt "$S64" "$S64" "$o" dups12m.bin; rt "$S64" "$S64" "$o" unit300k.bin
done

echo "== reproducible with SREP_SEED_HEX"
SEED=e765312fbb692a185e92603b4a1cbd9de481629f894d2212c69a6c1e254df35f
for m in -m1f -m3f -m5f; do
  SREP_SEED_HEX=$SEED $S64 $m "$W/dups12m.bin" "$W/r1.s" >/dev/null 2>&1
  SREP_SEED_HEX=$SEED $S64 $m "$W/dups12m.bin" "$W/r2.s" >/dev/null 2>&1
  cmp -s "$W/r1.s" "$W/r2.s" && ok || bad "$m: same seed, different archives"
done

echo "== damaged archives fail (non-zero exit), never decode silently"
$S64 -m3f "$W/dups12m.bin" "$W/g.s" >/dev/null 2>&1
python3 - "$W" <<'PY'
import sys; d = sys.argv[1]
b = bytearray(open(d + '/g.s', 'rb').read())
f = bytearray(b); f[len(f) // 2] ^= 0x55; open(d + '/g_flip.s', 'wb').write(f)
open(d + '/g_cut.s', 'wb').write(b[:len(b) * 2 // 3])
PY
for g in g_flip g_cut; do
  $S64 -d "$W/$g.s" "$W/$g.out" >/dev/null 2>&1 && bad "$g: decode exit 0" || ok
  $S64 -d - - < "$W/$g.s" > /dev/null 2>&1 && bad "$g (pipe): decode exit 0" || ok
done

echo "== a failed run leaves nothing behind (patches 20, 21, 26)"
# decode errors went through exit() and left the output and -temp= behind
rm -f "$W/left.out" "$W/left.tmp"
$S64 -d "$W/g_flip.s" "$W/left.out" >/dev/null 2>&1
[ -e "$W/left.out" ] && bad "a failed decode left its output" || ok
$S64 -d -temp="$W/left.tmp" - "$W/left.out" < "$W/g_flip.s" >/dev/null 2>&1
[ -e "$W/left.out" ] || [ -e "$W/left.tmp" ] && bad "a failed pipe decode left output or -temp=" || ok
$S64 -d -vmfile="$W/left.vm" -vmblock=1mb -mem1mb "$W/g_flip.s" "$W/left.out" >/dev/null 2>&1
[ -e "$W/left.vm" ] && bad "a failed decode left its -vmfile=" || ok
# SIGTERM in the middle of a decode
for i in 1 2 3 4 5 6 7 8; do cat "$W/dups12m.bin"; done > "$W/big96.bin"
$S64 -m3f "$W/big96.bin" "$W/big96.s" >/dev/null 2>&1
$S64 -d -temp="$W/kill.tmp" - "$W/kill.out" < "$W/big96.s" >/dev/null 2>&1 & kp=$!
for i in $(seq 50); do [ -e "$W/kill.tmp" ] && break; sleep 0.02; done
kill -TERM $kp 2>/dev/null; wait $kp 2>/dev/null
[ -e "$W/kill.out" ] || [ -e "$W/kill.tmp" ] && bad "SIGTERM left the output or -temp=" || ok
# a reader that goes away: exit 3 with a message, not SIGPIPE
$S64 -m3f "$W/big96.bin" - 2>/dev/null | head -c 100 >/dev/null; rc=${PIPESTATUS[0]}
[ "$rc" = 3 ] && ok || bad "closed pipe: exit $rc, wanted 3"
# default temporary names carry the process id: two pipe encodes at once in one folder
( cd "$W" && $S64 -m5f - - < big96.bin > c1.s 2>/dev/null & cd "$W" && $S64 -m5f - - < dups12m.bin > c2.s 2>/dev/null; wait )
( cd "$W" && $S64 -d - - < c1.s > c1.out 2>/dev/null && $S64 -d - - < c2.s > c2.out 2>/dev/null ) \
  && cmp -s "$W/big96.bin" "$W/c1.out" && cmp -s "$W/dups12m.bin" "$W/c2.out" && ok || bad "two pipe encodes in one folder"

echo "== --verify, --seed= (patches 22, 23)"
for m in -m1f -m3 -m3f -m4f -m5 -m5f -m3o; do
  $S64 $m "$W/dups12m.bin" "$W/vf.s" >/dev/null 2>&1
  $S64 --verify "$W/vf.s" >/dev/null 2>&1 && ok || bad "--verify $m: exit $?"
done
$S64 --verify "$W/g_flip.s" >/dev/null 2>&1 && bad "--verify accepted a damaged archive" || ok
$S64 --verify "$W/g_cut.s" >/dev/null 2>&1 && bad "--verify accepted a cut archive" || ok
$S64 --verify "$W/g.s" "$W/x.out" >/dev/null 2>&1 && bad "--verify with an output name accepted" || ok
$S64 -m3f --seed=$SEED "$W/dups12m.bin" "$W/sd1.s" >/dev/null 2>&1
SREP_SEED_HEX=$SEED $S64 -m3f "$W/dups12m.bin" "$W/sd2.s" >/dev/null 2>&1
cmp -s "$W/sd1.s" "$W/sd2.s" && ok || bad "--seed= differs from SREP_SEED_HEX"
$S64 -m3f --seed=abc "$W/one.bin" "$W/sd3.s" >/dev/null 2>&1 && bad "--seed=abc accepted" || ok
$S64 -m3f --seed=abcd "$W/dups12m.bin" "$W/sd3.s" >/dev/null 2>&1 && bad "a 2-byte seed accepted for vmac" || ok
[ -e "$W/sd3.s" ] && bad "a rejected seed left an archive" || ok

echo "== same file, changed input (patches 24, 25)"
cp "$W/dups12m.bin" "$W/same.bin"; ln -f "$W/same.bin" "$W/same-link.bin"
( cd "$W" && $S64 -m3f same.bin ./same.bin >/dev/null 2>&1 ) && bad "./same.bin accepted as the output of same.bin" || ok
$S64 -m3f "$W/same.bin" "$W/same-link.bin" >/dev/null 2>&1 && bad "a hard link accepted as the output" || ok
cmp -s "$W/same.bin" "$W/dups12m.bin" && ok || bad "the input was damaged by a same-file run"
for i in 1 2 3 4; do cat "$W/big96.bin"; done > "$W/chg.bin"   # big enough to still be running
$S64 -m5f "$W/chg.bin" "$W/chg.s" >/dev/null 2>&1 & cp=$!
# the output exists once srep has measured the input; paused there, the input
# changes under it, whatever the machine's speed
for i in $(seq 500); do [ -e "$W/chg.s" ] && break; sleep 0.01; done
kill -STOP $cp 2>/dev/null
printf 'XXXX' | dd of="$W/chg.bin" bs=1 seek=1000 conv=notrunc 2>/dev/null
python3 -c 'import os,sys,time; t=time.time()+60; os.utime(sys.argv[1],(t,t))' "$W/chg.bin"   # another mtime even on a coarse clock
kill -CONT $cp 2>/dev/null
wait $cp; rc=$?; rm -f "$W/chg.bin"
if [ "$rc" = 0 ]; then echo "   (changed input: srep finished before the change, not checked)"
else [ -e "$W/chg.s" ] && bad "changed input: archive left behind" || ok; fi

echo "== damaged headers (patch 27; found by build/fuzz.py)"
$S64 -m5 "$W/dups12m.bin" "$W/ix.s" >/dev/null 2>&1
$S64 -m3f "$W/dups12m.bin" "$W/fl.s" >/dev/null 2>&1
python3 - "$W" <<'PY'
import sys, struct; d = sys.argv[1]
def mod(src, dst, words):
    b = bytearray(open(d + '/' + src, 'rb').read())
    for i, v in words.items(): b[4*i:4*i+4] = struct.pack('<I', v)
    open(d + '/' + dst, 'wb').write(b)
# the first block header of an index-LZ archive zeroed: read as the end marker
mod('ix.s', 'ix_zero.s', {12: 0, 13: 0})
# the hash number in the archive header: checksums were silently turned off
h = struct.unpack('<I', open(d + '/fl.s', 'rb').read()[8:12])[0]
mod('fl.s', 'fl_hash.s', {2: (h & ~0xFF00) | (200 << 8)})
# format v1 (rounded lengths) with a minimum match of 0: a division by zero
mod('fl.s', 'fl_v1.s', {2: (h & ~0xFF) | 1, 3: 0})
PY
for g in ix_zero fl_hash fl_v1; do
  $S64 -d "$W/$g.s" "$W/$g.out" >/dev/null 2>&1; rc=$?
  [ "$rc" = 4 ] && ok || bad "$g: decode exit $rc, wanted 4"
  [ -e "$W/$g.out" ] && bad "$g: output left behind" || ok
done
$S64 -d -hash- "$W/fl_hash.s" "$W/fl_hash.out" >/dev/null 2>&1 && cmp -s "$W/dups12m.bin" "$W/fl_hash.out" && ok \
  || bad "-hash- does not decode an archive whose hash number is damaged"
if [ -z "$QUICK" ]; then
  # a short pass of the fuzzer on this build: no crash, no hang, no silent pass
  python3 -I "$ROOT/build/fuzz.py" "$S64" "$W/fuzz" 600 > "$W/fuzz.log" 2>&1
  grep -qE '^(crash|hang|silent|leftover) ' "$W/fuzz.log" && { bad "fuzz:"; grep -E '^(crash|hang|silent|leftover) ' "$W/fuzz.log" | head -5; } || ok
fi

echo "== options (patches 9, 12, 13)"
$S64 -d -vmfile="$W/vm.tmp" -vmblock=1mb "$W/g.s" "$W/v.out" >/dev/null 2>&1 \
  && cmp -s "$W/dups12m.bin" "$W/v.out" && ok || bad "-vmfile=/-vmblock= not accepted"
$S64 -m3f -hash= "$W/one.bin" "$W/h.s" >/dev/null 2>&1 && bad "-hash= (empty) accepted" || ok
# -s1e6 used to be taken as a 1e6-second stats interval; now it is read as a size,
# which srep's parser does not accept in that notation: an error, not a silent
# wrong meaning. -s1.5 is still an interval.
$S64 -m3f -s1e6 "$W/random1m.bin" "$W/s.s" >/dev/null 2>&1 && bad "-s1e6 accepted as an interval" || ok
$S64 -m3f -s1.5 "$W/random1m.bin" "$W/s.s" >/dev/null 2>&1 && ok || bad "-s1.5 (interval) rejected"
banner="$($S64 --version 2>&1)"; [[ "$banner" == "SREP 4.04"* ]] && ok || bad "version string"

echo "== 4.00: -m6..-m9, -hash= names, two dashes, -s1.5gb (patches 45-48)"
for m in -m6 -m9 -m7f -m8o -mxz; do
  $S64 $m "$W/dups12m.bin" "$W/m.s" >/dev/null 2>&1; [ $? -eq 2 ] && [ ! -f "$W/m.s" ] && ok || bad "$m: not an error (exit 2)"
done
for m in -mx -mxf -m0 -m5o; do rt "$S64" "$S64" "$m" dups12m.bin; done
rt "$S64" "$S64" "-m3f -m100mb" dups12m.bin
hf="$($S64 -m3f -hash=foo "$W/one.bin" "$W/h.s" 2>&1)"; [[ "$hf" == *sha512* ]] && ok || bad "-hash=foo does not name the hashes"
rt "$S64" "$S64" "-m3f --hash=sha1" dups12m.bin
rt "$S64" "$S64" "-m3f --hash-" dups12m.bin
$S64 -m3f "--temp=$W/t2.tmp" - - < "$W/dups12m.bin" > "$W/t2.s" 2>/dev/null \
  && $S64 -d "$W/t2.s" "$W/t2.out" >/dev/null 2>&1 && cmp -s "$W/dups12m.bin" "$W/t2.out" && ok || bad "--temp= not accepted"
$S64 -m3f -s1.5gb "$W/random1m.bin" "$W/s.s" >/dev/null 2>&1 && bad "-s1.5gb taken as an interval" || ok
$S64 -m3f -s0.5 "$W/random1m.bin" "$W/s.s" >/dev/null 2>&1 && ok || bad "-s0.5 (interval) rejected"

echo "== 4.01: a block above 8mb decodes through a pipe (patch 49)"
for m in -m1f -m3f -m5f -m3o; do for b in 16mb 100mb; do
  $S64 $m -b$b "$W/dups12m.bin" "$W/bp.s" >/dev/null 2>&1 \
    && $S64 -d - - < "$W/bp.s" > "$W/bp.out" 2>/dev/null && cmp -s "$W/dups12m.bin" "$W/bp.out" && ok \
    || bad "$m -b$b: does not decode through a pipe"
done; done

echo "== 4.03: -m3..-m5 on several threads give the archives of one thread (patches 51-57)"
# near.bin: chunks that differ only in their last bytes, so only in the low bits
# of their hash: a candidate dropped by a worker thread would show here
python3 - "$W/near.bin" "$W/far.bin" <<'PY'
import random, sys
random.seed(403); o = bytearray()
while len(o) < 9 << 20:
    q = random.choice([16, 32, 64, 128, 512]); p = random.randbytes(q)
    for _ in range(random.randrange(100, 20000)):
        o += p[:-1] + bytes([random.randrange(256)]) if random.random() < .8 else random.randbytes(q)
    if random.random() < .5: k = random.randrange(len(o)); o += o[k:k + 1000000]
open(sys.argv[1], 'wb').write(o + open(sys.argv[2], 'rb').read())
PY
MTS="$(printf 'a5%.0s' $(seq 32))"
mt() { # program, options, file: same bytes with -t1 and -t2, -t5, -t8; the last one decodes
  SREP_SEED_HEX=$MTS $1 $2 -t1 "$W/$3" "$W/mt1.s" >/dev/null 2>&1 || { bad "-t1 $2 $3: exit $?"; return; }
  for t in 2 5 8; do
    SREP_SEED_HEX=$MTS $1 $2 -t$t "$W/$3" "$W/mt.s" >/dev/null 2>&1 && cmp -s "$W/mt1.s" "$W/mt.s" || { bad "-t$t $2 $3: not the archive of -t1"; return; }
  done
  $S64 -d "$W/mt.s" "$W/mt.out" >/dev/null 2>&1 && cmp -s "$W/$3" "$W/mt.out" && ok || bad "$2 $3: does not decode"
}
for f in near.bin dups12m.bin; do
  for o in -m3f -m4f -m5f -m3 -m5o "-m3f -l64" "-m5f -l64" "-m4 -l32" "-m4 -c16" "-m5 -c16 -b1mb" "-m4 -l100 -b300kb" "-m3 -b64kb" "-m5f -l512 -a4 -b64kb" "-m4 -l4096 -b1mb -d4mb" "-m3f -hash=sha1"; do
    mt "$S64" "$o" $f; done
  [ -n "$S32" ] && for o in -m3f -m5f "-m4 -c16" "-m5f -l64"; do mt "$S32" "$o" $f; done
done
[ "$QUICK" != quick ] && [ -n "$WINE" ] && for exe in srep.exe srep-x86.exe; do
  [ -f "$DIST/$exe" ] && for o in -m3f -m5f "-m4 -c16"; do mt "$WINE $DIST/$exe" "$o" near.bin; done; done
for t in 1 8; do SREP_SEED_HEX=$MTS $S64 -m5f -l64 -s64mb -t$t -temp="$W/mt.tmp" - - < "$W/near.bin" > "$W/mtp$t.s" 2>/dev/null; done
cmp -s "$W/mtp1.s" "$W/mtp8.s" && [ -s "$W/mtp1.s" ] && ok || bad "from stdin: -t8 is not the archive of -t1"

cat "$W/near.bin" "$W/dups12m.bin" | head -c 16777216 > "$W/big16.bin"
echo "== 4.03: errors with several threads end the program, they don't hang it"
if [ -w /dev/full ] && command -v timeout >/dev/null; then
  for i in 1 2 3 4 5 6 7 8; do for o in "-m3 -t4 -b1mb" "-m5f -t8" "-m3f -t8 -b64kb" "-m3f -t1"; do
    timeout 60 $S64 $o "$W/near.bin" /dev/full >/dev/null 2>&1; r=$?; [ $r = 3 ] && ok || bad "$o, output disk full: exit $r"
  done; done
  for o in "-m3 -t4" "-m5f -t8 -b1mb" "-m3f -t8 -b64kb"; do
    cat "$W/near.bin" | timeout 60 $S64 $o -s64mb -temp=/dev/full - "$W/df.s" >/dev/null 2>&1; r=$?; [ $r = 3 ] && ok || bad "$o, temporary disk full: exit $r"
  done
  for t in 1 2 3 5 8; do   # room for t more threads: fewer than asked for, or none
    ( u=$(ps -eL -o user= | grep -c "^$(id -un | cut -c1-7)"); ulimit -u $((u + t)) 2>/dev/null
      timeout 60 $S64 -m5f -t8 "$W/near.bin" "$W/nt.s" >/dev/null 2>&1 ); r=$?
    [ $r != 124 ] && ok || bad "room for $t threads: hung"
  done
fi

for t in 1 8; do   # the pipe stays open: the error must not wait for more input
  s=$(date +%s); { head -c 16777216 "$W/big16.bin"; sleep 8; } | { $S64 -m3 -t$t -temp="$W/po.tmp" - /dev/full >/dev/null 2>&1; echo $? $(( $(date +%s) - s )) > "$W/po.txt"; }
  read -r r d < "$W/po.txt"; [ "$r" = 3 ] && [ "$d" -lt 6 ] && ok || bad "-t$t, output full and the input pipe open: exit $r after $d s"
done
# cat: BSD wc -c gives the size of the file, wherever it is read up to
left="$( { $S64 -m3f -temp="$W/po.tmp" - - >/dev/null 2>&1; cat | wc -c; } < "$W/near.bin" | tr -d ' ')"; [ "$left" = 0 ] && ok || bad "a file as stdin is not left at its end"
$S64 -m4 "$W/dups12m.bin" "$W/ft.s" >/dev/null 2>&1   # a damaged block list in the footer
python3 -c "import sys;p=sys.argv[1];b=bytearray(open(p,'rb').read());b[-28:-24]=b'\xf0\xff\xff\x7f';open(p,'wb').write(b)" "$W/ft.s"
for c in "-d $W/ft.s $W/ft.out" "-i $W/ft.s"; do $S64 $c >/dev/null 2>&1; r=$?; [ $r = 4 ] && ok || bad "$c, damaged footer: exit $r"; done

echo "== 4.03: more matches from one block than its buffer took (patch 57)"
python3 - "$W/many.bin" <<'PY'
import random, sys
random.seed(57); a = random.randbytes(65536); o = bytearray(a)
while len(o) < 6000000: k = random.randrange(0, 65536 - 48) & ~15; o += a[k:k + 48] + random.randbytes(3)
open(sys.argv[1], 'wb').write(o)
PY
for o in "-m4 -l16 -b64kb" "-m4f -l16 -b64kb" "-m5f -l16 -b64kb -t1" "-m3f -l16 -b64kb"; do rt "$S64" "$S64" "$o" many.bin; [ -n "$S32" ] && rt "$S32" "$S32" "$o" many.bin; done
$S64 -m4f -l16 -b64kb "$W/many.bin" "$W/a.s" >/dev/null 2>&1; $S64 -d - - < "$W/a.s" 2>/dev/null | cmp -s "$W/many.bin" - && ok || bad "many matches: does not decode through a pipe"

echo "== 4.04: a read error is not the end of the input (patch 58)"
# a folder opens like a file and every read of it fails, on Linux and macOS
for o in "-m0" "-m3f" "-m5" "-m3o -t1"; do
  $S64 $o -temp="$W/re.tmp" - "$W/re.s" < "$W" >/dev/null 2>"$W/re.err"; r=$?
  [ $r = 3 ] && [ ! -e "$W/re.s" ] && [ ! -e "$W/re.tmp" ] && grep -q "Can't read" "$W/re.err" && ok || bad "$o, input that cannot be read: exit $r"
done
$S64 -d - "$W/re.out" < "$W" >/dev/null 2>&1; r=$?; [ $r = 3 ] && [ ! -e "$W/re.out" ] && ok || bad "-d, input that cannot be read: exit $r"
if command -v strace >/dev/null && strace -o /dev/null -e trace=read -e inject=read:error=EIO:when=9999 true 2>/dev/null; then
  $S64 -m3f -b1mb "$W/dups12m.bin" "$W/re.s" >/dev/null 2>&1
  for o in -m0 -m1f -m3f -m5f -m5; do   # from the 5th read on
    strace -f -o /dev/null -P "$W/dups12m.bin" -e trace=read,pread64 -e inject=read,pread64:error=EIO:when=5+ \
      $S64 $o -b1mb "$W/dups12m.bin" "$W/re2.s" >/dev/null 2>&1; r=$?
    [ $r = 3 ] && [ ! -e "$W/re2.s" ] && ok || bad "$o, a disk that fails half way: exit $r"
  done
  strace -f -o /dev/null -P "$W/re.s" -e trace=read -e inject=read:error=EIO:when=5+ $S64 -d "$W/re.s" "$W/re.out" >/dev/null 2>&1; r=$?
  [ $r = 3 ] && [ ! -e "$W/re.out" ] && ok || bad "-d, a disk that fails half way: exit $r"
fi

if [ -w /dev/full ]; then
  echo "== 4.04: a full disk at the last write of -index= (patch 59)"
  for m in -m3 -m4o -m5; do ln -sfn /dev/full "$W/ixfull"; cp "$W/dups12m.bin" "$W/ixd.bin"   # with matches: an empty index writes nothing
    $S64 $m -delete -index="$W/ixfull" "$W/ixd.bin" "$W/ixf.s" >/dev/null 2>&1; r=$?
    [ $r = 3 ] && [ -e "$W/ixd.bin" ] && [ ! -e "$W/ixf.s" ] && ok || bad "$m -index= on a full disk: exit $r"; done
fi

echo "== 4.04: signals (patch 60)"
$S64 -m3f "$W/big96.bin" "$W/sg.s" >/dev/null 2>&1; n=0
for i in $(seq 24); do   # two at once: the second must not stop the first from cleaning up
  case $((i % 4)) in 0) a="-d $W/sg.s";; 1) a="-m3f -b64kb $W/big96.bin";; 2) a="-m5 -b64kb $W/big96.bin";; 3) a="-m1f $W/big96.bin";; esac
  $S64 $a "$W/sg.out" >/dev/null 2>&1 & sp=$!
  for k in $(seq 200); do [ -e "$W/sg.out" ] && break; sleep 0.01; done
  sleep 0.0$((i % 7 + 1)); kill -INT $sp 2>/dev/null; kill -TERM $sp 2>/dev/null; wait $sp 2>/dev/null; r=$?
  { [ $r = 3 ] && [ ! -e "$W/sg.out" ]; } || { [ $r = 0 ] && [ -s "$W/sg.out" ]; } || { n=$((n+1)); echo "   $a: exit $r, output $(ls "$W/sg.out" 2>/dev/null)"; }; rm -f "$W/sg.out"
done
[ $n = 0 ] && ok || bad "signals: $n of 24"

if [ "$(uname -s)" = Linux ]; then
  echo "== 4.04: not enough memory is exit 5 (patch 61)"
  for v in 8000 16000 24000 32000 48000; do for a in "-d $W/sg.s" "-m1f $W/big96.bin"; do
    ( ulimit -v $v; exec $S64 $a "$W/om.out" ) >/dev/null 2>&1; r=$?
    case $r in 0|5|12[67]|139) ;; *) bad "$a with $v KB: exit $r"; continue ;; esac
    [ $r = 5 ] && [ -e "$W/om.out" ] && bad "$a with $v KB: output left" || ok; rm -f "$W/om.out"; done; done
fi
python3 - "$W/ix.s" "$W/ix_odd.s" <<'PY'
import sys, struct   # a block list whose sizes are not whole matches (patch 62)
b = bytearray(open(sys.argv[1], 'rb').read()); n = struct.unpack('<I', b[-16:-12])[0] // 4 - 6
assert n > 1
i = len(b) - 24 - 4 * n; x, y = struct.unpack('<2I', b[i:i + 8]); b[i:i + 8] = struct.pack('<2I', x + 4, y - 4)
open(sys.argv[2], 'wb').write(b)
PY
for c in -i -d; do o=; [ $c = -d ] && o="$W/io.out"; $S64 $c "$W/ix_odd.s" $o >/dev/null 2>&1; r=$?; case $r in 0|4) [ $c$r = -d0 ] && bad "-d, odd block list: exit 0" || ok ;; *) bad "$c, odd block list: exit $r" ;; esac; done

$S64 -i "$W/ix_odd.s" 2>&1 | grep -qE 'memory is [0-9]{1,3} mb' && ok || bad "-i, odd block list: read past the match list"

echo "== 4.04: -delete, -temp= and devices (patches 63-66)"
$S64 -m5 -b1000001b "$W/dups12m.bin" "$W/dl.s" >/dev/null 2>&1
$S64 -i -delete "$W/dl.s" >/dev/null 2>&1; r=$?; [ $r = 0 ] && [ -e "$W/dl.s" ] && ok || bad "-i -delete: exit $r, or the archive is gone"
[ -e "$W/dl.s" ] || $S64 -m5 -b1000001b "$W/dups12m.bin" "$W/dl.s" >/dev/null 2>&1
$S64 --verify -delete "$W/dl.s" >/dev/null 2>&1; r=$?; [ $r = 0 ] && [ -e "$W/dl.s" ] && ok || bad "--verify -delete: exit $r, or the archive is gone"
echo mine > "$W/dl.tmp"
$S64 -i -temp="$W/dl.tmp" "$W/ix.s" >/dev/null 2>&1; r=$?; [ $r = 0 ] && [ "$(cat "$W/dl.tmp")" = mine ] && ok || bad "-i -temp=: exit $r"
$S64 -d -temp="$W/dl.tmp" - "$W/dl.out" < "$W/ix.s" >/dev/null 2>&1; r=$?
[ $r != 0 ] && [ $r -lt 6 ] && [ "$(cat "$W/dl.tmp")" = mine ] && [ ! -e "$W/dl.out" ] && ok || bad "-d -temp= of an index-LZ archive from stdin: exit $r"
rm -f "$W/dl.fifo"; mkfifo "$W/dl.fifo"; ( cat "$W/dl.fifo" >/dev/null & ); $S64 -m0 - "$W/dl.fifo" < "$W" >/dev/null 2>&1; r=$?
[ $r = 3 ] && [ -p "$W/dl.fifo" ] && ok || bad "an output that is not a regular file was removed: exit $r"
if command -v strace >/dev/null && strace -o /dev/null -e trace=read -e inject=read:error=EIO:when=9999 true 2>/dev/null; then
  $S64 -m5 -b1000001b "$W/dups12m.bin" "$W/dl.s" >/dev/null 2>&1; n=0
  for k in 2 4 6 8; do strace -f -o /dev/null -P "$W/dl.out" -e trace=write -e inject=write:error=ENOSPC:when=$k $S64 -d "$W/dl.s" "$W/dl.out" >/dev/null 2>&1; r=$?
    [ $r = 3 ] || { [ $r = 0 ] && cmp -s "$W/dl.out" "$W/dups12m.bin"; } || n=$((n+1)); rm -f "$W/dl.out"; done
  [ $n = 0 ] && ok || bad "-d, one write that fails: $n of 4 end well with a damaged output"
  strace -f -o /dev/null -P "$W/dl.s" -e trace=read -e inject=read:error=EIO:when=1 $S64 -d "$W/dl.s" "$W/dl.out" >/dev/null 2>&1 && cmp -s "$W/dl.out" "$W/dups12m.bin" && ok || bad "-d, a first read that fails once"
fi

echo "== command line (patch 18)"
$S64 --help 2>&1 | grep -q "Exit codes" && ok || bad "--help"
$S64 -h >/dev/null 2>&1 && ok || bad "-h exit code"
$S64 -zz "$W/one.bin" "$W/z.s" >/dev/null 2>&1 && bad "-zz accepted" || ok
$S64 -m3f "$W/dups12m.bin" "$W/re.srep" >/dev/null 2>&1
$S64 -m3f "$W/re.srep" "$W/re2.srep" >/dev/null 2>&1 && bad "compressed a srep archive again without --recompress" || ok
$S64 -m3f --recompress "$W/re.srep" "$W/re2.srep" >/dev/null 2>&1 && ok || bad "--recompress refused"
$S64 --decompress "$W/re.srep" "$W/re.out" >/dev/null 2>&1 && cmp -s "$W/dups12m.bin" "$W/re.out" && ok || bad "--decompress"
$S64 --info "$W/re.srep" >/dev/null 2>&1 && ok || bad "--info"

if [ -n "$S32" ]; then
  echo "== 32-bit build (patches 4, 7)"
  for h in vmac md5 sha1 sha512; do rt "$S32" "$S32" "-m3f -hash=$h" dups12m.bin; rt "$S32" "$S64" "-m3f -hash=$h" dups12m.bin; done
  for m in -m1f -m2f -m3f -m5f -m3 -m3o; do rt "$S32" "$S32" "$m" dups12m.bin; done
  # Not asserted: byte-identical archives from the 32- and 64-bit builds. They
  # are for -m1/-m2/-m5 and for small inputs, but -m3/-m4 pick different (equally
  # valid) matches above ~16 MB (see TOOL-FIXES.md). Cross-decoding is what
  # matters, and is checked above and here:
  for m in -m1f -m3f -m4f -m5f; do rt "$S64" "$S32" "$m" dups12m.bin; done
fi

if [ -f "$DIST/srep-x86.exe" ] && command -v objdump >/dev/null; then
  echo "== srep-x86.exe imports only what Windows XP has"
  vista="$(LC_ALL=C objdump -p "$DIST/srep-x86.exe" | grep -oE "ConditionVariable|SRWLock|GetThreadId|InitOnce|GetTickCount64|FlsAlloc|CreateSymbolicLink|GetFinalPathName|InitializeCriticalSectionEx|CreateEventEx|GetFileInformationByHandleEx|SetFileInformationByHandle|QueryFullProcessImageName|libwinpthread" | sort -u | tr '\n' ' ')"
  [ -z "$vista" ] && ok || bad "srep-x86.exe imports what XP lacks: $vista"
fi

QEMU=""; command -v qemu-aarch64 >/dev/null && QEMU=qemu-aarch64
if [ -n "$QEMU" ] && [ -f "$DIST/srep-arm64" ] && [ "$(uname -m)" != aarch64 ] && [ "$QUICK" != quick ]; then
  echo "== srep-arm64 under qemu (patches 16, 17)"
  for m in -m0f -m1f -m3f -m5f -m3 -m3o; do
    rt "$QEMU $DIST/srep-arm64" "$S64" "$m" dups12m.bin
    rt "$S64" "$QEMU $DIST/srep-arm64" "$m" dups12m.bin
    # arm64 has the same CRC32-C step and VMAC as x86-64: same bytes.
    SREP_SEED_HEX=$SEED $QEMU "$DIST/srep-arm64" $m "$W/dups12m.bin" "$W/ar.s" >/dev/null 2>&1
    SREP_SEED_HEX=$SEED $S64 $m "$W/dups12m.bin" "$W/xr.s" >/dev/null 2>&1
    cmp -s "$W/ar.s" "$W/xr.s" && ok || bad "$m: arm64 and x86-64 archives differ (fixed seed)"
  done
fi

if [ -n "$WINE" ] && [ "$QUICK" != quick ]; then
  for exe in srep.exe srep-x86.exe; do
    [ -f "$DIST/$exe" ] || continue
    echo "== $exe under wine, both directions with srep64"
    for m in -m1f -m3f -m5f -m3o; do
      rt "$WINE $DIST/$exe" "$S64" "$m" dups12m.bin
      rt "$S64" "$WINE $DIST/$exe" "$m" dups12m.bin
    done
    rt "$WINE $DIST/$exe" "$WINE $DIST/$exe" "-m3f -hash=sha1" dups12m.bin
    # 4.02 (patch 50): names in any script, through the W API; -temp= too
    U="$W/u 日本 ñ 😀"; mkdir -p "$U"; cp "$W/dups12m.bin" "$U/in é.bin"
    rm -f "$U/a 日本.s" "$U/o Ж.bin"
    $WINE "$DIST/$exe" -m3f "-temp=$U/t ñ.tmp" "$U/in é.bin" "$U/a 日本.s" >/dev/null 2>&1 \
      && $WINE "$DIST/$exe" -d "$U/a 日本.s" "$U/o Ж.bin" >/dev/null 2>&1 \
      && cmp -s "$W/dups12m.bin" "$U/o Ж.bin" && [ ! -e "$U/t ñ.tmp" ] \
      && ok || bad "$exe: names in any script (patch 50)"
    $WINE "$DIST/$exe" -m3f "$U/in é.bin" "$U/in é.bin" >/dev/null 2>&1 \
      && bad "$exe: same file under a non-ASCII name accepted" || ok
    rm -rf "$U"
  done
fi

if [ "$QUICK" != quick ]; then
  echo "== digest race (patch 8): a probe build holds the window open"
  P="$W/probe"; mkdir -p "$P" && cp -a "$ROOT/Makefile" "$ROOT/Compression" "$P/" && cp "$ROOT/build/compress_mt.cpp" "$P/Compression/SREP/"
  python3 build/patch_srep.py "$P" >/dev/null
  PO="-O3 -DSREP_RACE_PROBE -include unistd.h"
  case "$(uname -m)" in x86_64|i?86) PO="$PO -msse2" ;; esac
  if [ "$(uname -s)" = Darwin ]; then
    MK=(make CXX=clang++ STATIC= DEBUGGING= VERBOSITY= LDFLAGS="-lpthread -lc++" OPTIMISATION="$PO")
  else
    MK=(make OPTIMISATION="$PO")
  fi
  if ( cd "$P" && "${MK[@]}" >/dev/null 2>&1 ); then
    n=0
    for i in $(seq 1 40); do
      "$P/bin/srep" -m5f -b64k -t16 "$W/unit300k.bin" "$W/race.s" >/dev/null 2>&1
      "$P/bin/srep" -d "$W/race.s" "$W/race.out" >/dev/null 2>&1 && cmp -s "$W/unit300k.bin" "$W/race.out" || n=$((n+1))
    done
    [ "$n" = 0 ] && ok || bad "digest race: $n of 40 archives do not decode"
  else
    bad "probe build failed"
  fi
fi

echo "== libsrep (build/lib): the library against the program"
# srep_run inside this process: the program's archives byte for byte (same
# seed), files and pipes, a damaged archive returning 4 without ending the
# caller, a seed after an unseeded run, two threads at once.
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)  LIBPAIRS="libsrep.so:srep64: libsrep32.so:srep32:-m32" ;;
  Linux/aarch64) LIBPAIRS="libsrep-arm64.so:srep-arm64:" ;;
  Darwin/*)      LIBPAIRS="libsrep.dylib:srep-macos:" ;;
  *)             LIBPAIRS="" ;;
esac
for pair in $LIBPAIRS; do
  lib="${pair%%:*}"; rest="${pair#*:}"; prog="${rest%%:*}"; m="${rest#*:}"
  [ -f "$DIST/$lib" ] && [ -x "$DIST/$prog" ] || continue
  if gcc $m -O1 -o "$W/lib_test$m" "$ROOT/tests/lib_test.c" -ldl -lpthread 2>/dev/null; then
    mkdir -p "$W/lt$m"
    out="$("$W/lib_test$m" "$DIST/$lib" "$DIST/$prog" "$W/dups12m.bin" "$W/lt$m" 2>&1)"
    if echo "$out" | grep -q '== [0-9]* OK, 0 FAIL'; then ok; else bad "$lib: $(echo "$out" | grep -E 'FAIL|dlopen' | head -3)"; fi
  else
    echo "   ($lib: no compiler for the test${m:+ ($m)})"
  fi
  # many calls in one process (patch 41): round trips, damaged archives, bad
  # command lines; no descriptor left open, RSS stable
  if gcc $m -O1 -o "$W/lib_loop$m" "$ROOT/tests/lib_loop.c" -ldl -lpthread 2>/dev/null; then
    mkdir -p "$W/ll$m"; head -c 1200000 "$W/dups12m.bin" > "$W/loop.bin"
    out="$("$W/lib_loop$m" "$DIST/$lib" "$W/loop.bin" "$W/ll$m" 5 2>&1)"
    if echo "$out" | grep -q '== [0-9]* OK, 0 FAIL'; then ok; else bad "$lib loop: $(echo "$out" | grep -E 'FAIL|dlopen' | head -3)"; fi
  fi
done

echo "== options that wrote archives srep could not decode (patches 31, 32, 35, 37, 39, 40, 42, 43)"
# -l/-c pairs -m3 rounded wrongly, -l not a power of 2, CDC above -dl, tiny -l,
# -a outside the compress<> cases: each one was "broken compressed data" or a crash
for o in "-m3 -l256 -c16" "-m3 -l512 -c64" "-m3f -l64 -c32" "-m3 -l100" "-m4 -l100" "-m3 -l1024 -c256" \
         "-m1f -l1000 -c256" "-m2 -l513 -c64" "-m1 -l8 -c64" "-m3 -l1" "-m5 -l8" "-m5f -l1" "-m4 -l4" \
         "-m3 -a4/3" "-m3 -a4/128" "-m5o -l17 -a16 -b256k" "-m4 -l16 -a64/64" \
         "-m3 -b100000b" "-m3f -b65537b" "-m3 -b16mb" "-m3o -b32mb" "-m5f -b9mb"; do
  rt "$S64" "$S64" "$o" dups12m.bin
done
# -b without a unit is mb; 100000mb wrapped the 32-bit size (patch 42)
rm -f "$W/a.s" "$W/a.out"; $S64 -m3 -b100000 "$W/far.bin" "$W/a.s" >/dev/null 2>&1; [ $? -eq 2 ] && [ ! -f "$W/a.s" ] && ok || bad "-b100000 (mb) is refused"
# blocks above 8mb through a pipe: the error named the -b to use (patch 42);
# since 4.01 the buffers grow and it decodes (patch 49, cases below)
rm -f "$W/a.s"; $S64 -m3f -b16mb "$W/dups12m.bin" "$W/a.s" >/dev/null 2>&1
$S64 -d -b16mb - - < "$W/a.s" > "$W/a.out" 2>/dev/null && cmp -s "$W/dups12m.bin" "$W/a.out" && ok || bad "-b16mb through a pipe with -b16mb"
# -index (patches 31-33): every container, files and pipes; a failed decode keeps the index
for m in -m0 -m1 -m3 -m5 -m1f -m3f -m5f -m3o -m5o; do
  rm -f "$W/a.s" "$W/a.out" "$W/a.idx"
  $S64 $m -index="$W/a.idx" "$W/far.bin" "$W/a.s" >/dev/null 2>&1 \
    && $S64 -d -index="$W/a.idx" "$W/a.s" "$W/a.out" >/dev/null 2>&1 && cmp -s "$W/far.bin" "$W/a.out" && ok \
    || bad "-index $m: files"
  case $m in *f) $S64 -d -index="$W/a.idx" - - < "$W/a.s" > "$W/a.out" 2>/dev/null && cmp -s "$W/far.bin" "$W/a.out" && ok \
    || bad "-index $m: pipes" ;; esac
done
head -c $(( $(wc -c < "$W/a.idx") / 2 )) "$W/a.idx" > "$W/b.idx"; mv "$W/b.idx" "$W/a.idx"
$S64 -d -index="$W/a.idx" "$W/a.s" "$W/a.out" >/dev/null 2>&1
[ $? -ne 0 ] && [ -f "$W/a.idx" ] && [ ! -f "$W/a.out" ] && ok || bad "-index: a short index fails, keeps the index, leaves no output"

echo "== closed stderr (FreeArc <stdin> <stdout>)"
# 3.99: with descriptor 2 closed, srep-data.tmp took it and srep's messages
# went into the data (exit 0, archive failing its checksums on decode)
# (-m3 without f decodes from a file only: its matches follow the data)
for m in -m3f -m3 -m5f; do
  $S64 $m - - < "$W/dups12m.bin" > "$W/ce.s" 2>&- \
    && $S64 -d "$W/ce.s" - < /dev/null > "$W/ce.out" 2>&- && cmp -s "$W/dups12m.bin" "$W/ce.out" && ok \
    || bad "closed stderr $m: archive does not decode"
  [ $m = -m3 ] && continue
  $S64 -d - - < "$W/ce.s" > "$W/ce.out" 2>&- && cmp -s "$W/dups12m.bin" "$W/ce.out" && ok \
    || bad "closed stderr $m: does not decode through pipes"
done

echo "== golden archives (made by Linux x86-64, decoded here)"
python3 - "$W" <<'PY'
import random, sys
unit = bytes((i * 31 + 7) & 0xFF for i in range(4096)); random.seed(5)
open(sys.argv[1] + '/golden.bin', 'wb').write(unit * 75 + random.randbytes(40000) + unit * 20)
PY
for g in "$ROOT"/tests/golden/*.srep; do
  [ -f "$g" ] || continue
  $S64 -d "$g" "$W/golden.out" >/dev/null 2>&1 && cmp -s "$W/golden.bin" "$W/golden.out" && ok \
    || bad "golden $(basename "$g") does not decode here"
done

# Not a check: md5 of archives made with the fixed seed, to compare platforms
# (the CI prints one block per runner; equal lines = byte-identical archives).
echo "== fingerprints (SREP_SEED_HEX fixed, dups12m.bin)"
for m in -m1f -m3f -m5f -m3 -m3o; do
  SREP_SEED_HEX=$SEED $S64 $m "$W/dups12m.bin" "$W/fp.s" >/dev/null 2>&1
  # FP_DIR=<dir> keeps the input and these archives, to decode them elsewhere
  [ -n "${FP_DIR:-}" ] && { mkdir -p "$FP_DIR"; cp "$W/fp.s" "$FP_DIR/fp$m.srep"; cp "$W/dups12m.bin" "$FP_DIR/"; }
  if command -v md5sum >/dev/null; then h=$(md5sum < "$W/fp.s" | cut -c1-32); else h=$(md5 -q "$W/fp.s"); fi
  echo "   $m $h"
done

echo "== $pass OK, $fail FAIL"
[ "$fail" = 0 ]
