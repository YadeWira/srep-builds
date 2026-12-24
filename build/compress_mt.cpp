// Multithreaded search for -m3..-m5. Worker threads hash every block ahead of
// the main thread and leave it only the positions whose chunk may be in the
// table; the main thread walks the block as compress<> does and takes every
// decision in the same order, so the matches are the same ones.
//
// The filter only ever keeps too much, never too little:
//  - bitarr[] is marked for the whole block before any position of it is looked
//    up (compress<> marks chunk by chunk);
//  - a chunk of a block already finished is seen in chunkarr[] itself; one of
//    the blocks in flight, which the main thread may not have added yet,
//    in the `recent` bitmaps.
//
// -m4/-m5 accept a chunk by its hash and compare the data later, so a chunk
// with nearly the same hash can give a (valid) match that compress<> only
// finds if bitarr[] lets it: exact[] is bitarr[] as compress<> would have it
// at that point, marked by the main thread, and has the last word.

#ifdef __GLIBC__
#include <malloc.h>
#endif

struct MTPrep;
struct MTJob
{
  MTPrep *m;  int op, n;
  void process();
};

struct MTPrep
{
  static const int MAXJOBS = 64, MAXTHREADS = 16, BUFS = 3, WINDOW = 256; // more than 8..16 threads gain nothing: the main thread is the limit
  static const int DENSE = 2;                                       // a slice with more than 1/DENSE of its positions worth a look is left to the main thread
  struct Slice {unsigned count; bool dense;};
  struct Block
  {
    BigHash *chunkhash;  HashValue *marks;  BYTE *recent;  unsigned *pos;  BigHash *hash;  Slice slice[MAXJOBS];
    unsigned slice_size, slice_cap, end;  int slices;
  };

  HashTable &h;  int errcode, threads;  bool active, started;                        // not active: compress<> does it all, as with -t1
  unsigned L, ACC, bufsize;  size_t recent_bytes;  int recent_shift;
  Block block[BUFS];  VDigest *digests;
  BYTE *exact;                                                            // NULL for -m3
  MultipleProcessingThreads<MTJob> pool;
  // the block being prepared
  int k;  Offset offset;  char *buf;  unsigned size;
  volatile unsigned literals;                                             // how much of the last block (percents) was not in matches
  hash_func_t hash_func;  void *hash_obj, *hash_result;

  MTPrep (HashTable &_h, bool possible, unsigned _L, unsigned _ACC, unsigned _bufsize, int NumThreads) : h(_h)
  {
    errcode = NO_ERRORS;  started = false;  literals = 100;  digests = NULL;  exact = NULL;  zeroArray(block);
    L=_L; ACC=_ACC; bufsize=_bufsize;  threads = mymin(NumThreads, MAXTHREADS);
    // The filter costs more CPU than it saves the main thread: with few threads compress<> is faster
    int enough = h.COMPARE_DIGESTS? 4 : (L>=256? 8 : 5);
    active = possible && threads>=enough && ACC>0 && ACC<=64 && L%mymax(ACC,8u)==0 && ACC*8<=L && 2*L<=bufsize && bufsize<=(sizeof(void*)>4? 64*mb : 16*mb);   // the lists take 18 bytes per byte of the block
    if (!active)  return;
#if defined(__GLIBC__) && !defined(SREP_LIB)
    mallopt (M_MMAP_THRESHOLD, 4*mb);                                    // else glibc raises it when these lists are freed, and with little address space later blocks don't fit
#endif
    size_t chunks = bufsize/L+1;
    size_t cands = (size_t(bufsize) + bufsize/MAXJOBS + 128*kb + 2*L)/DENSE + MAXJOBS;   // slices are rounded up to L bytes
    recent_bytes = roundup_to_power_of (mymax(chunks*2,64), 2);          // 16 bits per chunk
    recent_shift = 64 - lb(recent_bytes*8);
    for (int b=0; b<BUFS; b++)
    {
      block[b].chunkhash = (BigHash*)  malloc (chunks*sizeof(BigHash));
      block[b].recent    = (BYTE*)     calloc (recent_bytes, 1);
      block[b].pos       = (unsigned*) malloc (cands*sizeof(unsigned));
      block[b].hash      = (BigHash*)  malloc (cands*sizeof(BigHash));
      if (!block[b].chunkhash || !block[b].recent || !block[b].pos || !block[b].hash)  {release(); return;}
    }
    if (!h.COMPARE_DIGESTS)
    {
      exact = (BYTE*) calloc (h.bitarrsize, 1);
      if (!exact)  {release(); return;}
      for (int b=0; b<BUFS; b++)
        if (!(block[b].marks = (HashValue*) malloc (chunks*ACC*sizeof(HashValue))))  {release(); return;}
    }
    // The buffers of BG_COMPRESSION_THREAD come next: they need 3 blocks and the lists of matches. Without
    // room for them (32-bit address space, Windows commit limit) the threads would turn a run that worked into an error
    void *room1 = malloc (size_t(bufsize)*3 + 32*mb),  *room2 = malloc (size_t(bufsize)*3 + 32*mb);
    bool room = room1 && room2;  free(room1);  free(room2);
    if (!room)  {release(); return;}
    digests = new VDigest[MAXJOBS];
    for (int i=0; i<MAXJOBS; i++)  digests[i] = h.PrepDigest;
    pool.MaxJobs = MAXJOBS+1;  pool.NumThreads = threads;
  }
  // Without any thread compress<> does it all
  void start()
  {
    if (!active)  return;
    if (pool.start()!=0)  {release(); return;}
    started = true;
    if (!pool.any_thread())  {pool.finish(); started = false; release();}
  }
  ~MTPrep()
  {
    if (started)  pool.finish();
    delete[] digests;
    release();
  }
  // Also when there is not enough memory: compress<> needs none of this
  void release()
  {
    active = false;
    free(exact);
    for (int b=0; b<BUFS; b++)  free(block[b].chunkhash), free(block[b].marks), free(block[b].recent), free(block[b].pos), free(block[b].hash);
    exact = NULL;  zeroArray(block);
  }
  Offset memreq()  {return active? BUFS*(Offset(bufsize/L+1)*sizeof(BigHash) + recent_bytes + Offset(bufsize/DENSE)*12 + (exact? Offset(bufsize/L+1)*ACC*sizeof(HashValue) : 0)) + (exact? h.bitarrsize : 0) : 0;}

  // Background thread: everything the main thread needs to know about block k
  void prepare (int _k, Offset _offset, char *_buf, unsigned _size, hash_func_t _hash_func, void *_hash_obj, void *_hash_result)
  {
    k=_k; offset=_offset; buf=_buf; size=_size; hash_func=_hash_func; hash_obj=_hash_obj; hash_result=_hash_result;
    Block &b = block[k];
    unsigned s = mymax (128*kb, (size+MAXJOBS-1)/MAXJOBS);
    b.slice_size = (s+L-1)/L*L;  b.slices = (size + b.slice_size-1)/b.slice_size;
    b.slice_cap  = b.slice_size/DENSE;
    b.end = 2*L<=size? ((size-2*L)/L+1)*L : 0;                           // compress<> starts chunks at 0..end and looks matches up at 1..end
    memset (b.recent, 0, recent_bytes);
    run (0, b.slices, true);
    if (!b.end)  return;
    // The threads look at every position, the main thread jumps over the matches: in data mostly
    // made of matches it is faster alone
    if (literals*threads >= 200)  run (1, b.slices, false);
    else  for (int n=0; n<b.slices; n++)  b.slice[n].count = 0,  b.slice[n].dense = true;
  }
  void run (int op, int jobs, bool with_hash)
  {
    if (with_hash)  {MTJob j = {this,2,0};  pool.Put(j);}
    for (int n=0; n<jobs; n++)  {MTJob j = {this,op,n};  pool.Put(j);}
    for (int n=0; n<jobs+with_hash; n++)  pool.Get();
  }

  void mark_recent (BYTE *r, BigHash v)
  {
    size_t bit = size_t((stored_hash(v)*0x9E3779B97F4A7C15ull) >> recent_shift);   // the part of the hash find_match0() compares: it can stop at a chunk whose low bits differ
    __atomic_fetch_or (r+bit/8, BYTE(1<<(bit&7)), __ATOMIC_RELAXED);
  }
  bool is_recent (BigHash v)
  {
    size_t bit = size_t((stored_hash(v)*0x9E3779B97F4A7C15ull) >> recent_shift);   // the part of the hash find_match0() compares: it can stop at a chunk whose low bits differ
    return ((block[0].recent[bit/8] | block[1].recent[bit/8] | block[2].recent[bit/8]) >> (bit&7)) & 1;
  }

  // Slice n: digests, slice hashes, chunk hashes and bitarr[] marks
  void hash_slice (int n)
  {
    Block &b = block[k];  unsigned s = n*b.slice_size,  e = mymin (s+b.slice_size, size);
    h.prepare_slice (offset+s, buf+s, e-s, digests[n]);
    if (!b.end)  return;
    const unsigned OFFSET = ACC-1;
    PolynomialRollingHash<BigHash>  hash1 (L-OFFSET, PRIME1),  hash2 (L, PRIME1);
    for (unsigned c=s;  c<e && c<=b.end;  c+=L)
    {
      hash1.moveto (buf+c);  hash2.value = hash1;
      for (unsigned j=0; ; j++)
      {
        h.mark_atomic (hash1);
        if (exact)  b.marks[c/L*ACC+j] = hash1;
        if (j==OFFSET)  break;
        hash1.update (buf[c+j], buf[c+L-OFFSET+j]);
        hash2.update (0, buf[c+L-OFFSET+j]);
      }
      b.chunkhash[c/L] = hash2.value;
      mark_recent (b.recent, hash2.value);
    }
  }

  // Positions i+1..last_i whose chunk may be in the table. hash1 is of buf[i+OFFSET]..buf[i+L-1] and moves to last_i.
  template <unsigned ACCELERATOR, class Hash>
  unsigned window (char *buf_, Hash &hash1_, Hash &hash2_, const BigHash *powers, unsigned i, unsigned last_i, unsigned *pos, BigHash *hash)
  {
    const unsigned OFFSET = ACCELERATOR-1;
    Hash hash1 = hash1_, hash2 = hash2_;                                 // in registers: buf_ is char* and may alias anything else
    BYTE *bits = h.bitarr;  const size_t shift = h.bitshift;
    BigHash h1[WINDOW], h2[WINDOW];  unsigned p2[WINDOW], n1=0, n2=0, n=0;
    for (unsigned i0=i; i0<last_i; i0+=ACCELERATOR)
    {
      hash1.update (buf_[i0+OFFSET], buf_[i0+L]);
      prefetch(bits[HashValue(hash1.value)>>shift]);
      h1[n1++] = hash1;
      hash1.template update<ACCELERATOR-1> (buf_+i0+1+OFFSET);
    }
    hash1_.value = hash1.value;
    for (unsigned g=0; g<n1; g++)
      if (unlikely (bits[HashValue(h1[g])>>shift] & (1<<(size_t(h1[g])&(CHAR_BIT-1)))))
      {
        unsigned q = i+g*ACCELERATOR+1;
        hash2.value = h1[g];
        for (unsigned j=0; j<OFFSET; j++)  hash2.value += BYTE(buf_[q+j]) * powers[j];
        for (unsigned j=0; ; j++, q++)
        {
          h.prefetch_match (hash2);  p2[n2] = q;  h2[n2++] = hash2;
          if (j==OFFSET)  break;
          hash2.update (buf_[q], buf_[q+L]);
        }
      }
    for (unsigned g=0; g<n2; g++)
    {
      pos[n] = p2[g];  hash[n] = h2[g];
      n += is_recent(h2[g]) || h.may_have (h2[g]);
    }
    return n;
  }

  // Slice n: the positions worth a look
  template <unsigned ACCELERATOR>
  void filter_slice (int n)
  {
    Block &b = block[k];  unsigned s = n*b.slice_size,  e = mymin (s+b.slice_size, b.end);
    unsigned *pos = b.pos + size_t(n)*b.slice_cap;  BigHash *hash = b.hash + size_t(n)*b.slice_cap;
    Slice &r = b.slice[n];  r.count = 0;  r.dense = false;
    if (s>=e)  return;
    Scan<ACCELERATOR> scan (*this, buf);
    scan.start (s);
    for (unsigned i=s; i<e; i+=WINDOW)
    {
      if (r.count+WINDOW > b.slice_cap)  {r.dense = true; return;}       // too many: the main thread looks for itself what it needs
      r.count += scan.next (mymin(i+WINDOW,e), pos+r.count, hash+r.count);
    }
  }

  template <unsigned ACCELERATOR>
  struct Scan
  {
    MTPrep &m;  char *buf;  unsigned at, group;  bool answer;
    PolynomialRollingHash<BigHash>  hash1, hash2;  BigHash powers[ACCELERATOR];
    Scan (MTPrep &_m, char *_buf) : m(_m), buf(_buf), at(unsigned(-1)), group(unsigned(-1)), answer(false), hash1(_m.L-(ACCELERATOR-1),PRIME1), hash2(_m.L,PRIME1)
    {
      powers[ACCELERATOR-1] = power (BigHash(PRIME1), m.L-ACCELERATOR);
      for (int j=ACCELERATOR-1; j>0; j--)  powers[j-1] = powers[j]*PRIME1;
    }
    void start (unsigned i)  {hash1.moveto (buf+i+ACCELERATOR-1);  at = i;}
    // Would compress<> have looked position q up?
    bool allowed (unsigned q)
    {
      if (!m.exact)  return true;
      if ((q-1)/ACCELERATOR == group)  return answer;                      // marks are made between chunks, never inside a group
      group = (q-1)/ACCELERATOR;
      hash1.moveto (buf + (q-1)/ACCELERATOR*ACCELERATOR + ACCELERATOR);  at = unsigned(-1);
      HashValue v = hash1.value;
      return answer = (m.exact[v>>m.h.bitshift] >> (v&(CHAR_BIT-1))) & 1;
    }
    unsigned next (unsigned last_i, unsigned *pos, BigHash *hash)
    {
      unsigned i = at;  at = last_i;
      return m.window<ACCELERATOR> (buf, hash1, hash2, powers, i, last_i, pos, hash);
    }
  };
};

void MTJob::process()
{
  if      (op==0)  m->hash_slice (n);
  else if (op==2)  {if (m->hash_func)  m->hash_func (m->hash_obj, m->buf, m->size, m->hash_result);}
  else switch (m->ACC)
  {
    case  1:  m->filter_slice< 1> (n); break;
    case  2:  m->filter_slice< 2> (n); break;
    case  4:  m->filter_slice< 4> (n); break;
    case  8:  m->filter_slice< 8> (n); break;
    case 16:  m->filter_slice<16> (n); break;
    case 32:  m->filter_slice<32> (n); break;
    case 64:  m->filter_slice<64> (n); break;
  }
}

#define check_candidate(i,hash,match_found)                                                                                                         \
{                                                                                                                                                     \
  Chunk k = h.find_match(&buf[i], i, block_size, hash, block_start+i);                                                                                \
  if (k != NOT_FOUND  &&  probe.allowed(i)) {                                                                                                         \
    unsigned match_end;                                                                                                                               \
    if (record_match(ROUND_MATCHES, L, MIN_MATCH, BASE_LEN, block_start, h, buf, block_size, stat, last_match_end, match_end, literal_bytes, i, k)) { \
      last_match_end = match_end;                                                                                                                     \
      goto match_found;                                                                                                                               \
    }                                                                                                                                                 \
  }                                                                                                                                                   \
}

// compress<> with the candidates of MTPrep: the same walk, window by window
template <unsigned ACCELERATOR>
void compress_mt (MTPrep &m, int k, bool ROUND_MATCHES, unsigned L, unsigned MIN_MATCH, unsigned BASE_LEN, Offset block_start, HashTable &h, char *buf, int block_size, unsigned &literal_bytes, STAT *in_statbuf, STAT *statbuf, STAT *&stat)
{
  stat = statbuf;
  NUMBER last_match_end = 0;
  literal_bytes = block_size;
  const NUMBER CYCLES = ACCELERATOR;

  STAT *instat = in_statbuf;
  DECODE_LZ_MATCH(instat, false, ROUND_MATCHES, BASE_LEN, block_start,  lit_len, LZ_MATCH, lz_match);
  unsigned match_start = lz_match.dest-block_start,  match_len = lz_match.len;
  Offset match_offset = lz_match.dest-lz_match.src;

  if (2*L > block_size)  return;
  MTPrep::Block &b = m.block[k];
  MTPrep::Scan<ACCELERATOR> scan (m, buf),  probe (m, buf);
#define mark_exact(c)  {if (m.exact)  for (unsigned j=0; j<ACCELERATOR; j++)  {HashValue v = b.marks[(c)*ACCELERATOR+j];  m.exact[v>>h.bitshift] |= 1<<(v&(CHAR_BIT-1));}}
  int sl = 0;  unsigned *cpos = b.pos, *cend = cpos+b.slice[0].count;  BigHash *chash = b.hash;
  unsigned wpos[MTPrep::WINDOW];  BigHash whash[MTPrep::WINDOW];
  const unsigned AHEAD = 12;

  mark_exact (0);
  check_match (0, b.chunkhash[0], match_found1);
  match_found1: ;
  h.add_hash (&buf[0], 0, block_size, block_start/L, b.chunkhash[0], block_start);

  for (NUMBER i=0; i<=block_size-2*L; )
  {
    for (NUMBER next_chunk = i+L;  likely(i<next_chunk);  )
    {
      if (i >= match_start)
      {
        if (match_start+match_len-BASE_LEN >= last_match_end)
        {
          match_len  -= mymax(match_start, last_match_end) - match_start;
          match_start = mymax(match_start, last_match_end);
          unsigned literal_len = match_start-last_match_end;
          ENCODE_LZ_MATCH(stat, ROUND_MATCHES, BASE_LEN,  literal_len,match_offset,match_len);
          last_match_end = match_start+match_len;
          literal_bytes -= match_len;
        }
        DECODE_LZ_MATCH(instat, false, ROUND_MATCHES, BASE_LEN, block_start+match_start+match_len,  lit_len, LZ_MATCH, lz_match);
        match_start=lz_match.dest-block_start;  match_len=lz_match.len;  match_offset=lz_match.dest-lz_match.src;
      }

      const NUMBER X = mymax (CYCLES,4);
      NUMBER  next_i = mymin (next_chunk-CYCLES, (last_match_end>0?last_match_end-1:0));
      if (next_i >= i+X)
        i = next_i & ~(X-1);                                             // i, L and the windows are multiples of X

      NUMBER last_i = mymin(next_chunk,i+MTPrep::WINDOW);
      while (i >= NUMBER(sl+1)*b.slice_size)
        sl++,  cpos = b.pos+size_t(sl)*b.slice_cap,  cend = cpos+b.slice[sl].count,  chash = b.hash+size_t(sl)*b.slice_cap;

      if (unlikely (b.slice[sl].dense))
      {
        if (last_i >= last_match_end)
        {
          if (scan.at != i)  scan.start (i);
          unsigned n = scan.next (last_i, wpos, whash);
          for (unsigned g=0; g<n; g++)
          {
            NUMBER i = wpos[g];
            if (i>=last_match_end && i<match_start)
              check_candidate (i, whash[g], match_found2);
          }
        }
      }
      else
      {
        while (cpos<cend && *cpos<=i)  cpos++, chash++;
        while (cpos<cend && *cpos<=last_i)
        {
          NUMBER i = *cpos++;  BigHash hsh = *chash++;
          if (i>=last_match_end && i<match_start)
            check_candidate (i, hsh, match_found2);
        }
      }
match_found2: ;
      i = last_i;
    }
    unsigned c = i/L;
    if (c+AHEAD <= b.end/L)
    {
      h.prefetch_match (b.chunkhash[c+AHEAD]);
      h.prefetch_stored (b.chunkhash[c+AHEAD/2]);
      if (m.exact)  for (unsigned j=0; j<ACCELERATOR; j++)  prefetch (m.exact[b.marks[(c+AHEAD)*ACCELERATOR+j]>>h.bitshift]);
    }
    mark_exact (c);
    h.add_hash (&buf[i], i, block_size, (block_start+i)/L, b.chunkhash[c], block_start+i);
  }
  m.literals = Offset(literal_bytes)*100/block_size;
}
