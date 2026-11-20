#include "../hle/orbis_hle_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * PS4 Orbis Dynamic Linker & ELF64 Relocator (DT_SCE_RELA + DT_SCE_JMPREL)
 *
 * Unwraps PT_DYNAMIC + PT_SCE_DYNLIBDATA from Bloodborne v1.09 FSELF / ELF64,
 * relocates all 234,339 DT_SCE_RELA entries (.ctors / .init_array, C++ vtables, RTTI, GOT)
 * and binds all 661 DT_SCE_JMPREL .plt slots + 701 imported Orbis NIDs to native ARM64
 * HLE trampolines or guest-accessible STT_OBJECT data slots (Zero-JIT W^X compliant).
 */

#define BBIOS_FSELF_SF_ENCRYPTED    (1ULL << 1)
#define BBIOS_FSELF_SF_DEFLATED     (1ULL << 3)
#define BBIOS_FSELF_SF_BLOCKED      (1ULL << 11)
#define BBIOS_FSELF_SF_DIGESTS      (1ULL << 16)

#define BBIOS_PT_LOAD               0x1U
#define BBIOS_PT_DYNAMIC            0x2U
#define BBIOS_PT_SCE_DYNLIBDATA     0x61000000U
#define BBIOS_EM_X86_64             62U

/* Standard & Sony Orbis Dynamic Tags */
#define BBIOS_DT_NULL               0ULL
#define BBIOS_DT_PLTRELSZ           2ULL
#define BBIOS_DT_STRTAB             5ULL
#define BBIOS_DT_SYMTAB             6ULL
#define BBIOS_DT_RELA               7ULL
#define BBIOS_DT_RELASZ             8ULL
#define BBIOS_DT_RELAENT            9ULL
#define BBIOS_DT_STRSZ              10ULL
#define BBIOS_DT_SYMENT             11ULL
#define BBIOS_DT_JMPREL             23ULL

#define BBIOS_DT_SCE_IMPORT_MODULE  0x6100000FULL
#define BBIOS_DT_SCE_IMPORT_LIB     0x61000015ULL
#define BBIOS_DT_SCE_JMPREL         0x61000029ULL
#define BBIOS_DT_SCE_PLTRELSZ       0x6100002DULL
#define BBIOS_DT_SCE_RELA           0x6100002FULL
#define BBIOS_DT_SCE_RELASZ         0x61000031ULL
#define BBIOS_DT_SCE_RELAENT        0x61000033ULL
#define BBIOS_DT_SCE_STRTAB         0x61000035ULL
#define BBIOS_DT_SCE_STRSZ          0x61000037ULL
#define BBIOS_DT_SCE_SYMTAB         0x61000039ULL
#define BBIOS_DT_SCE_SYMENT         0x6100003BULL
#define BBIOS_DT_SCE_SYMTABSZ       0x6100003FULL

/* System V AMD64 ELF64 Relocation Types */
#define BBIOS_R_X86_64_NONE         0U
#define BBIOS_R_X86_64_64           1U
#define BBIOS_R_X86_64_GLOB_DAT     6U
#define BBIOS_R_X86_64_JUMP_SLOT    7U
#define BBIOS_R_X86_64_RELATIVE     8U
#define BBIOS_R_X86_64_DTPMOD64     16U
#define BBIOS_R_X86_64_DTPOFF64     17U
#define BBIOS_R_X86_64_TPOFF64      18U

#define BBIOS_STT_OBJECT            1U

#define BBIOS_MAX_SELF_SEGS         64U
#define BBIOS_MAX_ELF_PHDRS         64U
#define BBIOS_MAX_IMPORT_IDS        256U
#define BBIOS_DATA_SLOT_STRIDE      64U
#define BBIOS_MAX_DATA_SLOTS        1024U
#define BBIOS_DATA_ARENA_BYTES      (BBIOS_DATA_SLOT_STRIDE * BBIOS_MAX_DATA_SLOTS)

#pragma pack(push, 1)
typedef struct bbios_reloc_self_hdr {
    uint8_t  magic[4];
    uint8_t  version;
    uint8_t  mode;
    uint8_t  endian;
    uint8_t  attributes;
    uint32_t key_type;
    uint16_t header_size;
    uint16_t meta_size;
    uint64_t file_size;
    uint16_t num_segments;
    uint16_t flags;
    uint32_t reserved;
} bbios_reloc_self_hdr_t;

typedef struct bbios_reloc_self_seg {
    uint64_t flags;
    uint64_t offset;
    uint64_t compressed_size;
    uint64_t uncompressed_size;
} bbios_reloc_self_seg_t;

typedef struct bbios_reloc_ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} bbios_reloc_ehdr_t;

typedef struct bbios_reloc_phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} bbios_reloc_phdr_t;

typedef struct bbios_elf64_dyn {
    uint64_t d_tag;
    uint64_t d_val;
} bbios_elf64_dyn_t;

typedef struct bbios_elf64_sym {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} bbios_elf64_sym_t;

typedef struct bbios_elf64_rela {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} bbios_elf64_rela_t;
#pragma pack(pop)

/* =========================================================================
 * 1. Self-Contained RFC-1950 / RFC-1951 Inflate (Zero External Dependency)
 * ========================================================================= */

typedef struct bbios_bitstream {
    const uint8_t *src;
    size_t         len;
    size_t         byte_pos;
    uint32_t       bit_buf;
    int            bit_cnt;
} bbios_bitstream_t;

typedef struct bbios_huff_table {
    uint16_t counts[16];
    uint16_t symbols[320];
} bbios_huff_table_t;

static int bs_fill_bits(bbios_bitstream_t *bs, int need) {
    while (bs->bit_cnt < need) {
        if (bs->byte_pos >= bs->len) {
            return -1;
        }
        bs->bit_buf |= ((uint32_t)bs->src[bs->byte_pos++]) << bs->bit_cnt;
        bs->bit_cnt += 8;
    }
    return 0;
}

static int bs_read_bits(bbios_bitstream_t *bs, int n, uint32_t *out) {
    if (n == 0) {
        *out = 0;
        return 0;
    }
    if (bs_fill_bits(bs, n) != 0) return -1;
    *out = bs->bit_buf & ((1U << n) - 1U);
    bs->bit_buf >>= n;
    bs->bit_cnt -= n;
    return 0;
}

static void huff_build(bbios_huff_table_t *ht, const uint8_t *lengths, int num_syms) {
    uint16_t offs[16];
    memset(ht->counts, 0, sizeof(ht->counts));
    for (int i = 0; i < num_syms; ++i) {
        if (lengths[i] < 16) ht->counts[lengths[i]]++;
    }
    ht->counts[0] = 0;
    uint16_t sum = 0;
    for (int bits = 1; bits <= 15; ++bits) {
        offs[bits] = sum;
        sum = (uint16_t)(sum + ht->counts[bits]);
    }
    for (int i = 0; i < num_syms; ++i) {
        uint8_t l = lengths[i];
        if (l != 0 && l < 16) {
            ht->symbols[offs[l]++] = (uint16_t)i;
        }
    }
}

static int huff_decode(bbios_bitstream_t *bs, const bbios_huff_table_t *ht) {
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= 15; ++len) {
        uint32_t bit = 0;
        if (bs_read_bits(bs, 1, &bit) != 0) return -1;
        code |= (int)bit;
        int count = ht->counts[len];
        if (code - count < first) {
            return ht->symbols[index + (code - first)];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static int inflate_raw_deflate(
    const uint8_t *src,
    size_t         src_len,
    uint8_t       *dst,
    size_t         dst_cap,
    size_t        *out_written
) {
    static const uint16_t k_len_base[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t k_len_extra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t k_dist_base[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
        1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t k_dist_extra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    static const uint8_t k_clc_order[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };

    bbios_bitstream_t bs = { src, src_len, 0, 0, 0 };
    size_t out_pos = 0;
    uint32_t bfinal = 0;

    do {
        uint32_t btype = 0;
        if (bs_read_bits(&bs, 1, &bfinal) != 0 || bs_read_bits(&bs, 2, &btype) != 0) {
            return -1;
        }
        if (btype == 0U) {
            /* Stored uncompressed block */
            bs.bit_buf = 0;
            bs.bit_cnt = 0;
            if (bs.byte_pos + 4 > bs.len) return -1;
            uint16_t len  = (uint16_t)(bs.src[bs.byte_pos] | (bs.src[bs.byte_pos + 1] << 8));
            uint16_t nlen = (uint16_t)(bs.src[bs.byte_pos + 2] | (bs.src[bs.byte_pos + 3] << 8));
            bs.byte_pos += 4;
            if ((uint16_t)~nlen != len || bs.byte_pos + len > bs.len) return -1;
            size_t copy_n = (out_pos + len <= dst_cap) ? len : (dst_cap - out_pos);
            if (copy_n > 0) memcpy(dst + out_pos, bs.src + bs.byte_pos, copy_n);
            bs.byte_pos += len;
            out_pos += copy_n;
        } else if (btype == 1U || btype == 2U) {
            bbios_huff_table_t litlen_ht;
            bbios_huff_table_t dist_ht;
            uint8_t lengths[320];
            memset(lengths, 0, sizeof(lengths));

            if (btype == 1U) {
                for (int i = 0; i <= 143; ++i) lengths[i] = 8;
                for (int i = 144; i <= 255; ++i) lengths[i] = 9;
                for (int i = 256; i <= 279; ++i) lengths[i] = 7;
                for (int i = 280; i <= 287; ++i) lengths[i] = 8;
                huff_build(&litlen_ht, lengths, 288);
                for (int i = 0; i < 30; ++i) lengths[i] = 5;
                huff_build(&dist_ht, lengths, 30);
            } else {
                uint32_t hlit = 0, hdist = 0, hclen = 0;
                if (bs_read_bits(&bs, 5, &hlit) != 0 ||
                    bs_read_bits(&bs, 5, &hdist) != 0 ||
                    bs_read_bits(&bs, 4, &hclen) != 0) {
                    return -1;
                }
                hlit  += 257U;
                hdist += 1U;
                hclen += 4U;

                uint8_t clc_len[19];
                memset(clc_len, 0, sizeof(clc_len));
                for (uint32_t i = 0; i < hclen; ++i) {
                    uint32_t v = 0;
                    if (bs_read_bits(&bs, 3, &v) != 0) return -1;
                    clc_len[k_clc_order[i]] = (uint8_t)v;
                }
                bbios_huff_table_t clc_ht;
                huff_build(&clc_ht, clc_len, 19);

                uint32_t total_codes = hlit + hdist;
                uint32_t idx = 0;
                while (idx < total_codes) {
                    int sym = huff_decode(&bs, &clc_ht);
                    if (sym < 0) return -1;
                    if (sym < 16) {
                        lengths[idx++] = (uint8_t)sym;
                    } else {
                        uint32_t rep = 0;
                        uint8_t  val = 0;
                        if (sym == 16) {
                            if (idx == 0 || bs_read_bits(&bs, 2, &rep) != 0) return -1;
                            rep += 3U;
                            val = lengths[idx - 1];
                        } else if (sym == 17) {
                            if (bs_read_bits(&bs, 3, &rep) != 0) return -1;
                            rep += 3U;
                        } else {
                            if (bs_read_bits(&bs, 7, &rep) != 0) return -1;
                            rep += 11U;
                        }
                        if (idx + rep > total_codes) return -1;
                        while (rep-- > 0) lengths[idx++] = val;
                    }
                }
                huff_build(&litlen_ht, lengths, (int)hlit);
                huff_build(&dist_ht, lengths + hlit, (int)hdist);
            }

            for (;;) {
                int sym = huff_decode(&bs, &litlen_ht);
                if (sym < 0) return -1;
                if (sym < 256) {
                    if (out_pos < dst_cap) dst[out_pos] = (uint8_t)sym;
                    out_pos++;
                } else if (sym == 256) {
                    break;
                } else {
                    int lidx = sym - 257;
                    if (lidx < 0 || lidx >= 29) return -1;
                    uint32_t lextra = 0;
                    if (bs_read_bits(&bs, k_len_extra[lidx], &lextra) != 0) return -1;
                    size_t match_len = (size_t)k_len_base[lidx] + (size_t)lextra;

                    int dsym = huff_decode(&bs, &dist_ht);
                    if (dsym < 0 || dsym >= 30) return -1;
                    uint32_t dextra = 0;
                    if (bs_read_bits(&bs, k_dist_extra[dsym], &dextra) != 0) return -1;
                    size_t dist = (size_t)k_dist_base[dsym] + (size_t)dextra;
                    if (dist == 0 || dist > out_pos) return -1;

                    for (size_t k = 0; k < match_len; ++k) {
                        if (out_pos < dst_cap) {
                            dst[out_pos] = dst[out_pos - dist];
                        }
                        out_pos++;
                    }
                }
                if (out_pos >= dst_cap && bfinal) {
                    /* Destination filled cleanly */
                }
            }
        } else {
            return -1;
        }
    } while (!bfinal && out_pos < dst_cap);

    if (out_written) *out_written = (out_pos <= dst_cap) ? out_pos : dst_cap;
    return 0;
}

int bbios_zlib_decompress_buffer(
    const uint8_t *src,
    size_t         src_len,
    uint8_t       *dst,
    size_t         dst_capacity,
    size_t        *out_written
) {
    if (!src || !dst || src_len < 2) return -1;
    /* Check RFC-1950 2-byte zlib header (CMF/FLG mod 31 == 0, CM == 8) */
    uint16_t cmf_flg = (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
    if ((src[0] & 0x0FU) == 8U && (cmf_flg % 31U) == 0U) {
        size_t hdr_len = ((src[1] & 0x20U) != 0U) ? 6U : 2U;
        if (src_len > hdr_len &&
            inflate_raw_deflate(src + hdr_len, src_len - hdr_len, dst, dst_capacity, out_written) == 0) {
            return 0;
        }
    }
    return inflate_raw_deflate(src, src_len, dst, dst_capacity, out_written);
}

/* =========================================================================
 * 2. Imported Orbis STT_OBJECT Globals Arena
 * ========================================================================= */

typedef struct bbios_data_global_slot {
    bool     used;
    char     nid[16];
    uint8_t *slot_ptr;
} bbios_data_global_slot_t;

static uint8_t                 *g_imported_data_arena = NULL;
static bbios_data_global_slot_t g_data_slots[BBIOS_MAX_DATA_SLOTS];
static size_t                   g_data_slot_count = 0;

void bbios_relocator_reset(void) {
    if (g_imported_data_arena != NULL) {
        bbios_unmap_memory(g_imported_data_arena, BBIOS_DATA_ARENA_BYTES);
        g_imported_data_arena = NULL;
    }
    memset(g_data_slots, 0, sizeof(g_data_slots));
    g_data_slot_count = 0;
}

static uint8_t *resolve_or_alloc_imported_data_object(const char *nid) {
    if (!g_imported_data_arena) {
        g_imported_data_arena = (uint8_t *)bbios_map_flexible_memory(
            NULL,
            BBIOS_DATA_ARENA_BYTES,
            BBIOS_PROT_READ | BBIOS_PROT_WRITE /* Zero PROT_EXEC */
        );
        if (!g_imported_data_arena) {
            return NULL;
        }
        memset(g_imported_data_arena, 0, BBIOS_DATA_ARENA_BYTES);
    }

    for (size_t i = 0; i < g_data_slot_count; ++i) {
        if (g_data_slots[i].used && strcmp(g_data_slots[i].nid, nid) == 0) {
            return g_data_slots[i].slot_ptr;
        }
    }

    if (g_data_slot_count >= BBIOS_MAX_DATA_SLOTS) {
        return g_imported_data_arena;
    }

    uint8_t *slot = g_imported_data_arena + (g_data_slot_count * BBIOS_DATA_SLOT_STRIDE);
    memset(slot, 0, BBIOS_DATA_SLOT_STRIDE);

    /* Authentic initializers for PS4 Orbis / Dinkumware libc & libkernel globals */
    if (strcmp(nid, "ZT4ODD2Ts9o") == 0 || /* Need_sceLibcInternal */
        strcmp(nid, "P330P3dFF68") == 0) { /* Need_sceLibc */
        *(uint64_t *)(void *)slot = 1ULL;
    } else if (strcmp(nid, "f7uOxY9mM1U") == 0) { /* __stack_chk_guard */
        *(uint64_t *)(void *)slot = 0x595E9FBD94FDA766ULL;
    } else if (strcmp(nid, "1TDo-ImqkJc") == 0 || /* _Stdin  */
               strcmp(nid, "2sWzhYqFH4E") == 0 || /* _Stdout */
               strcmp(nid, "H8AprKeZtNg") == 0) { /* _Stderr */
        /* Point FILE* global at writable in-slot stream struct [slot + 16] */
        *(uint64_t *)(void *)slot = (uint64_t)(uintptr_t)(slot + 16U);
    }

    g_data_slots[g_data_slot_count].used = true;
    snprintf(g_data_slots[g_data_slot_count].nid, sizeof(g_data_slots[0].nid), "%s", nid);
    g_data_slots[g_data_slot_count].slot_ptr = slot;
    g_data_slot_count++;
    return slot;
}

/* =========================================================================
 * 3. Orbis Symbol Name (`<NID>#<lib_id>#<mod_id>`) & Section Payload Reader
 * ========================================================================= */

static int orbis_b64_char_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '-') return 63;
    return -1;
}

static bool decode_orbis_tag_id(const char *s, size_t len, uint16_t *out_id) {
    if (len == 0) return false;
    uint32_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        int v = orbis_b64_char_val(s[i]);
        if (v < 0) return false;
        acc = (acc << 6) | (uint32_t)v;
    }
    *out_id = (uint16_t)acc;
    return true;
}

typedef struct bbios_import_id_entry {
    bool        valid;
    uint16_t    id;
    const char *name;
} bbios_import_id_entry_t;

static const char *lookup_id_name(const bbios_import_id_entry_t *tab, size_t count, uint16_t id) {
    for (size_t i = 0; i < count; ++i) {
        if (tab[i].valid && tab[i].id == id) {
            return tab[i].name;
        }
    }
    return NULL;
}

static void decode_orbis_symbol(
    const char                    *raw_sym,
    const bbios_import_id_entry_t *mod_tab,
    size_t                         mod_count,
    const bbios_import_id_entry_t *lib_tab,
    size_t                         lib_count,
    char                          *out_nid,
    size_t                         out_nid_sz,
    const char                   **out_module_name
) {
    out_nid[0] = '\0';
    *out_module_name = "unknown";
    if (!raw_sym || raw_sym[0] == '\0') return;

    const char *h1 = NULL;
    const char *h2 = NULL;
    for (const char *p = raw_sym; *p != '\0'; ++p) {
        if (*p == '#') {
            if (!h1) h1 = p;
            else if (!h2) { h2 = p; break; }
        }
    }

    size_t nid_len = h1 ? (size_t)(h1 - raw_sym) : strlen(raw_sym);
    if (nid_len >= out_nid_sz) nid_len = out_nid_sz - 1;
    memcpy(out_nid, raw_sym, nid_len);
    out_nid[nid_len] = '\0';

    const char *lib_name = NULL;
    const char *mod_name = NULL;

    if (h1 != NULL) {
        const char *lib_str = h1 + 1;
        size_t lib_len = h2 ? (size_t)(h2 - lib_str) : strlen(lib_str);
        uint16_t lib_id = 0;
        if (decode_orbis_tag_id(lib_str, lib_len, &lib_id)) {
            lib_name = lookup_id_name(lib_tab, lib_count, lib_id);
        }
    }
    if (h2 != NULL) {
        const char *mod_str = h2 + 1;
        size_t mod_len = strlen(mod_str);
        uint16_t mod_id = 0;
        if (decode_orbis_tag_id(mod_str, mod_len, &mod_id)) {
            mod_name = lookup_id_name(mod_tab, mod_count, mod_id);
        }
    }

    if (mod_name && mod_name[0] != '\0') {
        *out_module_name = mod_name;
    } else if (lib_name && lib_name[0] != '\0') {
        *out_module_name = lib_name;
    }
}

static int reloc_fseek64(FILE *fp, uint64_t off) {
#if defined(_WIN32)
    return _fseeki64(fp, (__int64)off, SEEK_SET);
#else
    return fseeko(fp, (off_t)off, SEEK_SET);
#endif
}

static uint8_t *read_phdr_blob(
    FILE                         *fp,
    bool                          is_fself,
    const bbios_reloc_self_seg_t *self_segs,
    uint16_t                      num_self_segs,
    const bbios_reloc_phdr_t     *phdrs,
    uint16_t                      ph_idx,
    const uint8_t                *parent_dynlib_buf,
    int                           parent_dynlib_ph_idx
) {
    const bbios_reloc_phdr_t *ph = &phdrs[ph_idx];
    if (ph->p_filesz == 0) return NULL;

    if (!is_fself) {
        uint8_t *buf = (uint8_t *)malloc((size_t)ph->p_filesz);
        if (!buf) return NULL;
        if (reloc_fseek64(fp, ph->p_offset) != 0 ||
            fread(buf, 1, (size_t)ph->p_filesz, fp) != (size_t)ph->p_filesz) {
            free(buf);
            return NULL;
        }
        return buf;
    }

    /* 1. Check direct FSELF blocked segment matching ph_idx */
    for (uint16_t s = 0; s < num_self_segs; ++s) {
        uint64_t sf = self_segs[s].flags;
        if ((sf & BBIOS_FSELF_SF_BLOCKED) != 0 &&
            (sf & BBIOS_FSELF_SF_DIGESTS) == 0 &&
            ((sf >> 20) & 0xFFFULL) == (uint64_t)ph_idx) {
            bool deflated = ((sf & BBIOS_FSELF_SF_DEFLATED) != 0 &&
                             self_segs[s].compressed_size != self_segs[s].uncompressed_size);
            size_t out_sz = (size_t)ph->p_filesz;
            uint8_t *out_buf = (uint8_t *)malloc(out_sz);
            if (!out_buf) return NULL;

            if (deflated) {
                size_t csz = (size_t)self_segs[s].compressed_size;
                uint8_t *cbuf = (uint8_t *)malloc(csz);
                if (!cbuf) { free(out_buf); return NULL; }
                bool ok = (reloc_fseek64(fp, self_segs[s].offset) == 0 &&
                           fread(cbuf, 1, csz, fp) == csz);
                size_t written = 0;
                if (ok) {
                    ok = (bbios_zlib_decompress_buffer(cbuf, csz, out_buf, out_sz, &written) == 0);
                }
                free(cbuf);
                if (!ok) { free(out_buf); return NULL; }
                return out_buf;
            } else {
                if (reloc_fseek64(fp, self_segs[s].offset) != 0 ||
                    fread(out_buf, 1, out_sz, fp) != out_sz) {
                    free(out_buf);
                    return NULL;
                }
                return out_buf;
            }
        }
    }

    /* 2. Check sub-slice containment inside PT_SCE_DYNLIBDATA (e.g. PT_DYNAMIC in Bloodborne FSELF) */
    if (parent_dynlib_buf != NULL && parent_dynlib_ph_idx >= 0) {
        const bbios_reloc_phdr_t *dph = &phdrs[parent_dynlib_ph_idx];
        if (dph->p_offset <= ph->p_offset &&
            ph->p_offset + ph->p_filesz <= dph->p_offset + dph->p_filesz) {
            uint64_t rel = ph->p_offset - dph->p_offset;
            uint8_t *sub = (uint8_t *)malloc((size_t)ph->p_filesz);
            if (!sub) return NULL;
            memcpy(sub, parent_dynlib_buf + rel, (size_t)ph->p_filesz);
            return sub;
        }
    }

    return NULL;
}

/* =========================================================================
 * 4. Apply DT_SCE_RELA & DT_SCE_JMPREL Relocations
 * ========================================================================= */

static int apply_rela_table(
    const uint8_t                 *rela_bytes,
    uint64_t                       rela_size,
    uint64_t                       rela_ent,
    bool                           is_jmprel_table,
    const uint8_t                 *sym_bytes,
    uint64_t                       sym_size,
    uint64_t                       sym_ent,
    const char                    *strtab,
    uint64_t                       strtab_sz,
    const bbios_import_id_entry_t *mod_tab,
    size_t                         mod_count,
    const bbios_import_id_entry_t *lib_tab,
    size_t                         lib_count,
    const bbios_eboot_image_info_t *img,
    uint64_t                       base_vaddr,
    bbios_reloc_stats_t           *stats
) {
    if (!rela_bytes || rela_size == 0 || rela_ent < sizeof(bbios_elf64_rela_t)) {
        return 0;
    }

    uint64_t count    = rela_size / rela_ent;
    uint64_t num_syms = (sym_bytes && sym_ent >= sizeof(bbios_elf64_sym_t)) ? (sym_size / sym_ent) : 0;
    uint64_t host_base_u64 = (uint64_t)(uintptr_t)img->image_base;
    uint64_t tls_aligned   = ((img->tls_memsz > 0 ? img->tls_memsz : BBIOS_DEFAULT_TLS_MEMSZ) + 15ULL) & ~15ULL;

    for (uint64_t i = 0; i < count; ++i) {
        bbios_elf64_rela_t rel;
        memcpy(&rel, rela_bytes + i * rela_ent, sizeof(rel));

        uint32_t r_type  = (uint32_t)(rel.r_info & 0xFFFFFFFFULL);
        uint32_t sym_idx = (uint32_t)(rel.r_info >> 32);

        if (r_type == BBIOS_R_X86_64_NONE) {
            continue;
        }
        if (rel.r_offset < base_vaddr) {
            return BBIOS_LOAD_ERR_FORMAT;
        }
        uint64_t target_rva = rel.r_offset - base_vaddr;
        if (target_rva + sizeof(uint64_t) > img->image_span_bytes) {
            return BBIOS_LOAD_ERR_FORMAT;
        }
        uint64_t *patch_slot = (uint64_t *)(void *)(img->image_base + target_rva);

        if (r_type == BBIOS_R_X86_64_RELATIVE) {
            int64_t rel_rva = rel.r_addend - (int64_t)base_vaddr;
            *patch_slot = host_base_u64 + (uint64_t)rel_rva;
            stats->rela_applied++;
            continue;
        }

        bbios_elf64_sym_t sym;
        memset(&sym, 0, sizeof(sym));
        if (sym_idx < num_syms) {
            memcpy(&sym, sym_bytes + (uint64_t)sym_idx * sym_ent, sizeof(sym));
        }

        if (r_type == BBIOS_R_X86_64_DTPMOD64) {
            *patch_slot = 1ULL;
            stats->rela_applied++;
            continue;
        }
        if (r_type == BBIOS_R_X86_64_DTPOFF64) {
            *patch_slot = sym.st_value + (uint64_t)rel.r_addend;
            stats->rela_applied++;
            continue;
        }
        if (r_type == BBIOS_R_X86_64_TPOFF64) {
            int64_t tpoff = (int64_t)sym.st_value + rel.r_addend - (int64_t)tls_aligned;
            *patch_slot = (uint64_t)tpoff;
            stats->rela_applied++;
            continue;
        }

        if (r_type == BBIOS_R_X86_64_64 ||
            r_type == BBIOS_R_X86_64_GLOB_DAT ||
            r_type == BBIOS_R_X86_64_JUMP_SLOT) {

            if (sym.st_shndx != 0 || sym.st_value != 0) {
                uint64_t sym_rva = (sym.st_value >= base_vaddr) ? (sym.st_value - base_vaddr) : sym.st_value;
                *patch_slot = host_base_u64 + sym_rva + (uint64_t)rel.r_addend;
            } else {
                const char *raw_name = (strtab && sym.st_name < strtab_sz) ? (strtab + sym.st_name) : "";
                char        nid[32];
                const char *mod_name = "unknown";
                decode_orbis_symbol(
                    raw_name,
                    mod_tab, mod_count,
                    lib_tab, lib_count,
                    nid, sizeof(nid),
                    &mod_name
                );

                uint8_t st_type = sym.st_info & 0x0FU;
                if (r_type != BBIOS_R_X86_64_JUMP_SLOT && st_type == BBIOS_STT_OBJECT) {
                    uint8_t *obj_slot = resolve_or_alloc_imported_data_object(nid);
                    if (!obj_slot) return BBIOS_LOAD_ERR_NOMEM;
                    *patch_slot = (uint64_t)(uintptr_t)obj_slot + (uint64_t)rel.r_addend;
                    stats->data_globals_bound++;
                } else {
                    bool was_stubbed = false;
                    uint64_t tramp = bbios_hle_resolve_or_stub_nid_ex(mod_name, nid, &was_stubbed);
                    if (tramp == 0) return BBIOS_LOAD_ERR_NOMEM;
                    if (was_stubbed) {
                        stats->auto_stubbed_nids++;
                    }
                    *patch_slot = tramp + (uint64_t)rel.r_addend;
                }
            }

            if (is_jmprel_table) {
                stats->jmprel_bound++;
            } else {
                stats->rela_applied++;
            }
            continue;
        }
    }

    return 0;
}

int bbios_relocate_loaded_eboot(const char *eboot_path, bbios_reloc_stats_t *out_stats) {
    bbios_reloc_stats_t local_stats;
    memset(&local_stats, 0, sizeof(local_stats));
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }

    bbios_eboot_image_info_t img;
    if (!eboot_path || bbios_get_loaded_eboot_info(&img) != 0 || img.image_base == NULL) {
        return BBIOS_LOAD_ERR_IO;
    }

    FILE *fp = fopen(eboot_path, "rb");
    if (!fp) {
        return BBIOS_LOAD_ERR_IO;
    }

    uint8_t magic[4] = {0};
    if (fread(magic, 1, 4, fp) != 4) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bool is_fself = false;
    uint16_t num_self_segs = 0;
    uint64_t elf_off = 0;
    bbios_reloc_self_seg_t self_segs[BBIOS_MAX_SELF_SEGS];
    memset(self_segs, 0, sizeof(self_segs));

    if (magic[0] == 0x4F && magic[1] == 0x15 && magic[2] == 0x3D && magic[3] == 0x1D) {
        is_fself = true;
        bbios_reloc_self_hdr_t shdr;
        if (reloc_fseek64(fp, 0) != 0 || fread(&shdr, 1, sizeof(shdr), fp) != sizeof(shdr) ||
            shdr.num_segments == 0 || shdr.num_segments > BBIOS_MAX_SELF_SEGS) {
            fclose(fp);
            return BBIOS_LOAD_ERR_FORMAT;
        }
        num_self_segs = shdr.num_segments;
        if (fread(self_segs, sizeof(bbios_reloc_self_seg_t), num_self_segs, fp) != num_self_segs) {
            fclose(fp);
            return BBIOS_LOAD_ERR_FORMAT;
        }
        for (uint16_t s = 0; s < num_self_segs; ++s) {
            if ((self_segs[s].flags & BBIOS_FSELF_SF_ENCRYPTED) != 0) {
                fclose(fp);
                return BBIOS_LOAD_ERR_ENCRYPTED_SELF;
            }
        }
        elf_off = sizeof(bbios_reloc_self_hdr_t) +
                  (uint64_t)num_self_segs * sizeof(bbios_reloc_self_seg_t);
    } else if (!(magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F')) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bbios_reloc_ehdr_t ehdr;
    if (reloc_fseek64(fp, elf_off) != 0 || fread(&ehdr, 1, sizeof(ehdr), fp) != sizeof(ehdr) ||
        ehdr.e_machine != BBIOS_EM_X86_64 || ehdr.e_phnum == 0 || ehdr.e_phnum > BBIOS_MAX_ELF_PHDRS) {
        fclose(fp);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bbios_reloc_phdr_t phdrs[BBIOS_MAX_ELF_PHDRS];
    memset(phdrs, 0, sizeof(phdrs));
    int dyn_ph_idx    = -1;
    int dynlib_ph_idx = -1;

    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        uint64_t poff = elf_off + ehdr.e_phoff + (uint64_t)i * ehdr.e_phentsize;
        if (reloc_fseek64(fp, poff) != 0 ||
            fread(&phdrs[i], 1, sizeof(bbios_reloc_phdr_t), fp) != sizeof(bbios_reloc_phdr_t)) {
            fclose(fp);
            return BBIOS_LOAD_ERR_FORMAT;
        }
        if (phdrs[i].p_type == BBIOS_PT_DYNAMIC)        dyn_ph_idx    = (int)i;
        if (phdrs[i].p_type == BBIOS_PT_SCE_DYNLIBDATA) dynlib_ph_idx = (int)i;
    }

    /* If image has no PT_DYNAMIC at all (static minimal ELF), succeed cleanly */
    if (dyn_ph_idx < 0) {
        fclose(fp);
        if (out_stats) *out_stats = local_stats;
        return BBIOS_LOAD_OK;
    }

    uint8_t *dynlib_buf = NULL;
    uint64_t dynlib_len = 0;
    if (dynlib_ph_idx >= 0) {
        dynlib_buf = read_phdr_blob(fp, is_fself, self_segs, num_self_segs, phdrs, (uint16_t)dynlib_ph_idx, NULL, -1);
        dynlib_len = phdrs[dynlib_ph_idx].p_filesz;
    }

    uint8_t *dyn_buf = read_phdr_blob(
        fp, is_fself, self_segs, num_self_segs, phdrs,
        (uint16_t)dyn_ph_idx, dynlib_buf, dynlib_ph_idx
    );
    uint64_t dyn_len = phdrs[dyn_ph_idx].p_filesz;
    fclose(fp);

    uint64_t base_vaddr = bbios_get_loaded_eboot_base_vaddr();

    /* Fallback if PT_DYNAMIC is mapped inside PT_LOAD image_base */
    if (!dyn_buf && phdrs[dyn_ph_idx].p_vaddr >= base_vaddr) {
        uint64_t drva = phdrs[dyn_ph_idx].p_vaddr - base_vaddr;
        if (drva + dyn_len <= img.image_span_bytes) {
            dyn_buf = (uint8_t *)malloc((size_t)dyn_len);
            if (dyn_buf) memcpy(dyn_buf, img.image_base + drva, (size_t)dyn_len);
        }
    }

    if (!dyn_buf) {
        free(dynlib_buf);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    bool     use_sce_dynlib = (dynlib_buf != NULL);
    uint64_t strtab_off = 0, strtab_sz = 0;
    uint64_t symtab_off = 0, symtab_sz = 0, syment_sz = sizeof(bbios_elf64_sym_t);
    uint64_t jmprel_off = 0, jmprel_sz = 0;
    uint64_t rela_off   = 0, rela_sz   = 0, relaent_sz = sizeof(bbios_elf64_rela_t);

    uint64_t raw_mod_tags[BBIOS_MAX_IMPORT_IDS];
    uint64_t raw_lib_tags[BBIOS_MAX_IMPORT_IDS];
    size_t   raw_mod_cnt = 0;
    size_t   raw_lib_cnt = 0;

    for (uint64_t pos = 0; pos + sizeof(bbios_elf64_dyn_t) <= dyn_len; pos += sizeof(bbios_elf64_dyn_t)) {
        bbios_elf64_dyn_t d;
        memcpy(&d, dyn_buf + pos, sizeof(d));
        if (d.d_tag == BBIOS_DT_NULL) break;

        switch (d.d_tag) {
            case BBIOS_DT_SCE_STRTAB:  strtab_off = d.d_val; use_sce_dynlib = true; break;
            case BBIOS_DT_SCE_STRSZ:   strtab_sz  = d.d_val; break;
            case BBIOS_DT_SCE_SYMTAB:  symtab_off = d.d_val; use_sce_dynlib = true; break;
            case BBIOS_DT_SCE_SYMENT:  if (d.d_val > 0) syment_sz = d.d_val; break;
            case BBIOS_DT_SCE_SYMTABSZ:symtab_sz  = d.d_val; break;
            case BBIOS_DT_SCE_JMPREL:  jmprel_off = d.d_val; use_sce_dynlib = true; break;
            case BBIOS_DT_SCE_PLTRELSZ:jmprel_sz  = d.d_val; break;
            case BBIOS_DT_SCE_RELA:    rela_off   = d.d_val; use_sce_dynlib = true; break;
            case BBIOS_DT_SCE_RELASZ:  rela_sz    = d.d_val; break;
            case BBIOS_DT_SCE_RELAENT: if (d.d_val > 0) relaent_sz = d.d_val; break;
            case BBIOS_DT_SCE_IMPORT_MODULE:
                if (raw_mod_cnt < BBIOS_MAX_IMPORT_IDS) raw_mod_tags[raw_mod_cnt++] = d.d_val;
                break;
            case BBIOS_DT_SCE_IMPORT_LIB:
                if (raw_lib_cnt < BBIOS_MAX_IMPORT_IDS) raw_lib_tags[raw_lib_cnt++] = d.d_val;
                break;
            /* Standard ELF64 fallback tags for non-SCE test images */
            case BBIOS_DT_STRTAB:   if (!use_sce_dynlib) strtab_off = d.d_val; break;
            case BBIOS_DT_STRSZ:    if (strtab_sz == 0)  strtab_sz  = d.d_val; break;
            case BBIOS_DT_SYMTAB:   if (!use_sce_dynlib) symtab_off = d.d_val; break;
            case BBIOS_DT_SYMENT:   if (d.d_val > 0)     syment_sz  = d.d_val; break;
            case BBIOS_DT_JMPREL:   if (!use_sce_dynlib) jmprel_off = d.d_val; break;
            case BBIOS_DT_PLTRELSZ: if (jmprel_sz == 0)  jmprel_sz  = d.d_val; break;
            case BBIOS_DT_RELA:     if (!use_sce_dynlib) rela_off   = d.d_val; break;
            case BBIOS_DT_RELASZ:   if (rela_sz == 0)    rela_sz    = d.d_val; break;
            case BBIOS_DT_RELAENT:  if (d.d_val > 0)     relaent_sz = d.d_val; break;
            default: break;
        }
    }

    const uint8_t *blob_base = use_sce_dynlib ? dynlib_buf : img.image_base;
    uint64_t       blob_len  = use_sce_dynlib ? dynlib_len : img.image_span_bytes;

    if (!blob_base) {
        free(dyn_buf);
        free(dynlib_buf);
        return BBIOS_LOAD_ERR_FORMAT;
    }

    if (!use_sce_dynlib) {
        if (strtab_off >= base_vaddr) strtab_off -= base_vaddr;
        if (symtab_off >= base_vaddr) symtab_off -= base_vaddr;
        if (jmprel_off >= base_vaddr) jmprel_off -= base_vaddr;
        if (rela_off   >= base_vaddr) rela_off   -= base_vaddr;
        if (symtab_sz == 0 && strtab_off > symtab_off) {
            symtab_sz = strtab_off - symtab_off;
        }
    }

    const char *strtab = (strtab_off + strtab_sz <= blob_len)
        ? (const char *)(blob_base + strtab_off)
        : NULL;

    bbios_import_id_entry_t mod_tab[BBIOS_MAX_IMPORT_IDS];
    bbios_import_id_entry_t lib_tab[BBIOS_MAX_IMPORT_IDS];
    memset(mod_tab, 0, sizeof(mod_tab));
    memset(lib_tab, 0, sizeof(lib_tab));

    for (size_t i = 0; i < raw_mod_cnt; ++i) {
        uint32_t noff = (uint32_t)(raw_mod_tags[i] & 0xFFFFFFFFULL);
        if (strtab && noff < strtab_sz) {
            mod_tab[i].valid = true;
            mod_tab[i].id    = (uint16_t)(raw_mod_tags[i] >> 48);
            mod_tab[i].name  = strtab + noff;
        }
    }
    for (size_t i = 0; i < raw_lib_cnt; ++i) {
        uint32_t noff = (uint32_t)(raw_lib_tags[i] & 0xFFFFFFFFULL);
        if (strtab && noff < strtab_sz) {
            lib_tab[i].valid = true;
            lib_tab[i].id    = (uint16_t)(raw_lib_tags[i] >> 48);
            lib_tab[i].name  = strtab + noff;
        }
    }

    const uint8_t *sym_bytes = (symtab_sz > 0 && symtab_off + symtab_sz <= blob_len)
        ? (blob_base + symtab_off)
        : NULL;

    bbios_relocator_reset();

    int rc = 0;
    if (rela_sz > 0) {
        if (rela_off + rela_sz > blob_len) {
            rc = BBIOS_LOAD_ERR_FORMAT;
        } else {
            rc = apply_rela_table(
                blob_base + rela_off, rela_sz, relaent_sz, false,
                sym_bytes, symtab_sz, syment_sz,
                strtab, strtab_sz,
                mod_tab, raw_mod_cnt, lib_tab, raw_lib_cnt,
                &img, base_vaddr, &local_stats
            );
        }
    }

    if (rc == 0 && jmprel_sz > 0) {
        if (jmprel_off + jmprel_sz > blob_len) {
            rc = BBIOS_LOAD_ERR_FORMAT;
        } else {
            rc = apply_rela_table(
                blob_base + jmprel_off, jmprel_sz, relaent_sz, true,
                sym_bytes, symtab_sz, syment_sz,
                strtab, strtab_sz,
                mod_tab, raw_mod_cnt, lib_tab, raw_lib_cnt,
                &img, base_vaddr, &local_stats
            );
        }
    }

    /* Refresh main-thread TLS .tdata template if any R_X86_64_RELATIVE touched TLS template area */
    if (rc == 0 && img.initial_fs_base != 0 && img.tls_filesz > 0 && img.tls_vaddr >= base_vaddr) {
        uint64_t tpl_rva   = img.tls_vaddr - base_vaddr;
        uint64_t tls_memsz = (img.tls_memsz > 0) ? img.tls_memsz : BBIOS_DEFAULT_TLS_MEMSZ;
        if (tpl_rva + img.tls_filesz <= img.image_span_bytes && img.tls_filesz <= tls_memsz) {
            uint8_t *tcb_ptr = (uint8_t *)(uintptr_t)img.initial_fs_base;
            memcpy(tcb_ptr - tls_memsz, img.image_base + tpl_rva, (size_t)img.tls_filesz);
        }
    }

    free(dyn_buf);
    free(dynlib_buf);

    if (rc == 0 && out_stats) {
        *out_stats = local_stats;
    }
    return rc;
}
