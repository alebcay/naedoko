// Generates the golden GVariant fixtures used by parser/golden_objects_test.go.
//
// Build and run (requires GLib >= 2.60):
//
//   cc -o gen_golden gen_golden.c $(pkg-config --cflags --libs glib-2.0)
//   ./gen_golden > golden.inc
//
// The output is a Go file fragment with hex constants. Integer payloads are
// big-endian per OSTree's convention (see docs/ostree-format-reference.md).
//
// With "--random <count> <seed> <outdir>" the generator instead writes
// random GVariant trees for the print differential test: for each value,
// random-<i>.gv holds the serialised bytes, random-<i>.type the type
// string and random-<i>.print the one-line g_variant_print output with
// default flags.
#include <glib.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_hex(const char *name, GVariant *v) {
    gsize n = g_variant_get_size(v);
    gconstpointer d = g_variant_get_data(v);
    printf("const %s =\n\t\"", name);
    for (gsize i = 0; i < n; i++) {
        if (i > 0 && i % 16 == 0) printf("\" +\n\t\"");
        printf("%02x", ((const guint8 *)d)[i]);
    }
    printf("\"\n\n");
}

static void print_hash(const char *name, const guint8 hash[32]) {
    printf("const %s = \"", name);
    for (int i = 0; i < 32; i++) printf("%02x", hash[i]);
    printf("\"\n\n");
}

static guint8 *sha256_of(GVariant *v) {
    gsize n = g_variant_get_size(v);
    gconstpointer d = g_variant_get_data(v);
    gchar *hex = g_compute_checksum_for_data(G_CHECKSUM_SHA256, d, n);
    static guint8 out[32];
    for (int i = 0; i < 32; i++) {
        guint x;
        sscanf(hex + 2 * i, "%2x", &x);
        out[i] = (guint8)x;
    }
    g_free(hex);
    return out;
}

static GVariant *file_entry(const char *name, const guint8 hash[32]) {
    GVariantBuilder t;
    g_variant_builder_init(&t, G_VARIANT_TYPE("(say)"));
    g_variant_builder_add(&t, "s", name);
    g_variant_builder_add_value(&t, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, hash, 32, 1));
    return g_variant_builder_end(&t);
}

static GVariant *dir_entry(const char *name, const guint8 tree[32], const guint8 meta[32]) {
    GVariantBuilder t;
    g_variant_builder_init(&t, G_VARIANT_TYPE("(sayay)"));
    g_variant_builder_add(&t, "s", name);
    g_variant_builder_add_value(&t, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, tree, 32, 1));
    g_variant_builder_add_value(&t, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, meta, 32, 1));
    return g_variant_builder_end(&t);
}

static GVariant *dirtree(GVariant *files /*a(say)*/, GVariant *dirs /*a(sayay)*/) {
    GVariantBuilder t;
    g_variant_builder_init(&t, G_VARIANT_TYPE("(a(say)a(sayay))"));
    g_variant_builder_add_value(&t, files);
    g_variant_builder_add_value(&t, dirs);
    return g_variant_builder_end(&t);
}

static GVariant *dirmeta(guint32 uid, guint32 gid, guint32 mode, GVariant *xattrs) {
    GVariantBuilder t;
    g_variant_builder_init(&t, G_VARIANT_TYPE("(uuua(ayay))"));
    g_variant_builder_add(&t, "u", GUINT32_TO_BE(uid));
    g_variant_builder_add(&t, "u", GUINT32_TO_BE(gid));
    g_variant_builder_add(&t, "u", GUINT32_TO_BE(mode));
    g_variant_builder_add_value(&t, xattrs);
    return g_variant_builder_end(&t);
}

static GVariant *empty_xattrs(void) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a(ayay)"));
    return g_variant_builder_end(&b);
}

static GVariant *selinux_xattr(const char *value) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a(ayay)"));
    GVariantBuilder e;
    g_variant_builder_init(&e, G_VARIANT_TYPE("(ayay)"));
    g_variant_builder_add_value(&e, g_variant_new_bytestring("security.selinux"));
    g_variant_builder_add_value(&e, g_variant_new_bytestring(value));
    g_variant_builder_add_value(&b, g_variant_builder_end(&e));
    return g_variant_builder_end(&b);
}

/* --random mode: random GVariant trees for the print differential. */

/* The top-level type pool. "(a{sv}say)" parses as (a{sv}, s, ay). */
static const char *const random_pool[] = {
    "b", "y", "n", "q", "i", "u", "x", "t", "d", "s",
    "ay", "as", "a{sv}", "v", "ms", "mi", "(is)", "(a{sv}say)",
};

/* Types a nested variant may hold. g_variant_print writes a maybe
   under a variant with its full type string ("<@ms nothing>"), and a
   Nothing carries no element type into the decoder under test, so
   the corpus keeps maybes out of nested positions. Top-level maybes
   still cover the nothing and just paths. */
static const char *const nested_pool[] = {
    "b", "y", "n", "q", "i", "u", "x", "t", "d", "s",
    "ay", "as", "a{sv}", "v", "(is)", "(a{sv}say)",
};

/* Types that nest no further; the pool at the depth cap. */
static const char *const leaf_pool[] = {
    "b", "y", "n", "q", "i", "u", "x", "t", "d", "s",
    "ay", "as", "(is)",
};

/* The deepest nesting level below the top-level value. */
#define MAX_NESTING_DEPTH 5

#define POOL_COUNT(a) ((gint)(sizeof (a) / sizeof ((a)[0])))

/* Newline-free alphabet for `s` values. The specials are frequent
   enough that seed 1 covers the quote choice and the escapes. */
static gchar random_char(GRand *rand) {
    static const char specials[] = " '\"\\";
    if (g_rand_int_range(rand, 0, 4) == 0)
        return specials[g_rand_int_range(rand, 0, (gint)(sizeof specials - 1))];
    static const char plain[] =
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789-_.";
    return plain[g_rand_int_range(rand, 0, (gint)(sizeof plain - 1))];
}

static gchar *random_string(GRand *rand) {
    gsize len = (gsize)g_rand_int_range(rand, 0, 13);
    gchar *s = g_malloc(len + 1);
    for (gsize i = 0; i < len; i++)
        s[i] = random_char(rand);
    s[len] = '\0';
    return s;
}

/* Doubles drawn from a few shapes so the corpus covers the fixed and
   the e notation of g_variant_print's %.17g, the ".0" it appends to
   integral results, and the inf/nan/zero special cases. */
static gdouble random_double(GRand *rand) {
    switch (g_rand_int_range(rand, 0, 12)) {
    case 0: return g_rand_double_range(rand, -1e6, 1e6);
    case 1: return g_rand_double_range(rand, 1e-4, 1.0);
    case 2: return -g_rand_double_range(rand, 1e-4, 1.0);
    case 3: return g_rand_double_range(rand, 1e-9, 1e-6);
    case 4: return -g_rand_double_range(rand, 1e-9, 1e-6);
    case 5: return g_rand_double_range(rand, 1e17, 1e21);
    case 6: return (gdouble)g_rand_int_range(rand, -1000, 1001);
    case 7:
    case 8: return g_rand_boolean(rand) ? 0.0 : -0.0;
    case 9:
    case 10: return g_rand_boolean(rand) ? HUGE_VAL : -HUGE_VAL;
    default: return (gdouble)NAN;
    }
}

/* Covers both g_variant_print renderings of ay: the b'...' bytestring
   form, where the only NUL is the last byte, and the [0x..] array
   form. The byte pool covers the C escapes and the octal escapes of
   g_strescape, including the quotes and bytes from 0x7f up. */
static GVariant *random_ay(GRand *rand) {
    static const guint8 pool[] = {
        'a', 'b', 'c', 'z', '0', '7', 'A', 'Z', ' ', '.', '-', '_',
        '\'', '"', '\\',
        0x01, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1f,
        0x7f, 0x80, 0x9f, 0xa0, 0xfe, 0xff,
    };
    guint8 buf[8];
    gsize len = (gsize)g_rand_int_range(rand, 0, 8);
    switch (g_rand_int_range(rand, 0, 3)) {
    case 0:
        /* bytestring: payload plus one trailing NUL */
        for (gsize i = 0; i < len; i++)
            buf[i] = pool[g_rand_int_range(rand, 0, POOL_COUNT(pool))];
        buf[len] = '\0';
        return g_variant_new_bytestring((const gchar *)buf);
    case 1:
        /* arbitrary bytes, most without a trailing NUL */
        for (gsize i = 0; i < len; i++)
            buf[i] = (guint8)g_rand_int(rand);
        return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, buf, len, 1);
    default:
        /* an interior NUL keeps the array form */
        for (gsize i = 0; i < len; i++)
            buf[i] = pool[g_rand_int_range(rand, 0, POOL_COUNT(pool))];
        buf[len / 2] = 0;
        buf[len] = '\0';
        return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, buf, len + 1, 1);
    }
}

static GVariant *build_nested(GRand *rand, int depth);
static GVariant *build_value(GRand *rand, const char *type, int depth);

/* Builds an a{sv} at nesting level depth; the entry values sit one
   level deeper. */
static GVariant *build_dict(GRand *rand, int depth) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    guint n = (guint)g_rand_int_range(rand, 0, 4);
    for (guint i = 0; i < n; i++) {
        gchar *k = random_string(rand);
        g_variant_builder_add(&b, "{sv}", k, build_nested(rand, depth + 1));
        g_free(k);
    }
    return g_variant_builder_end(&b);
}

/* Builds a pool value at nesting level depth. */
static GVariant *build_value(GRand *rand, const char *type, int depth) {
    GVariantBuilder b;
    if (strcmp(type, "b") == 0)
        return g_variant_new_boolean(g_rand_boolean(rand));
    if (strcmp(type, "y") == 0)
        return g_variant_new_byte((guint8)g_rand_int_range(rand, 0, 256));
    if (strcmp(type, "n") == 0)
        return g_variant_new_int16((gint16)g_rand_int_range(rand, -32768, 32768));
    if (strcmp(type, "q") == 0)
        return g_variant_new_uint16((guint16)g_rand_int_range(rand, 0, 65536));
    if (strcmp(type, "i") == 0)
        return g_variant_new_int32((gint32)g_rand_int(rand));
    if (strcmp(type, "u") == 0)
        return g_variant_new_uint32(g_rand_int(rand));
    if (strcmp(type, "x") == 0)
        return g_variant_new_int64(((gint64)(guint32)g_rand_int(rand) << 32)
                                   | (guint32)g_rand_int(rand));
    if (strcmp(type, "t") == 0)
        return g_variant_new_uint64(((guint64)(guint32)g_rand_int(rand) << 32)
                                     | (guint32)g_rand_int(rand));
    if (strcmp(type, "d") == 0)
        return g_variant_new_double(random_double(rand));
    if (strcmp(type, "s") == 0) {
        gchar *s = random_string(rand);
        GVariant *v = g_variant_new_string(s);
        g_free(s);
        return v;
    }
    if (strcmp(type, "ay") == 0)
        return random_ay(rand);
    if (strcmp(type, "as") == 0) {
        g_variant_builder_init(&b, G_VARIANT_TYPE("as"));
        guint n = (guint)g_rand_int_range(rand, 0, 4);
        for (guint i = 0; i < n; i++) {
            gchar *s = random_string(rand);
            g_variant_builder_add(&b, "s", s);
            g_free(s);
        }
        return g_variant_builder_end(&b);
    }
    if (strcmp(type, "a{sv}") == 0)
        return build_dict(rand, depth);
    if (strcmp(type, "v") == 0)
        return g_variant_new_variant(build_nested(rand, depth + 1));
    if (strcmp(type, "ms") == 0) {
        if (g_rand_boolean(rand))
            return g_variant_new_maybe(G_VARIANT_TYPE_STRING, NULL);
        gchar *s = random_string(rand);
        GVariant *v = g_variant_new_maybe(G_VARIANT_TYPE_STRING, g_variant_new_string(s));
        g_free(s);
        return v;
    }
    if (strcmp(type, "mi") == 0) {
        if (g_rand_boolean(rand))
            return g_variant_new_maybe(G_VARIANT_TYPE_INT32, NULL);
        return g_variant_new_maybe(G_VARIANT_TYPE_INT32,
                                   g_variant_new_int32((gint32)g_rand_int(rand)));
    }
    if (strcmp(type, "(is)") == 0) {
        g_variant_builder_init(&b, G_VARIANT_TYPE("(is)"));
        g_variant_builder_add(&b, "i", (gint32)g_rand_int(rand));
        gchar *s = random_string(rand);
        g_variant_builder_add(&b, "s", s);
        g_free(s);
        return g_variant_builder_end(&b);
    }
    /* "(a{sv}say)": members a{sv}, s and ay. */
    g_variant_builder_init(&b, G_VARIANT_TYPE("(a{sv}say)"));
    g_variant_builder_add_value(&b, build_dict(rand, depth + 1));
    {
        gchar *s = random_string(rand);
        g_variant_builder_add(&b, "s", s);
        g_free(s);
    }
    g_variant_builder_add_value(&b, random_ay(rand));
    return g_variant_builder_end(&b);
}

static GVariant *build_nested(GRand *rand, int depth) {
    if (depth >= MAX_NESTING_DEPTH)
        return build_value(rand, leaf_pool[g_rand_int_range(rand, 0, POOL_COUNT(leaf_pool))], depth);
    return build_value(rand, nested_pool[g_rand_int_range(rand, 0, POOL_COUNT(nested_pool))], depth);
}

static int write_random_file(const char *outdir, const char *name, gconstpointer data, gsize size) {
    char *path = g_build_filename(outdir, name, NULL);
    FILE *f = fopen(path, "wb");
    int ok = f != NULL && fwrite(data, 1, size, f) == size && fclose(f) == 0;
    if (!ok)
        fprintf(stderr, "gen_golden: cannot write %s\n", path);
    g_free(path);
    return ok ? 0 : 1;
}

static int random_main(int count, guint32 seed, const char *outdir) {
    if (count < 0) {
        fprintf(stderr, "gen_golden: the count must not be negative\n");
        return 2;
    }
    if (g_mkdir_with_parents(outdir, 0755) != 0) {
        fprintf(stderr, "gen_golden: cannot create %s\n", outdir);
        return 1;
    }
    GRand *rand = g_rand_new_with_seed(seed);
    for (int i = 0; i < count; i++) {
        GVariant *v = build_value(rand, random_pool[g_rand_int_range(rand, 0, POOL_COUNT(random_pool))], 0);
        const char *type = g_variant_get_type_string(v);
        gchar *printed = g_variant_print(v, FALSE);
        gconstpointer data = g_variant_get_size(v) > 0 ? g_variant_get_data(v) : "";
        gsize size = g_variant_get_size(v);
        char *gv_name = g_strdup_printf("random-%d.gv", i);
        char *type_name = g_strdup_printf("random-%d.type", i);
        char *print_name = g_strdup_printf("random-%d.print", i);
        char *type_line = g_strdup_printf("%s\n", type);
        char *print_line = g_strdup_printf("%s\n", printed);
        int fail = write_random_file(outdir, gv_name, data, size)
                 | write_random_file(outdir, type_name, type_line, strlen(type_line))
                 | write_random_file(outdir, print_name, print_line, strlen(print_line));
        g_free(gv_name);
        g_free(type_name);
        g_free(print_name);
        g_free(type_line);
        g_free(print_line);
        g_free(printed);
        g_variant_unref(v);
        if (fail)
            return 1;
    }
    g_rand_free(rand);
    return 0;
}

// Note: bytestring carries a trailing NUL, which matches the format reference
// ("keys/values with trailing NUL bytes").

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "--random") == 0)
        return random_main(atoi(argv[2]), (guint32)strtoul(argv[3], NULL, 10), argv[4]);
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--random <count> <seed> <outdir>]\n", argv[0]);
        return 2;
    }

    const char content_a[] = "hello from a.txt\n";
    const char content_passwd[] = "root:x:0:0:root:/root:/bin/bash\n";
    guint8 hash_a[32], hash_passwd[32], hash_empty[32], hash_related[32];
    gchar *sha;

    sha = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guint8 *)content_a, strlen(content_a));
    for (int i = 0; i < 32; i++) { guint x; sscanf(sha + 2 * i, "%2x", &x); hash_a[i] = (guint8)x; }
    g_free(sha);
    sha = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guint8 *)content_passwd, strlen(content_passwd));
    for (int i = 0; i < 32; i++) { guint x; sscanf(sha + 2 * i, "%2x", &x); hash_passwd[i] = (guint8)x; }
    g_free(sha);
    sha = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guint8 *)"", 0);
    for (int i = 0; i < 32; i++) { guint x; sscanf(sha + 2 * i, "%2x", &x); hash_empty[i] = (guint8)x; }
    g_free(sha);
    for (int i = 0; i < 32; i++) hash_related[i] = 0xdd;

    printf("package golden\n\n// Code generated by tests/fixtures/gen_golden.c (GLib 2.90.2). DO NOT EDIT.\n// Regenerate with:\n//\n//\tcc -o gen_golden tests/fixtures/gen_golden.c $(pkg-config --cflags --libs glib-2.0)\n//\t./gen_golden > internal/testutil/golden/golden.go\n\n");

    /* .file-xattrs-link for a.txt */
    print_hex("XattrsLinkATxt", selinux_xattr("system_u:object_r:usr_t:s0"));
    /* dirmetas */
    print_hex("DirMetaRoot", dirmeta(0, 0, 0040755, empty_xattrs()));
    print_hex("DirMetaEtc", dirmeta(0, 0, 0040750, selinux_xattr("system_u:object_r:etc_t:s0")));
    print_hex("DirMetaEmpty", dirmeta(0, 0, 0040755, empty_xattrs()));

    /* dirtrees (bottom up) */
    GVariantBuilder fe;
    g_variant_builder_init(&fe, G_VARIANT_TYPE("a(say)"));
    g_variant_builder_add_value(&fe, file_entry("passwd", hash_passwd));
    GVariant *files_etc = g_variant_builder_end(&fe);
    g_variant_builder_init(&fe, G_VARIANT_TYPE("a(sayay)"));
    GVariant *dirs_etc = g_variant_builder_end(&fe);
    GVariant *tree_etc = dirtree(files_etc, dirs_etc);
    print_hex("DirTreeEtc", g_variant_ref(tree_etc));
    guint8 tree_etc_h[32]; memcpy(tree_etc_h, sha256_of(tree_etc), 32);

    g_variant_builder_init(&fe, G_VARIANT_TYPE("a(say)"));
    GVariant *files_empty = g_variant_builder_end(&fe);
    g_variant_builder_init(&fe, G_VARIANT_TYPE("a(sayay)"));
    GVariant *dirs_empty = g_variant_builder_end(&fe);
    GVariant *tree_empty = dirtree(files_empty, dirs_empty);
    print_hex("DirTreeEmpty", g_variant_ref(tree_empty));
    guint8 tree_empty_h[32]; memcpy(tree_empty_h, sha256_of(tree_empty), 32);

    /* root dirtree: files a.txt + link.txt, dirs etc + empty */
    g_variant_builder_init(&fe, G_VARIANT_TYPE("a(say)"));
    g_variant_builder_add_value(&fe, file_entry("a.txt", hash_a));
    g_variant_builder_add_value(&fe, file_entry("link.txt", hash_empty));
    GVariant *files_root = g_variant_builder_end(&fe);
    g_variant_builder_init(&fe, G_VARIANT_TYPE("a(sayay)"));
    guint8 meta_root_h[32]; memcpy(meta_root_h, sha256_of(dirmeta(0, 0, 0040755, empty_xattrs())), 32);
    guint8 meta_etc_h[32]; memcpy(meta_etc_h, sha256_of(dirmeta(0, 0, 0040750, selinux_xattr("system_u:object_r:etc_t:s0"))), 32);
    guint8 meta_empty_h[32]; memcpy(meta_empty_h, sha256_of(dirmeta(0, 0, 0040755, empty_xattrs())), 32);
    g_variant_builder_add_value(&fe, dir_entry("etc", tree_etc_h, meta_etc_h));
    g_variant_builder_add_value(&fe, dir_entry("empty", tree_empty_h, meta_empty_h));
    GVariant *dirs_root = g_variant_builder_end(&fe);
    GVariant *tree_root = dirtree(files_root, dirs_root);
    print_hex("DirTreeRoot", g_variant_ref(tree_root));
    guint8 tree_root_h[32]; memcpy(tree_root_h, sha256_of(tree_root), 32);

    print_hash("FileHashATxt", hash_a);
    print_hash("FileHashPasswd", hash_passwd);
    print_hash("FileHashEmpty", hash_empty);
    print_hash("DirTreeEtcHash", tree_etc_h);
    print_hash("DirTreeEmptyHash", tree_empty_h);
    print_hash("DirTreeRootHash", tree_root_h);
    print_hash("DirMetaRootHash", meta_root_h);
    print_hash("DirMetaEtcHash", meta_etc_h);
    print_hash("DirMetaEmptyHash", meta_empty_h);
    /* The xattrs-link alias is NOT generated: in a real
       bare-split-xattrs repository, a file's .file and
       .file-xattrs-link objects share the same object name (the hash
       of the file object). The alias models that; keep it in sync
       with the generator so regenerations preserve it. */
    printf("// In a real bare-split-xattrs repository, a file's .file and\n");
    printf("// .file-xattrs-link objects share the same object name (the hash of the\n");
    printf("// file object). The fixture models that: the link object is stored under\n");
    printf("// the file object's name.\n");
    printf("const XattrsLinkATxtHash = FileHashATxt\n\n");

    print_hash("RelatedHash", hash_related);

    /* File headers + checksums, mirroring libostree's
       _ostree_file_header_new (ostree-core.c): the header GVariant
       "(uuuus@a(ayay))" with big-endian uid/gid/mode, wrapped in
       variant_to_lenprefixed_buffer (4-byte BE size + 4 NUL bytes),
       hashed before the file content. The checksum is the .file object
       name in bare-split-xattrs repositories. */
    GVariant *fhdr_reg = g_variant_new("(uuuus@a(ayay))",
        GUINT32_TO_BE(0), GUINT32_TO_BE(0), GUINT32_TO_BE(0100644), 0, "",
        selinux_xattr("system_u:object_r:usr_t:s0"));
    GVariant *fhdr_sym = g_variant_new("(uuuus@a(ayay))",
        GUINT32_TO_BE(0), GUINT32_TO_BE(0), GUINT32_TO_BE(0120777), 0, "etc/passwd",
        empty_xattrs());

    /* helper closure via macros is ugly; just inline twice */
#define PRINT_FILE_HEADER(name, variant, extra, extra_len)                   \
    do {                                                                     \
        GVariant *_v = (variant);                                            \
        gsize _n = g_variant_get_size(_v);                                   \
        guint32 _nbe = GUINT32_TO_BE((guint32)_n);                           \
        GString *_s = g_string_new(NULL);                                    \
        g_string_append_len(_s, (char *)&_nbe, 4);                           \
        g_string_append_len(_s, "\0\0\0\0", 4);                              \
        g_string_append_len(_s, g_variant_get_data(_v), _n);                 \
        gsize _bn = _s->len;                                                 \
        const guint8 *_bd = (const guint8 *)_s->str;                         \
        printf("const %s =\n\t\"", name);                                    \
        for (gsize _i = 0; _i < _bn; _i++) {                                 \
            if (_i > 0 && _i % 16 == 0) printf("\" +\n\t\"");                 \
            printf("%02x", _bd[_i]);                                          \
        }                                                                    \
        printf("\"\n\n");                                                    \
        GChecksum *_cs = g_checksum_new(G_CHECKSUM_SHA256);                  \
        g_checksum_update(_cs, _bd, _bn);                                    \
        if ((extra_len) > 0)                                                 \
            g_checksum_update(_cs, (const guchar *)(extra), (extra_len));    \
        guint8 _digest[32];                                                  \
        gsize _dl = 32;                                                      \
        g_checksum_get_digest(_cs, _digest, &_dl);                           \
        print_hash(name "Checksum", _digest);                                \
        g_checksum_free(_cs);                                                \
        g_string_free(_s, TRUE);                                             \
    } while (0)

    PRINT_FILE_HEADER("FileHeaderReg", fhdr_reg, content_a, strlen(content_a));
    PRINT_FILE_HEADER("FileHeaderSymlink", fhdr_sym, NULL, 0);


    /* commit */
    GVariantBuilder md;
    g_variant_builder_init(&md, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&md, "{sv}", "version", g_variant_new_string("45.20261216.1"));
    g_variant_builder_add(&md, "{sv}", "ostree.bootable", g_variant_new_boolean(TRUE));
    GVariant *metadata = g_variant_builder_end(&md);

    GVariant *parent = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, (const guint8 *)"", 0, 1);

    GVariantBuilder rel, relchild;
    g_variant_builder_init(&rel, G_VARIANT_TYPE("a(say)"));
    g_variant_builder_init(&relchild, G_VARIANT_TYPE("(say)"));
    g_variant_builder_add(&relchild, "s", "example.related");
    g_variant_builder_add_value(&relchild, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, hash_related, 32, 1));
    g_variant_builder_add_value(&rel, g_variant_builder_end(&relchild));
    GVariant *related = g_variant_builder_end(&rel);

    GVariantBuilder c;
    g_variant_builder_init(&c, G_VARIANT_TYPE("(a{sv}aya(say)sstayay)"));
    g_variant_builder_add_value(&c, metadata);
    g_variant_builder_add_value(&c, parent);
    g_variant_builder_add_value(&c, related);
    g_variant_builder_add(&c, "s", "Test commit");
    g_variant_builder_add(&c, "s", "Body line one\nBody line two");
    g_variant_builder_add(&c, "t", GUINT64_TO_BE(0x1122334455667788ULL));
    g_variant_builder_add_value(&c, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, tree_root_h, 32, 1));
    g_variant_builder_add_value(&c, g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, meta_root_h, 32, 1));
    GVariant *commit = g_variant_builder_end(&c);
    print_hex("Commit", commit);
    print_hash("CommitHash", sha256_of(commit));

    return 0;
}
