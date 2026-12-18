/*
 * Shared by the example programs: make a string safe to print on one line.
 *
 * What the examples print comes from the environment or from the server —
 * discovery documents, identifiers, URLs. Printed raw, a CR or LF in one of
 * them forges extra output lines, and an ESC drives the terminal. Each control
 * byte (and DEL) is shown as `\xHH` instead; everything else is unchanged.
 *
 * Not part of the SDK: a real service escapes in its own logging layer.
 */
#ifndef AXIAM_EXAMPLE_PRINT_H
#define AXIAM_EXAMPLE_PRINT_H

#include <stdio.h>

/* Returns a pointer into one of a few rotating static buffers, so up to four
 * results can appear in a single printf(). A value too long for a buffer is
 * cut and ends in "...". NULL prints as "(null)". */
static const char *ex_printable(const char *s) {
    enum { SLOTS = 4, SLOT_LEN = 4096 };
    static char slots[SLOTS][SLOT_LEN];
    static unsigned next;
    char *out = slots[next++ % SLOTS];

    if (!s) s = "(null)";
    size_t at = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        size_t need = (*p < 0x20 || *p == 0x7f) ? 4 : 1;
        if (at + need + 4 > SLOT_LEN) { /* room for this, "..." and the NUL */
            out[at++] = '.';
            out[at++] = '.';
            out[at++] = '.';
            break;
        }
        if (need == 4) {
            snprintf(out + at, SLOT_LEN - at, "\\x%02x", *p);
        } else {
            out[at] = (char)*p;
        }
        at += need;
    }
    out[at] = '\0';
    return out;
}

#endif /* AXIAM_EXAMPLE_PRINT_H */
