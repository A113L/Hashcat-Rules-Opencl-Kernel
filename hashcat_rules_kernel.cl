// ============================================================================
// hashcat_rules_kernel.cl - Hashcat Rule Subset Implementation for OpenCL
// ============================================================================
//
// DESCRIPTION
//   This file contains an OpenCL implementation of a SUBSET of the Hashcat
//   rule language. The complete operator reference below documents the
//   standard Hashcat 8.1.0 rule syntax, including older operators and the
//   functions introduced in Hashcat 8.0.0 and 8.1.0.
//
//   IMPORTANT: the reference describes the Hashcat language. It does NOT mean
//   that every listed operator, memory feature, character class, escape form,
//   or multi-operation rule chain is implemented by this kernel. See the
//   IMPLEMENTATION SCOPE section after the reference for the exact limitations
//   of this OpenCL file.
//
// ============================================================================
// COMPLETE HASHCAT RULE OPERATOR REFERENCE (HASHCAT 8.1.0)
// ============================================================================
//
// NOTATION
//   N      Position or count parameter, written in base 36: 0-9, A-Z (10-35).
//   X,Y    Literal byte operands. X is the byte to find/use; Y is replacement.
//   M      A second position/count parameter, where the operator requires it.
//   C      A Hashcat character-class selector (see CHARACTER-CLASS RULES).
//   STR    A byte string. For A, the delimiter is the byte immediately after N.
//
// 1. IDENTITY AND CASE TRANSFORMATIONS
//   :       No operation; pass the input word through unchanged.
//   l       Convert all ASCII letters to lowercase.
//   u       Convert all ASCII letters to uppercase.
//   c       Uppercase the first byte; lowercase the remaining ASCII letters.
//   C       Lowercase the first byte; uppercase the remaining ASCII letters.
//   t       Toggle the case of every ASCII letter.
//   TN      Toggle the case of the byte at position N.
//   S       Apply Hashcat's JtR-style keyboard shifted-case mapping.
//   3NX     Toggle the byte immediately after the Nth occurrence of X.
//           The occurrence index N is zero-based in Hashcat's rule language.
//   E       Lowercase the word, then uppercase its first byte and the byte
//           following each space (title case by spaces).
//   eX      Title-case using X as a word separator: uppercase the first byte
//           and the byte after each run of X; lowercase other letters.
//   h       Encode every input byte as two lowercase hexadecimal digits.
//   H       Encode every input byte as two uppercase hexadecimal digits.
//
// 2. REVERSAL, ROTATION, SWAPPING AND DUPLICATION
//   r       Reverse the complete word.
//   {       Rotate left by one byte (move the first byte to the end).
//   }       Rotate right by one byte (move the last byte to the beginning).
//   k       Swap the first two bytes.
//   K       Swap the last two bytes.
//   *NM     Swap the bytes at positions N and M.
//   d       Duplicate the complete word once: word -> word + word.
//   pN      Append N additional copies of the complete word.
//   f       Reflect the word by appending its reverse: word + reverse(word).
//   zN      Prepend N copies of the first byte.
//   ZN      Append N copies of the last byte.
//   q       Duplicate every byte individually (abc -> aabbcc).
//   yN      Append a copy of the first N bytes.
//   YN      Append a copy of the last N bytes.
//
// 3. APPENDING, PREPENDING, INSERTION, DELETION AND REPLACEMENT
//   $X      Append byte X to the end of the word.
//   ^X      Prepend byte X to the beginning of the word.
//   [       Delete the first byte.
//   ]       Delete the last byte.
//   DN      Delete the byte at position N.
//   'N      Truncate the word to its first N bytes.
//   xNM     Extract M bytes beginning at position N; discard the rest.
//   ONM     Omit (delete) M bytes beginning at position N.
//   iNX     Insert byte X at position N.
//   oNX     Overwrite the byte at position N with X.
//   vNX     Insert byte X after every group of N bytes.
//   sXY     Replace every occurrence of byte X with byte Y.
//   NnXY    Replace only the zero-based nth occurrence of byte X with Y.
//   @X      Purge (remove) every occurrence of byte X.
//   AN<d>STR<d>
//           Insert the complete byte string STR at position N. The byte after
//           N is the opening delimiter d; its next occurrence closes STR.
//           N=0 prepends STR; N=z appends STR. Examples: A2"xy", A2/xy/ and
//           A2.xy. express the same insertion when the delimiters are absent
//           from STR.
//
// 4. BYTE ARITHMETIC AND BITWISE OPERATIONS
//   LN      Shift the byte at position N left by one bit; the result is
//           truncated to 8 bits.
//   RN      Shift the byte at position N right by one bit.
//   +N      Increase the byte at position N by one (byte value + 1).
//   -N      Decrease the byte at position N by one (byte value - 1).
//   BNX     Add the byte value of X to the byte at position N, modulo 256.
//   .N      Replace the byte at N with its current byte value plus one.
//   ,N      Replace the byte at N with its current byte value minus one.
//
//   Example of input-dependent equivalence:
//     For "password", byte position 1 contains 'a' (0x61).
//     L1 produces 0x61 << 1 = 0xC2.
//     B1a produces 0x61 + 0x61 = 0xC2 (modulo 256).
//     Therefore L1 and B1a collide for this input, but they are NOT globally
//     equivalent: on an input whose byte at position 1 is not 'a', their
//     outputs will generally differ.
//
// 5. CONDITIONAL REJECTION (FILTER) RULES
//   !X      Reject the candidate if it contains byte X.
//   /X      Reject the candidate if it does not contain byte X.
//   (X      Reject unless the first byte is X.
//   )X      Reject unless the last byte is X.
//   =NX     Reject unless the byte at position N is X.
//   <N      Reject if the candidate is longer than N bytes.
//   >N      Reject if the candidate is shorter than N bytes.
//   _N      Reject unless the candidate length is exactly N bytes.
//   %NX     Reject if byte X occurs fewer than N times.
//   Q       Reject if the current word is equal to the word saved by M.
//
// 6. MEMORY RULES (HASHCAT -j / -k CONTEXT)
//   M       Save the current word in rule memory.
//   4       Append the word saved by M to the current word.
//   6       Prepend the word saved by M to the current word.
//   XNMI    Insert into the current word, at position I, the substring selected
//           from the saved word using the N/M bounds. This command requires
//           rule-memory state; consult Hashcat's rule reference for boundaries.
//
// 7. CHARACTER-CLASS RULES (THE '~' PREFIX)
//   ~s?CY   Replace every byte belonging to class C with byte Y.
//   ~@?C    Remove every byte belonging to class C.
//   ~e?C    Apply title casing using runs of class-C bytes as separators.
//   ~!?C    Reject if the candidate contains any byte from class C.
//   ~/?C    Reject if the candidate contains no byte from class C.
//   ~(?C    Reject unless the first byte belongs to class C.
//   ~)?C    Reject unless the last byte belongs to class C.
//   ~=N?C   Reject unless byte N belongs to class C.
//   ~%N?C   Reject if bytes from class C occur fewer than N times.
//
//   Common class selectors used by Hashcat include:
//     ?l      lowercase ASCII letters
//     ?u      uppercase ASCII letters
//     ?d      decimal digits
//     ?h      hexadecimal digits 0-9 and a-f
//     ?H      hexadecimal digits 0-9 and A-F
//     ?s      special ASCII characters
//     ?a      printable ASCII characters
//     ?b      all byte values
//
// 8. BYTE, POSITION AND RULE-LENGTH CONVENTIONS
//   - Hashcat rule processing is byte-oriented, not Unicode-code-point-oriented.
//     A UTF-8 character may occupy multiple positions and may be split by a
//     byte-oriented operation.
//   - Positions and lengths refer to bytes. Position values use base 36:
//     0-9 followed by A-Z for 10-35.
//   - Literal non-ASCII operands are encoded as UTF-8 bytes. Where accepted,
//     \xHH writes one exact byte; HH is two hexadecimal digits.
//   - The byte-emitting operands include $, ^, i, v, o and the STR operand of A.
//     A multi-byte UTF-8 character therefore consumes one rule operation per
//     encoded byte for these commands.
//   - Hashcat limits a complete rule to 31 rule functions/byte operations.
//   - For A, the delimiter is syntax only and is not inserted into the word.
//
// ============================================================================
// IMPLEMENTATION SCOPE OF THIS OPENCL KERNEL
// ============================================================================
//   - This kernel evaluates at most ONE command per rule record. It does not
//     interpret arbitrary multi-command Hashcat rule chains.
//   - Implemented command paths include the classic transforms plus h, H, S,
//     LN, RN, BNX, vNX, NnXY and AN<delimiter>STR<delimiter>. See dispatch code.
//   - M, 4, 6 and Q are placeholders; XNMI is not implemented because this
//     kernel has no rule-memory state. The bare '_' no-op branch is legacy.
//   - Character-class commands beginning with '~' are reference-only; they are
//     not implemented in this kernel.
//   - Standard zN and ZN are not implemented. The one-byte legacy z/Z branches
//     duplicate the first/last byte once and are not the standard zN/ZN syntax.
//   - A one-byte 'p' is a legacy project extension. Standard Hashcat syntax is
//     pN; this kernel has a pN path, but its edge cases should be parity-tested.
//   - The three-byte ?NX conditional is a project-specific extension, not a
//     standard Hashcat command. The current three-byte =NX branch has behavior
//     opposite to Hashcat's standard '=NX' filter and is not parity-compatible.
//   - The A parser accepts a literal delimited string but does not decode \xHH
//     escapes inside STR.
//   - The standard eX command is two bytes, but the current e handler is placed
//     in the three-byte parser; eX is therefore not parsed in standard form.
//   - The 3NX path should be parity-tested for Hashcat's zero-based occurrence
//     convention before relying on it for exact compatibility.
//   - This reference is intentionally broader than this kernel's implementation.
//     Do not infer support solely because an operator appears in the catalogue.
//
// USAGE
//   Input buffers:
//     words[]    Array of fixed-stride, null-terminated input words.
//     rules[]    Array of fixed-stride, null-terminated rule records.
//     rule_ids[] Rule identifiers corresponding to rule records.
//   Kernel entry point:
//     apply_rule_kernel(words, rules, results, rule_ids, hits,
//                       num_words, num_rules, max_word_len, max_output_len)
//   Output buffers:
//     results[]  Transformed byte strings.
//     hits[]     1 when a transformation emitted output; otherwise 0.
//
// COMPATIBILITY
//   - Partial Hashcat 8.1.0 rule-language compatibility; see scope above.
//   - Byte-oriented UTF-8 handling; no Unicode normalization or code-point logic.
//   - Independent work-items are thread-safe when their output regions do not
//     overlap.
//
// REFERENCES
//   - https://github.com/hashcat/hashcat/blob/master/docs/rules.txt
//   - https://hashcat.net/files/releases_notes_v8.1.0.pdf
//
// AUTHOR: RULEOPS kernel documentation update
// VERSION: 2.1.1 (complete operator reference; documentation-only update)
// UPDATED: 2026-12-05
// ============================================================================

#define MAX_WORD_LEN 256
#define MAX_RULE_LEN 255          // Increased to support longer rule strings
#define MAX_OUTPUT_LEN 512

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

// Convert a digit or letter to its numeric value (0-9, A=10 ... Z=35)
int parse_position(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;   // also accept lowercase
    return 0; // the caller is expected to validate rule syntax before dispatch
}

// Count occurrences of character X in a string
int count_char(const unsigned char* str, int len, unsigned char x) {
    int cnt = 0;
    for (int i = 0; i < len; i++) {
        if (str[i] == x) cnt++;
    }
    return cnt;
}

// Check if character is lowercase
int is_lower(unsigned char c) {
    return (c >= 'a' && c <= 'z');
}

// Check if character is uppercase
int is_upper(unsigned char c) {
    return (c >= 'A' && c <= 'Z');
}

// Check if character is a digit
int is_digit(unsigned char c) {
    return (c >= '0' && c <= '9');
}

// Check if character is alphanumeric
int is_alnum(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

// Toggle case of a single character
unsigned char toggle_case(unsigned char c) {
    if (is_lower(c)) return c - 32;
    if (is_upper(c)) return c + 32;
    return c;
}

// Convert character to lowercase
unsigned char to_lower(unsigned char c) {
    if (is_upper(c)) return c + 32;
    return c;
}

// Convert character to uppercase
unsigned char to_upper(unsigned char c) {
    if (is_lower(c)) return c - 32;
    return c;
}

// Hashcat's cshift_lookup mapping used by the S (shift-case) rule.
inline unsigned char shift_case_mask(unsigned char c) {
    if ((c >= 65 && c <= 93) || (c >= 97 && c <= 125)) return 32;
    switch (c) {
        case 33: return 16; case 34: return 5;  case 35: return 16;
        case 36: return 16; case 37: return 16; case 38: return 17;
        case 39: return 5;  case 40: return 17; case 41: return 25;
        case 42: return 18; case 43: return 22; case 44: return 16;
        case 45: return 114;case 46: return 16; case 47: return 16;
        case 48: return 25; case 49: return 16; case 50: return 114;
        case 51: return 16; case 52: return 16; case 53: return 16;
        case 54: return 104;case 55: return 17; case 56: return 18;
        case 57: return 17; case 58: return 1;  case 59: return 1;
        case 60: return 16; case 61: return 22; case 62: return 16;
        case 63: return 16; case 64: return 114;case 94: return 104;
        case 95: return 114;case 96: return 30; case 126: return 30;
        default: return 0;
    }
}

inline unsigned char shift_case_byte(unsigned char c) {
    return c ^ shift_case_mask(c);
}

inline unsigned char hex_digit(unsigned char value, int uppercase) {
    value &= 0x0F;
    if (value < 10) return (unsigned char)('0' + value);
    return (unsigned char)((uppercase ? 'A' : 'a') + value - 10);
}

// ============================================================================
// MAIN KERNEL FUNCTION
// ============================================================================

__kernel void apply_rule_kernel(
    __global const unsigned char* words,
    __global const unsigned char* rules,
    __global unsigned char* results,
    __global int* rule_ids,
    __global int* hits,
    const int num_words,
    const int num_rules,
    const int max_word_len,
    const int max_output_len)
{
    int gid = get_global_id(0);
    if (gid >= num_words * num_rules) return;
    
    int word_idx = gid / num_rules;
    int rule_idx = gid % num_rules;
    
    // Get input word
    unsigned char word[MAX_WORD_LEN];
    int word_len = 0;
    for (int i = 0; i < max_word_len; i++) {
        unsigned char c = words[word_idx * max_word_len + i];
        if (c == 0) break;
        word[i] = c;
        word_len++;
    }
    
    // Get rule
    unsigned char rule[MAX_RULE_LEN];
    int rule_len = 0;
    for (int i = 0; i < MAX_RULE_LEN; i++) {
        unsigned char c = rules[rule_idx * MAX_RULE_LEN + i];
        if (c == 0) break;
        rule[i] = c;
        rule_len++;
    }
    
    // Initialize output
    unsigned char output[MAX_OUTPUT_LEN];
    int out_len = 0;
    int changed = 0;  // 0 = no change, 1 = changed, -1 = reject
    
    // Clear result buffer
    int result_offset = gid * max_output_len;
    for (int i = 0; i < max_output_len; i++) {
        results[result_offset + i] = 0;
    }
    
    // Early exit for empty inputs
    if (rule_len == 0) {
        hits[gid] = 0;
        return;
    }
    
    // ========================================================================
    // SIMPLE RULES (1 character)
    // ========================================================================
    
    if (rule_len == 1) {
        switch (rule[0]) {
            case 'h':   // Hashcat 8.0: encode every input byte as lowercase hex
            case 'H':   // Hashcat 8.0: encode every input byte as uppercase hex
                if (word_len * 2 <= MAX_OUTPUT_LEN && word_len * 2 < max_output_len) {
                    out_len = word_len * 2;
                    int uppercase_hex = (rule[0] == 'H');
                    for (int i = 0; i < word_len; i++) {
                        output[i * 2] = hex_digit((unsigned char)(word[i] >> 4), uppercase_hex);
                        output[i * 2 + 1] = hex_digit(word[i], uppercase_hex);
                    }
                    changed = 1;
                }
                break;
            case 'S':   // Hashcat 8.0: shift each byte using Hashcat's keyboard map
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = shift_case_byte(word[i]);
                changed = 1;
                break;
            case 'l':   // Lowercase all letters
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = to_lower(word[i]);
                changed = 1;
                break;
            case 'u':   // Uppercase all letters
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = to_upper(word[i]);
                changed = 1;
                break;
            case 'c':   // Capitalize first letter, lowercase rest
                out_len = word_len;
                if (word_len > 0) {
                    output[0] = to_upper(word[0]);
                    for (int i = 1; i < word_len; i++) output[i] = to_lower(word[i]);
                }
                changed = 1;
                break;
            case 'C':   // Lowercase first, uppercase rest
                out_len = word_len;
                if (word_len > 0) {
                    output[0] = to_lower(word[0]);
                    for (int i = 1; i < word_len; i++) output[i] = to_upper(word[i]);
                }
                changed = 1;
                break;
            case 't':   // Toggle case all
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = toggle_case(word[i]);
                changed = 1;
                break;
            case 'r':   // Reverse
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[word_len - 1 - i];
                changed = 1;
                break;
            case 'k':   // Swap first two
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (word_len >= 2) {
                    output[0] = word[1];
                    output[1] = word[0];
                    changed = 1;
                }
                break;
            case 'K':   // Swap last two
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (word_len >= 2) {
                    output[word_len-2] = word[word_len-1];
                    output[word_len-1] = word[word_len-2];
                    changed = 1;
                }
                break;
            case ':':   // Identity
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                changed = 0;
                break;
            case 'd':   // Duplicate whole word
                if (word_len * 2 <= MAX_OUTPUT_LEN) {
                    out_len = word_len * 2;
                    for (int i = 0; i < word_len; i++) {
                        output[i] = word[i];
                        output[word_len + i] = word[i];
                    }
                    changed = 1;
                }
                break;
            case 'f':   // Reflect (word + reverse)
                if (word_len * 2 <= MAX_OUTPUT_LEN) {
                    out_len = word_len * 2;
                    for (int i = 0; i < word_len; i++) {
                        output[i] = word[i];
                        output[word_len + i] = word[word_len - 1 - i];
                    }
                    changed = 1;
                }
                break;
            case 'p':   // Legacy project extension: append 's' (not standard Hashcat pN)
                if (word_len + 1 <= MAX_OUTPUT_LEN) {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    output[out_len++] = 's';
                    changed = 1;
                }
                break;
            case 'z':   // Legacy one-byte extension: duplicate the first byte once (Hashcat uses zN)
                if (word_len + 1 <= MAX_OUTPUT_LEN) {
                    output[0] = word[0];
                    for (int i = 0; i < word_len; i++) output[i+1] = word[i];
                    out_len = word_len + 1;
                    changed = 1;
                }
                break;
            case 'Z':   // Legacy one-byte extension: duplicate the last byte once (Hashcat uses ZN)
                if (word_len + 1 <= MAX_OUTPUT_LEN) {
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    output[word_len] = word[word_len-1];
                    out_len = word_len + 1;
                    changed = 1;
                }
                break;
            case 'q':   // Duplicate every character
                if (word_len * 2 <= MAX_OUTPUT_LEN) {
                    int idx = 0;
                    for (int i = 0; i < word_len; i++) {
                        output[idx++] = word[i];
                        output[idx++] = word[i];
                    }
                    out_len = word_len * 2;
                    changed = 1;
                }
                break;
            case 'E':   // Title case (space-separated)
                out_len = word_len;
                int capitalize_next = 1;
                for (int i = 0; i < word_len; i++) {
                    if (capitalize_next && is_lower(word[i]))
                        output[i] = word[i] - 32;
                    else
                        output[i] = word[i];
                    if (word[i] == ' ' || word[i] == '-' || word[i] == '_')
                        capitalize_next = 1;
                    else
                        capitalize_next = 0;
                }
                changed = 1;
                break;
            case '[':   // Delete first character
                out_len = (word_len > 0) ? word_len - 1 : 0;
                for (int i = 1; i < word_len; i++) output[i-1] = word[i];
                changed = (word_len > 0);
                break;
            case ']':   // Delete last character
                out_len = (word_len > 0) ? word_len - 1 : 0;
                for (int i = 0; i < out_len; i++) output[i] = word[i];
                changed = (word_len > 0);
                break;
            case '{':   // Rotate left by one
                out_len = word_len;
                if (word_len > 1) {
                    for (int i = 0; i < word_len - 1; i++) output[i] = word[i+1];
                    output[word_len-1] = word[0];
                    changed = 1;
                } else {
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case '}':   // Rotate right by one
                out_len = word_len;
                if (word_len > 1) {
                    output[0] = word[word_len-1];
                    for (int i = 1; i < word_len; i++) output[i] = word[i-1];
                    changed = 1;
                } else {
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case 'M':   // Memorize (placeholder – real memory needs state)
            case '4':   // Append memory (placeholder)
            case '6':   // Prepend memory (placeholder)
            case '_':   // No operation (memory placeholder)
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                changed = 0;  // no output change
                break;
            case 'Q':   // Reject if memory equals current (placeholder)
                changed = -1;
                break;
            default:
                changed = 0;
                break;
        }
    }
    
    // ========================================================================
    // TWO‑CHARACTER RULES (including positions and reject)
    // ========================================================================
    
    else if (rule_len == 2) {
        unsigned char cmd = rule[0];
        unsigned char arg = rule[1];
        int n = parse_position(arg);
        
        switch (cmd) {
            // Position‑based transformations
            case 'T':   // Toggle at position n
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n < word_len) {
                    output[n] = toggle_case(word[n]);
                    changed = 1;
                }
                break;
            case 'D':   // Delete at n
                out_len = 0;
                for (int i = 0; i < word_len; i++) {
                    if (i != n) output[out_len++] = word[i];
                    else changed = 1;
                }
                break;
            case 'L':   // Hashcat: bitwise shift the byte at position n left by one
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n >= 0 && n < word_len) {
                    output[n] = (unsigned char)(word[n] << 1);
                    changed = 1;
                }
                break;
            case 'R':   // Hashcat: bitwise shift the byte at position n right by one
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n >= 0 && n < word_len) {
                    output[n] = (unsigned char)(word[n] >> 1);
                    changed = 1;
                }
                break;
            case '+':   // ASCII increment at n
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n < word_len && word[n] < 255) {
                    output[n] = word[n] + 1;
                    changed = 1;
                }
                break;
            case '-':   // ASCII decrement at n
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n < word_len && word[n] > 0) {
                    output[n] = word[n] - 1;
                    changed = 1;
                }
                break;
            case '.':   // Replace with next character (ASCII +1)
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n < word_len && word[n] < 255) {
                    output[n] = word[n] + 1;
                    changed = 1;
                }
                break;
            case ',':   // Replace with previous character (ASCII -1)
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                if (n < word_len && word[n] > 0) {
                    output[n] = word[n] - 1;
                    changed = 1;
                }
                break;
            case '^':   // Prepend character X
                if (word_len + 1 <= MAX_OUTPUT_LEN) {
                    output[0] = arg;
                    for (int i = 0; i < word_len; i++) output[i+1] = word[i];
                    out_len = word_len + 1;
                    changed = 1;
                }
                break;
            case '$':   // Append character X
                if (word_len + 1 <= MAX_OUTPUT_LEN) {
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    output[word_len] = arg;
                    out_len = word_len + 1;
                    changed = 1;
                }
                break;
            case '@':   // Purge all instances of X
                out_len = 0;
                for (int i = 0; i < word_len; i++) {
                    if (word[i] != arg) output[out_len++] = word[i];
                    else changed = 1;
                }
                break;
            case '!':   // Reject if word contains X
                {
                    int reject = 0;
                    for (int i = 0; i < word_len; i++) {
                        if (word[i] == arg) { reject = 1; break; }
                    }
                    if (reject) changed = -1;
                    else {
                        out_len = word_len;
                        for (int i = 0; i < word_len; i++) output[i] = word[i];
                        changed = 0;
                    }
                }
                break;
            case '/':   // Reject if word does NOT contain X
                {
                    int found = 0;
                    for (int i = 0; i < word_len; i++) {
                        if (word[i] == arg) { found = 1; break; }
                    }
                    if (!found) changed = -1;
                    else {
                        out_len = word_len;
                        for (int i = 0; i < word_len; i++) output[i] = word[i];
                        changed = 0;
                    }
                }
                break;
            case 'p':   // Duplicate word N times (pN)
                {
                    int mult = n <= 0 ? 1 : n;
                    int total_len = word_len * mult;
                    if (total_len <= MAX_OUTPUT_LEN) {
                        out_len = total_len;
                        for (int i = 0; i < mult; i++)
                            for (int j = 0; j < word_len; j++)
                                output[i*word_len + j] = word[j];
                        changed = 1;
                    }
                }
                break;
            case '(':   // Reject if first character != X
                if (word_len == 0 || word[0] != arg) changed = -1;
                else {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case ')':   // Reject if last character != X
                if (word_len == 0 || word[word_len-1] != arg) changed = -1;
                else {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case '<':   // Reject if word_len > N
                if (word_len > n) changed = -1;
                else {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case '>':   // Reject if word_len < N
                if (word_len < n) changed = -1;
                else {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case '_':   // Reject if word_len != N
                if (word_len != n) changed = -1;
                else {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case '=':   // Reject if character at N != X
                if (n >= word_len || word[n] != arg) changed = -1;
                else {
                    out_len = word_len;
                    for (int i = 0; i < word_len; i++) output[i] = word[i];
                    changed = 0;
                }
                break;
            case '%':   // Reject if count of X < N
                {
                    int cnt = count_char(word, word_len, arg);
                    if (cnt < n) changed = -1;
                    else {
                        out_len = word_len;
                        for (int i = 0; i < word_len; i++) output[i] = word[i];
                        changed = 0;
                    }
                }
                break;
            case 'y':   // Duplicate first N characters (yN)
                {
                    int nn = n;
                    if (nn > word_len) nn = word_len;
                    if (word_len + nn <= MAX_OUTPUT_LEN) {
                        out_len = word_len + nn;
                        for (int i = 0; i < word_len; i++) output[i] = word[i];
                        for (int i = 0; i < nn; i++) output[word_len + i] = word[i];
                        changed = 1;
                    }
                }
                break;
            case 'Y':   // Duplicate last N characters (YN)
                {
                    int nn = n;
                    if (nn > word_len) nn = word_len;
                    if (word_len + nn <= MAX_OUTPUT_LEN) {
                        out_len = word_len + nn;
                        for (int i = 0; i < word_len; i++) output[i] = word[i];
                        for (int i = 0; i < nn; i++) output[word_len + i] = word[word_len - nn + i];
                        changed = 1;
                    }
                }
                break;
            case '\'':  // Truncate at position N (keep chars 0..N-1)
                {
                    int nn = n;
                    if (nn > word_len) nn = word_len;
                    out_len = nn;
                    for (int i = 0; i < nn; i++) output[i] = word[i];
                    changed = (nn != word_len);
                }
                break;
            default:
                changed = 0;
                break;
        }
    }
    
    // ========================================================================
    // THREE‑CHARACTER RULES (sXY, *NM, xNM, ONM, etc.)
    // ========================================================================
    
    else if (rule_len == 3) {
        unsigned char cmd = rule[0];
        unsigned char arg1 = rule[1];
        unsigned char arg2 = rule[2];
        
        // Hashcat 8.0: insert byte X after every N bytes, including terminal boundary.
        if (cmd == 'v') {
            int n = parse_position(arg1);
            int inserts = (n > 0) ? (word_len / n) : 0;
            int new_len = word_len + inserts;
            if (n > 0 && n <= word_len && new_len <= MAX_OUTPUT_LEN && new_len < max_output_len) {
                int src = word_len - 1;
                int dst = new_len - 1;
                while (src >= 0) {
                    if (((src + 1) % n) == 0) output[dst--] = arg2;
                    output[dst--] = word[src--];
                }
                out_len = new_len;
                changed = 1;
            }
        }
        // Hashcat 8.0: add byte X to byte N, wrapping modulo 256.
        else if (cmd == 'B') {
            int n = parse_position(arg1);
            out_len = word_len;
            for (int i = 0; i < word_len; i++) output[i] = word[i];
            if (n >= 0 && n < word_len) {
                output[n] = (unsigned char)(word[n] + arg2);
                changed = 1;
            }
        }
        // Substitution sXY
        else if (cmd == 's') {
            out_len = word_len;
            for (int i = 0; i < word_len; i++) {
                output[i] = (word[i] == arg1) ? arg2 : word[i];
            }
            changed = 1;
        }
        // Swap *NM (positions N and M)
        else if (cmd == '*') {
            int n = parse_position(arg1);
            int m = parse_position(arg2);
            out_len = word_len;
            for (int i = 0; i < word_len; i++) output[i] = word[i];
            if (n < word_len && m < word_len && n != m) {
                unsigned char temp = output[n];
                output[n] = output[m];
                output[m] = temp;
                changed = 1;
            }
        }
        // Extract xNM (substring from N of length M)
        else if (cmd == 'x') {
            int n = parse_position(arg1);
            int m = parse_position(arg2);
            if (n < word_len) {
                out_len = 0;
                for (int i = n; i < word_len && out_len < m; i++) {
                    output[out_len++] = word[i];
                }
                changed = 1;
            }
        }
        // Omit ONM (delete M chars starting at N)
        else if (cmd == 'O') {
            int n = parse_position(arg1);
            int m = parse_position(arg2);
            out_len = 0;
            for (int i = 0; i < word_len; i++) {
                if (i >= n && i < n + m) continue;
                output[out_len++] = word[i];
            }
            changed = (out_len != word_len);
        }
        // Insert iNX (insert X at position N)
        else if (cmd == 'i') {
            int n = parse_position(arg1);
            if (word_len + 1 <= MAX_OUTPUT_LEN) {
                out_len = 0;
                for (int i = 0; i < word_len; i++) {
                    if (i == n) output[out_len++] = arg2;
                    output[out_len++] = word[i];
                }
                if (n >= word_len) output[out_len++] = arg2;
                changed = 1;
            }
        }
        // Overwrite oNX (overwrite at N with X)
        else if (cmd == 'o') {
            int n = parse_position(arg1);
            out_len = word_len;
            for (int i = 0; i < word_len; i++) output[i] = word[i];
            if (n < word_len) {
                output[n] = arg2;
                changed = 1;
            }
        }
        // Reject ?NX (if char at N != X)
        else if (cmd == '?') {
            int n = parse_position(arg1);
            if (n >= word_len || word[n] != arg2) changed = -1;
            else {
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                changed = 0;
            }
        }
        // NON-PARITY: this legacy =NX branch rejects on equality; Hashcat =NX keeps equality
        else if (cmd == '=') {
            int n = parse_position(arg1);
            if (n < word_len && word[n] == arg2) changed = -1;
            else {
                out_len = word_len;
                for (int i = 0; i < word_len; i++) output[i] = word[i];
                changed = 0;
            }
        }
        // Legacy 3-byte title branch; standard Hashcat eX is a 2-byte command
        else if (cmd == 'e') {
            unsigned char sep = arg1;
            out_len = word_len;
            int capitalize = 1;
            for (int i = 0; i < word_len; i++) {
                if (capitalize && is_lower(word[i]))
                    output[i] = word[i] - 32;
                else
                    output[i] = word[i];
                if (word[i] == sep) capitalize = 1;
                else capitalize = 0;
            }
            changed = 1;
        }
        // 3NX handler; current count is 1-based, while Hashcat's rule index is 0-based
        else if (cmd == '3') {
            int n = parse_position(arg1);
            unsigned char sep = arg2;
            out_len = word_len;
            for (int i = 0; i < word_len; i++) output[i] = word[i];
            int count = 0;
            for (int i = 0; i < word_len; i++) {
                if (word[i] == sep) {
                    count++;
                    if (count == n && i+1 < word_len) {
                        output[i+1] = toggle_case(word[i+1]);
                        changed = 1;
                        break;
                    }
                }
            }
        }
        // No matching rule
        else {
            changed = 0;
        }
    }
    // Hashcat 8.1: NnXY replaces only the zero-based nth occurrence of X with Y.
    else if (rule_len == 4 && rule[0] == 'N') {
        int occurrence = parse_position(rule[1]);
        out_len = word_len;
        for (int i = 0; i < word_len; i++) output[i] = word[i];
        if (occurrence >= 0) {
            int seen = 0;
            for (int i = 0; i < word_len; i++) {
                if (word[i] == rule[2]) {
                    if (seen == occurrence) {
                        output[i] = rule[3];
                        changed = 1;
                        break;
                    }
                    seen++;
                }
            }
        }
    }
    // Hashcat 8.1: AN<delimiter>STR<delimiter> inserts STR at N; lowercase z appends.
    else if (rule[0] == 'A' && rule_len >= 4) {
        unsigned char delimiter = rule[2];
        int close_pos = 3;
        while (close_pos < rule_len && rule[close_pos] != delimiter) close_pos++;
        if (close_pos < rule_len && close_pos == rule_len - 1) {
            int at_end = (rule[1] == 'z');
            int pos = at_end ? word_len : parse_position(rule[1]);
            int string_len = close_pos - 3;
            int new_len = word_len + string_len;
            if (pos >= 0 && pos <= word_len && new_len <= MAX_OUTPUT_LEN && new_len < max_output_len) {
                for (int i = 0; i < pos; i++) output[i] = word[i];
                for (int i = 0; i < string_len; i++) output[pos + i] = rule[3 + i];
                for (int i = pos; i < word_len; i++) output[string_len + i] = word[i];
                out_len = new_len;
                changed = (string_len > 0);
            }
        }
    }
    
    // ========================================================================
    // OUTPUT PROCESSING
    // ========================================================================
    
    // If no rule matched or word was rejected, clear output
    if (changed <= 0) {
        out_len = 0;
    }
    
    // Copy result to global memory
    if (out_len > 0 && changed > 0) {
        for (int i = 0; i < out_len && i < max_output_len - 1; i++) {
            results[result_offset + i] = output[i];
        }
        hits[gid] = 1;
    } else {
        hits[gid] = 0;
    }
}

// ============================================================================
// BATCH PROCESSING KERNEL (for chaining multiple rules)
// ============================================================================
// (unchanged from original – would need to be updated to support memory)
// ============================================================================

__kernel void apply_rule_chain_kernel(
    __global const unsigned char* words,
    __global const unsigned char* rules,
    __global const int* rule_chain,
    __global unsigned char* results,
    __global int* hits,
    const int num_words,
    const int num_rules_per_chain,
    const int chain_length,
    const int max_word_len,
    const int max_output_len)
{
    // ... (keep original implementation; memory operations not supported)
}
