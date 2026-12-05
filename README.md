# hashcat_rules_kernel.cl

An OpenCL implementation of a **subset of the Hashcat 8.1.0 rule language** for GPU-side password-candidate transformations. The kernel supports classic byte-oriented transformations as well as the rule functions introduced in Hashcat 8.0.0 and 8.1.0, including hexadecimal conversion, shifted-case mapping, byte insertion/addition, occurrence-specific replacement, and string insertion.

> **Scope note:** this README distinguishes the Hashcat rule-language reference from the operators implemented by this kernel. Listing an operator in the reference does not imply that this OpenCL implementation supports it. See [Implementation Scope](#implementation-scope) and [Limitations](#limitations).

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Rule Reference](#rule-reference)
  - [Notation and Byte Semantics](#notation-and-byte-semantics)
  - [Simple and Case Rules](#simple-and-case-rules)
  - [Position-Based and Byte Rules](#position-based-and-byte-rules)
  - [Three-Byte Rules](#three-byte-rules)
  - [Hashcat 8.1 Variable-Length Rules](#hashcat-81-variable-length-rules)
  - [Reject Rules](#reject-rules)
  - [Memory Operations](#memory-operations)
  - [Character-Class Rules](#character-class-rules)
- [Implementation Scope](#implementation-scope)
- [API Reference](#api-reference)
  - [apply_rule_kernel](#apply_rule_kernel)
  - [apply_rule_chain_kernel](#apply_rule_chain_kernel)
  - [Utility Functions](#utility-functions)
- [Usage](#usage)
- [Constants](#constants)
- [Limitations](#limitations)
- [Compatibility](#compatibility)
- [OpenCL Kernel Compilation Tester](#opencl-kernel-compilation-tester)

---

## Overview

The kernel processes word/rule pairs in parallel. Each work item receives one input word and one rule record, evaluates the supported command, writes the transformed byte string to its output slot, and sets the corresponding `hits[]` entry.

```text
words[] × rules[]  →  [apply_rule_kernel]  →  results[] + hits[]
```

Input words and rule records are fixed-stride, null-terminated byte strings. The kernel supports one rule command per record. Some commands have variable-length syntax (`AN<delimiter>STR<delimiter>`); this does **not** mean that arbitrary multi-command Hashcat rule chains are supported.

---

## Features

- Classic single-byte transformations: case conversion, reversal, rotation, swapping, duplication, truncation, insertion, deletion, and replacement.
- Hashcat 8.0.0 functions: `h`, `H`, `S`, `vNX`, and `BNX`.
- Hashcat 8.1.0 functions: `NnXY` and `AN<delimiter>STR<delimiter>`.
- Byte arithmetic and bitwise operations: `+N`, `-N`, `.N`, `,N`, `LN`, `RN`, and `BNX`.
- Conditional/reject commands supported by the implementation, including `!X`, `/X`, `(X`, `)X`, `<N`, `>N`, `_N`, and `%NX`.
- Parallel execution over independent word/rule pairs.
- Byte-oriented handling of input and output, including UTF-8 byte sequences.
- Explicitly documented compatibility gaps for memory operations, character classes, selected legacy branches, and rule chaining.

---

## Rule Reference

### Notation and Byte Semantics

- `N`, `M`, and `n` are numeric positions/counts encoded in base 36: `0`–`9` represent 0–9 and `A`–`Z` represent 10–35.
- `X` and `Y` are literal byte operands. `STR` is a byte string.
- Positions and lengths are measured in **bytes**, not Unicode code points. A UTF-8 character may occupy multiple positions and can be split by a byte-oriented operation.
- `\xHH` is Hashcat's notation for a literal byte in a rule file. The current kernel does not decode `\xHH` escapes inside the `A` string operand; see [Limitations](#limitations).

### Simple and Case Rules

| Rule | Description | Example |
|------|-------------|---------|
| `:` | No operation / identity | `password` → `password` |
| `l` | Convert ASCII letters to lowercase | `PaSs` → `pass` |
| `u` | Convert ASCII letters to uppercase | `pass` → `PASS` |
| `c` | Uppercase first byte; lowercase remaining ASCII letters | `pASSWORD` → `Password` |
| `C` | Lowercase first byte; uppercase remaining ASCII letters | `Password` → `pASSWORD` |
| `t` | Toggle the case of every ASCII letter | `Password` → `pASSWORD` |
| `TN` | Toggle the case of the byte at position `N` | `pass`, `T1` → `pAss` |
| `S` | Apply Hashcat's JtR-style shifted-case keyboard mapping to each byte | keyboard-layout transformation |
| `r` | Reverse the word | `password` → `drowssap` |
| `E` | Lowercase, then uppercase the first byte and the byte after each space | `hello world` → `Hello World` |
| `eX` | Title-case using `X` as a separator | Standard Hashcat syntax; see implementation caveat below |
| `3NX` | Toggle the byte after the Nth occurrence of separator `X` | Occurrence indexing is implementation-sensitive; see below |
| `h` | Encode every input byte as two lowercase hexadecimal digits | `z` → `7a` |
| `H` | Encode every input byte as two uppercase hexadecimal digits | `z` → `7A` |

### Reversal, Rotation, Swapping, and Duplication

| Rule | Description | Example |
|------|-------------|---------|
| `k` | Swap the first two bytes | `hello` → `ehllo` |
| `K` | Swap the last two bytes | `hello` → `helol` |
| `*NM` | Swap bytes at positions `N` and `M` | `hello`, `*04` → `oellh` |
| `d` | Duplicate the whole word once | `pass` → `passpass` |
| `pN` | Append `N` additional copies of the whole word (Hashcat form) | `ab`, `p2` → `ababab` |
| `f` | Reflect: append the reversed word | `pass` → `passssap` |
| `{` | Rotate left by one byte | `password` → `asswordp` |
| `}` | Rotate right by one byte | `password` → `dpasswor` |
| `zN` | Prepend `N` copies of the first byte | Hashcat form; not implemented in this kernel |
| `ZN` | Append `N` copies of the last byte | Hashcat form; not implemented in this kernel |
| `z` | Legacy one-byte project extension: duplicate first byte once | `pass` → `ppass` |
| `Z` | Legacy one-byte project extension: duplicate last byte once | `pass` → `passs` |
| `q` | Duplicate every byte individually | `pas` → `ppaass` |
| `yN` | Append a copy of the first `N` bytes | `password`, `y2` → `passwordpa` |
| `YN` | Append a copy of the last `N` bytes | `password`, `Y2` → `passwordrd` |

### Position-Based and Byte Rules

`N` is a base-36 byte position. These commands operate on the byte at that position unless otherwise noted.

| Rule | Description |
|------|-------------|
| `DN` | Delete the byte at position `N` |
| `'N` | Truncate the word to its first `N` bytes |
| `LN` | Bitwise shift the byte at position `N` left by one bit; the result is truncated to 8 bits |
| `RN` | Bitwise shift the byte at position `N` right by one bit |
| `+N` | Increase the byte value at `N` by one |
| `-N` | Decrease the byte value at `N` by one |
| `.N` | Replace the byte at `N` with its current byte value plus one |
| `,N` | Replace the byte at `N` with its current byte value minus one |
| `BNX` | Add the byte value of `X` to the byte at position `N`, modulo 256 |
| `^X` | Prepend byte `X` |
| `$X` | Append byte `X` |
| `@X` | Remove every occurrence of byte `X` |
| `yN` | Append the first `N` bytes to the word |
| `YN` | Append the last `N` bytes to the word |

**Example: input-dependent collision between `LN` and `BNX`**

For `password`, position 1 contains `a` (`0x61`):

```text
L1   : 0x61 << 1       = 0xC2
B1a  : 0x61 + 0x61     = 0xC2 (modulo 256)
```

The two rules therefore produce the same byte at position 1 for this input. They are **not globally equivalent**: for another byte value at that position, their results will generally differ.

### Three-Byte Rules

| Rule | Description |
|------|-------------|
| `sXY` | Replace every occurrence of byte `X` with byte `Y` |
| `*NM` | Swap bytes at positions `N` and `M` |
| `xNM` | Keep `M` bytes beginning at position `N`; discard the rest |
| `ONM` | Delete `M` bytes beginning at position `N` |
| `iNX` | Insert byte `X` at position `N` |
| `oNX` | Overwrite the byte at position `N` with `X` |
| `vNX` | Insert byte `X` after each group of `N` bytes |
| `BNX` | Add the value of byte `X` to the byte at position `N` (modulo 256) |
| `?NX` | Project-specific conditional extension: reject unless position `N` contains `X`; not a standard Hashcat rule |

For the current kernel, `vNX` inserts at every `N`-byte boundary, including the final boundary when the word length is an exact multiple of `N`.

### Hashcat 8.1 Variable-Length Rules

These operators were added after the original three-byte-only rule dispatcher. They have their own parsing paths.

| Rule | Description | Example |
|------|-------------|---------|
| `NnXY` | Replace only the zero-based `n`th occurrence of byte `X` with byte `Y` | `N1eo` on `seeds` → `seods` |
| `AN<d>STR<d>` | Insert the complete byte string `STR` at position `N`; `<d>` is a delimiter used to open and close the string | `A2"xy"` on `hello` → `hexyllo` |

For `A`:

- The byte immediately after `N` is the delimiter; its next occurrence closes the string.
- `N=0` prepends the string.
- `N=z` appends the string.
- The delimiter is syntax and is not inserted into the candidate.
- The kernel accepts a literal delimited string but does not decode `\xHH` escapes inside `STR`.

Examples of equivalent delimiter forms when the delimiter does not occur inside `STR`:

```text
A2"xy"
A2/xy/
A2.xy.
```

### Reject Rules

The table below gives the **standard Hashcat meaning** of each filter. There is an important implementation caveat: the current kernel output path treats an unchanged/pass-through result as `hits[gid] = 0`. Therefore, a filter condition that should keep a candidate can also result in no emitted output. Do not rely on reject rules for filtering until this pass-through behavior is corrected.

| Rule | Rejects when… |
|------|---------------|
| `!X` | The word contains byte `X` |
| `/X` | The word does not contain byte `X` |
| `(X` | The first byte is not `X` |
| `)X` | The last byte is not `X` |
| `<N` | The word length exceeds `N` bytes |
| `>N` | The word length is less than `N` bytes |
| `_N` | The word length is not equal to `N` bytes |
| `=NX` | Standard Hashcat: the byte at `N` is not `X` (the current kernel implementation has opposite behavior; see below) |
| `%NX` | Byte `X` occurs fewer than `N` times |
| `Q` | Standard Hashcat: the current word equals the word saved by `M`; the kernel currently treats `Q` as an unconditional reject placeholder |

### Memory Operations

Hashcat memory operations require state shared across commands in a rule context (for example, `-j` or `-k`). The current kernel is stateless per work item and does not implement this memory model.

| Rule | Hashcat description | Kernel status |
|------|---------------------|---------------|
| `M` | Memorize the current word | Placeholder; no memory stored |
| `4` | Append the memorized word | Placeholder; no memory read |
| `6` | Prepend the memorized word | Placeholder; no memory read |
| `XNMI` | Insert a substring selected from saved memory at position `I` | Not implemented |
| `Q` | Reject if the current word equals the saved word | Unconditional-reject placeholder only |

### Character-Class Rules

Hashcat also defines a family of rules beginning with `~`. The selector `?C` represents a character class. The following forms are part of the Hashcat reference but are **not implemented** by this kernel.

| Rule | Hashcat description |
|------|---------------------|
| `~s?CY` | Replace bytes in class `C` with byte `Y` |
| `~@?C` | Remove bytes in class `C` |
| `~e?C` | Apply title casing using class `C` as separators |
| `~!?C` | Reject if the word contains a byte from class `C` |
| `~/?C` | Reject if the word contains no byte from class `C` |
| `~(?C` | Reject unless the first byte belongs to class `C` |
| `~)?C` | Reject unless the last byte belongs to class `C` |
| `~=N?C` | Reject unless byte `N` belongs to class `C` |
| `~%N?C` | Reject if bytes from class `C` occur fewer than `N` times |

Common selectors include `?l` (lowercase letters), `?u` (uppercase letters), `?d` (digits), `?h` (hexadecimal lowercase), `?H` (hexadecimal uppercase), `?s` (special characters), `?a` (printable ASCII), and `?b` (all byte values).

---

## Implementation Scope

The current `hashcat_rules_kernel_v2.1.1.cl` implementation includes dedicated paths for:

- `h`, `H`, `S`
- `LN`, `RN`, `BNX`, `vNX`
- `NnXY`
- `AN<delimiter>STR<delimiter>` (literal string only; no `\xHH` decoding inside `STR`)
- The classic commands handled by the one-, two-, and three-byte dispatch paths

The following compatibility gaps are important:

- Character-class rules beginning with `~` are reference-only and are not implemented.
- Memory commands `M`, `4`, `6`, and `XNMI` are not implemented as a stateful memory system. `Q` is currently an unconditional-reject placeholder.
- Arbitrary multi-command rule chains are not parsed by `apply_rule_kernel`; each record is one command, even when the command itself has variable length.
- Standard Hashcat `zN` and `ZN` are not implemented. The one-byte `z` and `Z` branches are legacy project extensions.
- One-byte `p` is a legacy project extension that appends `s`; standard Hashcat syntax is `pN`. The current `pN` implementation repeats the input `N` times total, while Hashcat appends `N` additional copies to the original word, so the current implementation is not parity-compatible for this command.
- The standard `eX` command is two bytes, but the current handler is in the three-byte dispatch path and is not parsed in standard form.
- The `3NX` path currently counts separator occurrences from one rather than using Hashcat's zero-based convention.
- The current `=NX` implementation rejects when the byte at `N` equals `X`, opposite to standard Hashcat behavior.
- `?NX` is a project-specific extension, not a standard Hashcat operator.

---

## API Reference

### `apply_rule_kernel`

```c
__kernel void apply_rule_kernel(
    __global const unsigned char* words,       // Packed input words
    __global const unsigned char* rules,       // Packed rule strings
    __global unsigned char*       results,     // Packed output words
    __global int*                 rule_ids,    // Rule identifiers / caller metadata
    __global int*                 hits,        // 1 = output emitted, 0 = no output
    const int num_words,
    const int num_rules,
    const int max_word_len,
    const int max_output_len
);
```

**Global work size:** `num_words × num_rules`.

Each work item processes:

- Word index: `gid / num_rules`
- Rule index: `gid % num_rules`

**Outputs:**

- `results[gid * max_output_len]` — transformed byte string when `hits[gid]` is `1`.
- `hits[gid]` — `1` when the implementation emits a transformed candidate; `0` for rejected, unsupported, identity/no-change, or otherwise non-emitting operations.

### `apply_rule_chain_kernel`

```c
__kernel void apply_rule_chain_kernel(
    __global const unsigned char* words,
    __global const unsigned char* rules,
    __global const int*           rule_chain,
    __global unsigned char*       results,
    __global int*                 hits,
    const int num_words,
    const int num_rules_per_chain,
    const int chain_length,
    const int max_word_len,
    const int max_output_len
);
```

The entry point is present as a placeholder in the current source. It does not yet execute chained rules. Do not rely on it for sequential multi-rule processing.

### Utility Functions

| Function | Signature | Description |
|----------|-----------|-------------|
| `parse_position` | `int parse_position(unsigned char c)` | Decodes a base-36 position/count argument |
| `count_char` | `int count_char(const unsigned char*, int, unsigned char)` | Counts occurrences of a byte |
| `is_lower` | `int is_lower(unsigned char c)` | Tests ASCII `a`–`z` |
| `is_upper` | `int is_upper(unsigned char c)` | Tests ASCII `A`–`Z` |
| `is_digit` | `int is_digit(unsigned char c)` | Tests ASCII `0`–`9` |
| `is_alnum` | `int is_alnum(unsigned char c)` | Tests ASCII alphanumeric bytes |
| `toggle_case` | `unsigned char toggle_case(unsigned char c)` | Toggles ASCII letter case |
| `to_lower` | `unsigned char to_lower(unsigned char c)` | Converts ASCII uppercase to lowercase |
| `to_upper` | `unsigned char to_upper(unsigned char c)` | Converts ASCII lowercase to uppercase |
| `shift_case_mask` / `shift_case_byte` | `unsigned char(unsigned char)` | Applies the lookup mask used by `S` |
| `hex_digit` | `unsigned char(unsigned char, int)` | Encodes one nibble as a lowercase/uppercase hexadecimal digit |

---

## Usage

The host application must allocate fixed-stride buffers and populate each word and rule record with a null terminator. The following is the general launch sequence; error handling and exact buffer sizes are application-specific.

```c
// 1. Allocate and populate host buffers
unsigned char* h_words    = ...; // num_words * max_word_len
unsigned char* h_rules    = ...; // num_rules * MAX_RULE_LEN
int*           h_rule_ids = ...;
unsigned char* h_results  = ...; // num_words * num_rules * max_output_len
int*           h_hits     = ...; // num_words * num_rules

// 2. Transfer inputs and allocate outputs
cl_mem d_words   = clCreateBuffer(ctx, CL_MEM_READ_ONLY  | CL_MEM_COPY_HOST_PTR, ...);
cl_mem d_rules   = clCreateBuffer(ctx, CL_MEM_READ_ONLY  | CL_MEM_COPY_HOST_PTR, ...);
cl_mem d_results = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, ...);
cl_mem d_hits    = clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, ...);

// 3. Set kernel arguments and launch
clSetKernelArg(kernel, 0, sizeof(cl_mem), &d_words);
clSetKernelArg(kernel, 1, sizeof(cl_mem), &d_rules);
clSetKernelArg(kernel, 2, sizeof(cl_mem), &d_results);
clSetKernelArg(kernel, 3, sizeof(cl_mem), &d_rule_ids);
clSetKernelArg(kernel, 4, sizeof(cl_mem), &d_hits);
clSetKernelArg(kernel, 5, sizeof(int),    &num_words);
clSetKernelArg(kernel, 6, sizeof(int),    &num_rules);
clSetKernelArg(kernel, 7, sizeof(int),    &max_word_len);
clSetKernelArg(kernel, 8, sizeof(int),    &max_output_len);

size_t global_size = (size_t)num_words * (size_t)num_rules;
clEnqueueNDRangeKernel(queue, kernel, 1, NULL, &global_size, NULL, 0, NULL, NULL);

// 4. Read back results and hits, then collect entries where h_hits[i] == 1.
```

---

## Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `MAX_WORD_LEN` | `256` | Maximum input-word buffer stride used by the kernel |
| `MAX_RULE_LEN` | `255` | Maximum rule-record buffer stride |
| `MAX_OUTPUT_LEN` | `512` | Maximum local output-buffer capacity |

The caller's `max_word_len` and `max_output_len` must not exceed the corresponding compile-time local-array capacities.

---

## Limitations

- The kernel applies **one command per rule record**; arbitrary rule chains are not implemented.
- The `apply_rule_chain_kernel` entry point is currently a placeholder.
- Stateful memory operations (`M`, `4`, `6`, `XNMI`) are not implemented; their current branches do not emit a pass-through word. `Q` is only an unconditional-reject placeholder.
- Reject/filter commands currently have a pass-through output bug: a candidate that satisfies a filter is still not emitted because unchanged results are cleared.
- Character-class rules (`~...`) are not implemented.
- Standard `zN` and `ZN` are not implemented; one-byte `z` and `Z` are legacy project extensions.
- The current `pN` implementation repeats the word `N` times total, rather than appending `N` additional copies as standard Hashcat does.
- Standard `eX`, `3NX`, and `=NX` have the parity gaps listed in [Implementation Scope](#implementation-scope).
- The `A` parser accepts a literal delimited string but does not decode `\xHH` escapes inside it.
- Operations work on bytes, not Unicode code points. UTF-8 sequences may be split or changed byte by byte.
- Output is limited by `MAX_OUTPUT_LEN` and the caller-provided `max_output_len`; emitted data is truncated to leave room for a null terminator.

---

## Compatibility

| Requirement | Details |
|-------------|---------|
| OpenCL version | 1.2+ |
| Rule-language reference | Hashcat 8.1.0 |
| Implementation compatibility | Partial; see [Implementation Scope](#implementation-scope) |
| Encoding | Byte-oriented; no Unicode normalization or code-point-aware transformations |
| Parallelism | Independent word/rule work items |

The operator definitions in this README follow the upstream Hashcat rule reference and the Hashcat 8.0.0/8.1.0 release notes. The kernel's actual support is narrower and is listed above.

---

## OpenCL Kernel Compilation Tester

A minimal Python script that compiles an OpenCL kernel file and reports success or build errors.

### Requirements

```bash
pip install pyopencl
```

An OpenCL-capable platform (GPU or CPU) must be available.

### Usage

```bash
# Default — looks for hashcat_rules_kernel.cl in the current directory
python test_kernel_compile.py

# Specify a kernel file
python test_kernel_compile.py hashcat_rules_kernel.cl
```

### Output

On success, the script prints the loaded source, selected platform/device, and a compilation-success message. On failure, it prints the OpenCL build log and exits with code `1`.

### Notes

- Automatically selects the first available GPU, falling back to CPU if none is found (depending on the tester script's implementation).
- Compilation checks syntax/build compatibility only; it does not execute the kernel or verify transformation parity.
