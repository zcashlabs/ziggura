#!/usr/bin/env python3
"""Independent Python reference evaluator and test-vector generator for Orchard
Halo 2 gate and lookup constraint expressions.

License & attribution:
  The pinned Orchard circuit constraint equations, query order, and field
  constants are adapted from the public Zcash Orchard / Halo 2 circuit
  specification and `zakura-sensei-shared` / `orchard` (dual-licensed under
  MIT OR Apache-2.0):
    - https://github.com/zcash/orchard
    - https://github.com/zakura-core/common
      (crates/sensei-shared/src/{constants.rs,programs.rs,programs/algebra.rs,
       queries/mod.rs}, crates/sensei/src/native/{expression_layout.rs,
       verifier/mod.rs}, crates/orchard/src/circuit_data/circuit_description_*)

All three pinned Orchard circuit versions (`insecure`, `fixed`, `post_nu6_3`)
share the exact same 193 gate constraints, 3 lookup arguments, 29 fixed
queries, and 25 advice queries.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys
from typing import List, Sequence, Tuple

# Pallas base field prime p = q_P (Vesta scalar field).
P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
# Pallas scalar field prime q = r_P (Vesta base field).
Q = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001

FIXED_QUERY_COUNT = 29
ADVICE_QUERY_COUNT = 25
GATE_COUNT = 193
LOOKUP_COUNT = 3
PROGRAM_COUNT = 207

# Shared field constants (indices 0..49) matching sensei-shared/src/constants.rs.
CONSTANTS: Tuple[int, ...] = (
    # 0..5: small integers 2, 3, 4, 5, 6, 1
    2,
    3,
    4,
    5,
    6,
    1,
    # 6: 2^10
    1 << 10,
    # 7: 1/2 mod P
    0x2000000000000000000000000000000011234C7E04A67C8DCC96987680000001,
    # 8: 2^124
    1 << 124,
    # 9: 2^6
    1 << 6,
    # 10: t_Q = q - 2^254
    0x00000000000000000000000000000000224698FC0994A8DD8C46EB2100000001,
    # 11: 2^3
    1 << 3,
    # 12: 7
    7,
    # 13: 0
    0,
    # 14: 2^120
    1 << 120,
    # 15: 2^252
    1 << 252,
    # 16: 2^130
    1 << 130,
    # 17: t_P = p - 2^254
    0x00000000000000000000000000000000224698FC094CF91B992D30ED00000001,
    # 18..26: Poseidon P128Pow5T3 MDS (row-major)
    0x0AB5E5B874A68DE7B3D59FBDC8C9EAD497D7A0AB23850B56323F2486D7E11B63,
    0x31916628E58A5ABB293F0F0D886C7954240D4A7CBF7357368ECA5596E996AB5E,
    0x07C045D5F5E9E5A6D803952BBB364FDFA0A3B71A5FB1573519D1CF25D8E8345D,
    0x233162630EBF9ED7F8E24F66822C2D9F3A0A464048BD770AD049CDC8D085167C,
    0x25CAE2599892A8B0B36664548D60957D78F8365C85BBAB07402270113E047A2E,
    0x22F5B5E1E6081C9774938717989A19579AAD3D8262EFD83FF84D806F685F747A,
    0x2E29DD59C64B1037F333AA91C383346421680EABC56BC15DFEE7A9944F84DBE4,
    0x1D1AAB4EC1CD678892D15E7DCEEF1665CBEAF48B3A0624C3C771EFFA43263664,
    0x3BF763086A18936451E0CBEAD65516B975872C39B59A31F615639415F6E85EF1,
    # 27..35: Poseidon P128Pow5T3 MDS_INV (row-major)
    0x2CC057F3FA14687ACC59FFD00DE864434543705F35E98AB5C6DE463CD1404E6B,
    0x32E7C439F2F967E55FD72B55DF208385FADBF8AE7AE24796171840417CAB7576,
    0x2EAE5DF8C3115969F461778ABF6C91FA1403DB6F50302040942645BD7D4464E0,
    0x07BF368481067199DB18B4AEFE68D26D13F074FDE9A18B29A1CA1516A4A1A6A0,
    0x2AEC6906C63F3CF1018A918B9DAC5DADBB1D65040C85C1BFE82425BC1B23A059,
    0x0952E0243AEC2AF01215944A64A246B276B2A7139DB71B36E0541ADF238E0781,
    0x2FCBBA6F9159A219723A63A0C09DAB26AEF9112E952FDBB52A418D8D73A7C908,
    0x1EC7372574F3851BB4DDD4B4D6452256C5E4960D7424CD3776EFAB42D4FBA90B,
    0x0D0C2EFD6472F12A3C26FA4B7D25B1E487A7435D30F8BE81ADC8933C6F3C72EE,
    # 36..46: recomposition powers of two
    1 << 240,
    1 << 5,
    1 << 4,
    1 << 9,
    1 << 250,
    1 << 254,
    1 << 245,
    1 << 140,
    1 << 8,
    1 << 58,
    1 << 249,
    # 47..48: Sinsemilla S[0] fallback point coordinates
    0x0DB5218BE6881F0F1431D4EA7D4AFC7B29A05BAFBEDE62B55A91EB912044EA5F,
    0x2F0F40C2F152A01C9CAF66298493D5D0944A041C2E65BA0117C24F76BF8E6483,
)

assert len(CONSTANTS) == 49
assert (2 * CONSTANTS[7]) % P == 1
assert ((1 << 254) + CONSTANTS[17]) == P
assert ((1 << 254) + CONSTANTS[10]) == Q
assert (CONSTANTS[48] ** 2 - CONSTANTS[47] ** 3 - 5) % P == 0
for _r in range(3):
    for _c in range(3):
        _dot = sum(
            CONSTANTS[18 + 3 * _r + _k] * CONSTANTS[27 + 3 * _k + _c]
            for _k in range(3)
        ) % P
        assert _dot == (1 if _r == _c else 0)


def fp(x: int) -> int:
    return x % P


def vanishing(x: int, root_indices: Sequence[int]) -> int:
    acc = fp(x)
    for idx in root_indices:
        acc = (acc * (CONSTANTS[idx] - x)) % P
    return acc


def selector(f: Sequence[int], query: int, root_indices: Sequence[int]) -> int:
    return vanishing(f[query], root_indices)


def boolean(x: int) -> int:
    return (x * (1 - x)) % P


def select(bit: int, yes: int, no: int) -> int:
    return (bit * yes + (1 - bit) * no) % P


def digit(a: Sequence[int], cur: int, nxt: int, radix_idx: int) -> int:
    return (a[cur] - a[nxt] * CONSTANTS[radix_idx]) % P


def linear(a: Sequence[int], first: int, terms: Sequence[Tuple[int, int]]) -> int:
    acc = a[first]
    for q, c_idx in terms:
        acc = (acc + a[q] * CONSTANTS[c_idx]) % P
    return acc % P


def on_curve(a: Sequence[int], x_q: int, y_q: int) -> int:
    return (a[y_q] * a[y_q] - a[x_q] * a[x_q] * a[x_q] - 5) % P


def secant_x(a: Sequence[int], slope_q: int, x_q: int, other_x_q: int) -> int:
    return (a[slope_q] * a[slope_q] - a[x_q] - a[other_x_q]) % P


def slope_product(
    a: Sequence[int], s_q: int, t_q: int, x_q: int, other_x_q: int
) -> int:
    return ((a[s_q] + a[t_q]) * (a[x_q] - secant_x(a, s_q, x_q, other_x_q))) % P


def interpolate_x(f: Sequence[int], a: Sequence[int], x: int) -> int:
    power = 1
    total = f[0]
    for q in range(3, 10):
        power = (power * x) % P
        total = (total + power * f[q]) % P
    return (total - a[0]) % P


def incomplete_addition(
    a: Sequence[int],
    idx: int,
    slots: Tuple[int, int, int, int],
    bit: int,
    next_y: int,
) -> int:
    s, t, x, next_x = slots
    y = (slope_product(a, s, t, x, 0) * CONSTANTS[7]) % P
    if idx == 0:
        return boolean(bit)
    if idx == 1:
        return (
            a[s] * (a[x] - a[0]) - y + (2 * bit - 1) * a[1]
        ) % P
    if idx == 2:
        return (a[t] * a[t] - a[next_x] - secant_x(a, s, x, 0) - a[x]) % P
    if idx == 3:
        return (a[t] * (a[x] - a[next_x]) - y - next_y) % P
    raise ValueError(f"bad incomplete_addition index: {idx}")


def mix(vals: Sequence[int], coeff_idx: int) -> int:
    return (
        vals[0] * CONSTANTS[coeff_idx]
        + vals[1] * CONSTANTS[coeff_idx + 1]
        + vals[2] * CONSTANTS[coeff_idx + 2]
    ) % P


def pow5(x: int) -> int:
    x2 = (x * x) % P
    x4 = (x2 * x2) % P
    return (x4 * x) % P


def range_body(a: Sequence[int], idx: int) -> int:
    if idx == 0:
        return boolean(a[8])
    if idx == 1:
        return boolean(a[18])
    if idx == 2:
        return fp(a[6] - linear(a, 7, [(8, 38), (18, 37), (19, 9)]))
    if idx == 3:
        return boolean(a[7])
    if idx == 4:
        return boolean(a[8])
    if idx == 5:
        return fp(a[6] - linear(a, 7, [(8, 0), (18, 2), (19, 6)]))
    if idx == 6:
        return fp(a[6] - linear(a, 7, [(8, 9)]))
    if idx == 7:
        return boolean(a[7])
    if idx == 8:
        return fp(a[6] - linear(a, 7, [(22, 0), (18, 6)]))
    if idx == 9:
        return boolean(a[8])
    if idx == 10:
        return fp(a[6] - linear(a, 7, [(8, 37)]))
    if idx == 11:
        return fp(linear(a, 8, [(7, 40), (18, 41)]) - a[6])
    if idx == 12:
        return fp(a[8] + CONSTANTS[16] - CONSTANTS[17] - a[19])
    if idx == 13:
        return fp(a[18] * a[7])
    if idx == 14:
        return fp(a[18] * a[9])
    if idx == 15:
        return fp(a[18] * a[10])
    if idx == 16:
        return fp(linear(a, 7, [(8, 38), (18, 41)]) - a[6])
    if idx == 17:
        return fp(linear(a, 7, [(8, 38)]) + CONSTANTS[43] - CONSTANTS[17] - a[19])
    if idx == 18:
        return fp(a[18] * a[9])
    if idx == 19:
        return fp(a[18] * a[10])
    if idx == 20:
        return fp(linear(a, 7, [(8, 44), (9, 45)]) - a[6])
    if idx == 21:
        return fp(linear(a, 7, [(8, 38), (18, 41)]) - a[6])
    if idx == 22:
        return fp(linear(a, 7, [(8, 38)]) + CONSTANTS[43] - CONSTANTS[17] - a[19])
    if idx == 23:
        return fp(a[18] * a[9])
    if idx == 24:
        return fp(a[18] * a[10])
    if idx == 25:
        return fp(linear(a, 7, [(8, 39), (22, 46), (18, 41)]) - a[6])
    if idx == 26:
        return fp(linear(a, 7, [(8, 39)]) + CONSTANTS[16] - CONSTANTS[17] - a[19])
    if idx == 27:
        return fp(a[18] * a[22])
    if idx == 28:
        return fp(a[18] * a[9])
    if idx == 29:
        return fp(a[18] * a[10])
    if idx == 30:
        return boolean(a[9])
    if idx == 31:
        return fp(a[15] - linear(a, 6, [(7, 0), (22, 6)]))
    if idx == 32:
        return fp(a[5] - linear(a, 15, [(8, 40), (9, 41)]))
    if idx == 33:
        return fp(a[15] + CONSTANTS[16] - CONSTANTS[17] - a[19])
    if idx == 34:
        return fp(a[9] * a[8])
    if idx == 35:
        return fp(a[9] * a[18])
    if idx == 36:
        return fp(a[9] * a[10])
    raise ValueError(f"bad range_body index: {idx}")


def eval_program(f: Sequence[int], a: Sequence[int], index: int) -> int:
    assert len(f) == FIXED_QUERY_COUNT
    assert len(a) == ADVICE_QUERY_COUNT
    assert 0 <= index < PROGRAM_COUNT

    if 0 <= index <= 3:
        sel = selector(f, 18, [0, 1, 2, 3, 4])
        if index == 0:
            body = fp(a[0] - a[1] - a[2] * a[3])
        elif index == 1:
            body = fp(a[0] * (a[4] - a[5]))
        elif index == 2:
            body = fp(a[0] * (1 - a[6]))
        else:
            body = fp(a[1] * (1 - a[7]))
        return fp(sel * body)

    if index == 4:
        return fp(selector(f, 18, [5, 1, 2, 3, 4]) * (a[7] + a[8] - a[6]))

    if index == 5:
        return fp(
            selector(f, 18, [5, 0, 2, 3, 4])
            * (a[11] * CONSTANTS[6] * a[10] - a[9])
        )

    if index in (6, 7):
        return fp(
            selector(f, 19, [0, 1, 2]) * (a[index - 6] * on_curve(a, 0, 1))
        )

    if index == 8:
        return fp(selector(f, 19, [5, 1, 2]) * on_curve(a, 0, 1))

    if index in (9, 10):
        sel = selector(f, 19, [5, 0, 2])
        if index == 9:
            body = fp(
                (a[12] + a[2] + a[0]) * (a[0] - a[2]) * (a[0] - a[2])
                - (a[1] - a[3]) ** 2
            )
        else:
            body = fp(
                (a[13] + a[3]) * (a[0] - a[2])
                - (a[1] - a[3]) * (a[2] - a[12])
            )
        return fp(sel * body)

    if 11 <= index <= 22:
        sel = selector(f, 19, [5, 0, 1])
        sub = index - 11
        if sub == 0:
            body = fp((a[2] - a[0]) * ((a[2] - a[0]) * a[4] - (a[3] - a[1])))
        elif sub == 1:
            body = fp(
                (1 - (a[2] - a[0]) * a[5])
                * (2 * a[1] * a[4] - 3 * a[0] * a[0])
            )
        elif sub == 2:
            body = fp(
                a[0] * a[2] * (a[2] - a[0]) * (a[4] * a[4] - a[0] - a[2] - a[12])
            )
        elif sub == 3:
            body = fp(
                a[0]
                * a[2]
                * (a[2] - a[0])
                * (a[4] * (a[0] - a[12]) - a[1] - a[13])
            )
        elif sub == 4:
            body = fp(
                a[0] * a[2] * (a[3] + a[1]) * (a[4] * a[4] - a[0] - a[2] - a[12])
            )
        elif sub == 5:
            body = fp(
                a[0]
                * a[2]
                * (a[3] + a[1])
                * (a[4] * (a[0] - a[12]) - a[1] - a[13])
            )
        elif sub == 6:
            body = fp((1 - a[0] * a[6]) * (a[12] - a[2]))
        elif sub == 7:
            body = fp((1 - a[0] * a[6]) * (a[13] - a[3]))
        elif sub == 8:
            body = fp((1 - a[2] * a[7]) * (a[12] - a[0]))
        elif sub == 9:
            body = fp((1 - a[2] * a[7]) * (a[13] - a[1]))
        elif sub == 10:
            body = fp(
                (1 - (a[2] - a[0]) * a[5] - (a[3] + a[1]) * a[8]) * a[12]
            )
        else:
            body = fp(
                (1 - (a[2] - a[0]) * a[5] - (a[3] + a[1]) * a[8]) * a[13]
            )
        return fp(sel * body)

    if index == 23:
        return fp(
            selector(f, 18, [5, 0, 1, 3, 4])
            * (a[4] - slope_product(a, 14, 15, 13, 16) * CONSTANTS[7])
        )

    if 24 <= index <= 29:
        sel = selector(f, 18, [5, 0, 1, 2, 4])
        sub = index - 24
        if sub == 0:
            body = fp(a[0] - a[16])
        elif sub == 1:
            body = fp(a[1] - a[17])
        else:
            body = incomplete_addition(
                a,
                sub - 2,
                (4, 5, 3, 13),
                digit(a, 9, 11, 0),
                fp(slope_product(a, 14, 15, 13, 16) * CONSTANTS[7]),
            )
        return fp(sel * body)

    if 30 <= index <= 33:
        sel = selector(f, 18, [5, 0, 1, 2, 3])
        body = incomplete_addition(
            a, index - 30, (4, 5, 3, 13), digit(a, 9, 11, 0), a[14]
        )
        return fp(sel * body)

    if index == 34:
        return fp(
            selector(f, 20, [0, 1, 2, 3])
            * (a[8] - slope_product(a, 19, 12, 18, 16) * CONSTANTS[7])
        )

    if 35 <= index <= 40:
        sel = selector(f, 20, [5, 1, 2, 3])
        sub = index - 35
        if sub == 0:
            body = fp(a[0] - a[16])
        elif sub == 1:
            body = fp(a[1] - a[17])
        else:
            body = incomplete_addition(
                a,
                sub - 2,
                (8, 2, 7, 18),
                digit(a, 6, 20, 0),
                fp(slope_product(a, 19, 12, 18, 16) * CONSTANTS[7]),
            )
        return fp(sel * body)

    if 41 <= index <= 44:
        sel = selector(f, 20, [5, 0, 2, 3])
        body = incomplete_addition(
            a, index - 41, (8, 2, 7, 18), digit(a, 6, 20, 0), a[19]
        )
        return fp(sel * body)

    if index in (45, 46):
        sel = selector(f, 20, [5, 0, 1, 3])
        bit = fp(a[10] - 2 * a[11])
        if index == 45:
            body = boolean(bit)
        else:
            body = select(bit, fp(a[9] - a[21]), fp(a[9] + a[21]))
        return fp(sel * body)

    if 47 <= index <= 51:
        sel = selector(f, 20, [5, 0, 1, 2])
        sub = index - 47
        if sub == 0:
            body = fp(a[8] - (a[7] + a[23] * (CONSTANTS[8] * CONSTANTS[9])))
        elif sub == 1:
            body = fp(a[20] - a[7] - CONSTANTS[10])
        elif sub == 2:
            body = fp(a[23] * (a[6] - CONSTANTS[8]))
        elif sub == 3:
            body = fp(a[23] * a[18])
        else:
            body = fp((1 - a[23]) * (1 - a[6] * a[22]) * a[18])
        return fp(sel * body)

    if 52 <= index <= 54:
        sel = selector(f, 21, [0, 1, 2])
        bit = digit(a, 10, 9, 0)
        sub = index - 52
        if sub == 0:
            body = boolean(bit)
        elif sub == 1:
            body = select(bit, a[0], fp(a[0] - a[16]))
        else:
            body = select(bit, a[1], fp(a[1] + a[17]))
        return fp(sel * body)

    if 55 <= index <= 58:
        sel = f[22]
        sub = index - 55
        if sub == 0:
            body = vanishing(digit(a, 4, 14, 11), [5, 0, 1, 2, 3, 4, 12])
        elif sub == 1:
            body = interpolate_x(f, a, digit(a, 4, 14, 11))
        elif sub == 2:
            body = fp(a[5] * a[5] - a[1] - f[2])
        else:
            body = on_curve(a, 0, 1)
        return fp(sel * body)

    if 59 <= index <= 62:
        sel = f[23]
        sub = index - 59
        if sub == 0:
            body = interpolate_x(f, a, a[4])
        elif sub == 1:
            body = fp(a[5] * a[5] - a[1] - f[2])
        elif sub == 2:
            body = on_curve(a, 0, 1)
        else:
            body = vanishing(a[4], [5, 0, 1, 2, 3, 4, 12])
        return fp(sel * body)

    if 63 <= index <= 66:
        sel = selector(f, 21, [5, 1, 2])
        sub = index - 63
        if sub == 0:
            body = boolean(a[5])
        elif sub == 1:
            body = fp(a[4] * a[4] - 1)
        elif sub == 2:
            body = fp((a[1] - a[3]) * (a[1] + a[3]))
        else:
            body = fp(a[4] * a[1] - a[3])
        return fp(sel * body)

    if 67 <= index <= 74:
        sel = selector(f, 21, [5, 0, 2])
        sub = index - 67
        if sub == 0:
            body = fp(a[8] * a[7])
        elif sub == 1:
            body = fp(a[8] * (a[18] - a[24] * CONSTANTS[14]))
        elif sub == 2:
            body = fp(a[8] * boolean(digit(a, 19, 18, 11)))
        elif sub == 3:
            body = fp(a[8] * a[22])
        elif sub == 4:
            body = vanishing(a[7], [5, 0, 1])
        elif sub == 5:
            body = boolean(a[8])
        elif sub == 6:
            body = fp(a[24] - linear(a, 7, [(8, 2)]))
        else:
            body = fp(
                a[6] - (digit(a, 20, 24, 15) + CONSTANTS[16] - CONSTANTS[17])
            )
        return fp(sel * body)

    if 75 <= index <= 77:
        sel = selector(f, 21, [5, 0, 1])
        row = index - 75
        state = [
            pow5(fp(a[6] + f[4])),
            pow5(fp(a[7] + f[5])),
            pow5(fp(a[8] + f[6])),
        ]
        out_slot = (22, 18, 19)[row]
        return fp(sel * (mix(state, 18 + 3 * row) - a[out_slot]))

    if 78 <= index <= 81:
        sel = selector(f, 24, [0, 1, 2])
        if index == 78:
            body = fp(pow5(fp(a[6] + f[4])) - a[5])
        else:
            row = index - 79
            inp = fp(
                mix([a[5], fp(a[7] + f[5]), fp(a[8] + f[6])], 18 + 3 * row)
                + f[7 + row]
            )
            lhs = pow5(inp) if row == 0 else inp
            rhs = mix([a[22], a[18], a[19]], 27 + 3 * row)
            body = fp(lhs - rhs)
        return fp(sel * body)

    if 82 <= index <= 84:
        sel = selector(f, 24, [5, 1, 2])
        sub = index - 82
        if sub == 0:
            body = fp(a[20] + a[6] - a[22])
        elif sub == 1:
            body = fp(a[23] + a[7] - a[18])
        else:
            body = fp(a[24] - a[19])
        return fp(sel * body)

    if index == 85:
        return fp(
            selector(f, 24, [5, 0, 2])
            * (2 * f[0] - slope_product(a, 3, 4, 0, 1))
        )

    if index in (86, 87):
        sel = f[16]
        if index == 86:
            body = fp(a[4] * a[4] - (a[16] + secant_x(a, 3, 0, 1) + a[0]))
        else:
            c10 = fp(f[10] * (f[10] - 1))
            body = fp(
                4 * a[4] * (a[0] - a[16])
                - (
                    2 * slope_product(a, 3, 4, 0, 1)
                    + (2 - c10) * slope_product(a, 13, 14, 16, 17)
                    + 2 * c10 * a[13]
                )
            )
        return fp(sel * body)

    if 88 <= index <= 90:
        sel = selector(f, 24, [5, 0, 1])
        sub = index - 88
        if sub == 0:
            body = fp(a[2] - select(a[4], a[1], a[0]))
        elif sub == 1:
            body = fp(a[3] - select(a[4], a[0], a[1]))
        else:
            body = boolean(a[4])
        return fp(sel * body)

    if 91 <= index <= 94:
        sel = selector(f, 25, [0, 1, 2, 3, 4])
        sub = index - 91
        if sub == 0:
            body = fp(digit(a, 0, 16, 6) - a[14])
        elif sub == 1:
            body = fp(
                a[16]
                + (digit(a, 1, 17, 6) + a[12] * CONSTANTS[6]) * CONSTANTS[36]
                - a[3]
            )
        elif sub == 2:
            body = fp(linear(a, 13, [(2, 37)]) - a[4])
        else:
            body = fp(a[17] - linear(a, 12, [(13, 37)]))
        return fp(sel * body)

    if index == 95:
        return fp(
            selector(f, 25, [5, 1, 2, 3, 4])
            * (2 * f[3] - slope_product(a, 8, 9, 5, 6))
        )

    if index in (96, 97):
        sel = f[17]
        if index == 96:
            body = fp(a[9] * a[9] - (a[15] + secant_x(a, 8, 5, 6) + a[5]))
        else:
            c13 = fp(f[13] * (f[13] - 1))
            body = fp(
                4 * a[9] * (a[5] - a[15])
                - (
                    2 * slope_product(a, 8, 9, 5, 6)
                    + (2 - c13) * slope_product(a, 19, 10, 15, 22)
                    + 2 * c13 * a[19]
                )
            )
        return fp(sel * body)

    if 98 <= index <= 100:
        sel = selector(f, 26, [0, 1, 2, 3, 4, 12])
        sub = index - 98
        if sub == 0:
            body = fp(a[7] - select(a[9], a[6], a[5]))
        elif sub == 1:
            body = fp(a[8] - select(a[9], a[5], a[6]))
        else:
            body = boolean(a[9])
        return fp(sel * body)

    if 101 <= index <= 104:
        sel = selector(f, 26, [5, 1, 2, 3, 4, 12])
        sub = index - 101
        if sub == 0:
            body = fp(digit(a, 5, 15, 6) - a[10])
        elif sub == 1:
            body = fp(
                a[15]
                + (digit(a, 6, 22, 6) + a[18] * CONSTANTS[6]) * CONSTANTS[36]
                - a[8]
            )
        elif sub == 2:
            body = fp(linear(a, 19, [(7, 37)]) - a[9])
        else:
            body = fp(a[22] - linear(a, 18, [(19, 37)]))
        return fp(sel * body)

    if 105 <= index <= 118:
        sel = selector(f, 25, [5, 0, 2, 3, 4])
        sub = index - 105
        if sub == 0:
            body = boolean(a[4])
        elif sub == 1:
            body = boolean(a[14])
        elif sub == 2:
            body = fp(a[2] - linear(a, 3, [(4, 38), (5, 37)]))
        elif sub == 3:
            body = fp(a[12] - linear(a, 13, [(14, 39)]))
        elif sub == 4:
            body = fp(linear(a, 1, [(3, 40), (4, 41)]) - a[0])
        elif sub == 5:
            body = fp(linear(a, 5, [(17, 37), (13, 42), (14, 41)]) - a[16])
        elif sub == 6:
            body = fp(a[4] * a[3])
        elif sub == 7:
            body = fp(a[4] * a[6])
        elif sub == 8:
            body = fp(a[1] + CONSTANTS[16] - CONSTANTS[17] - a[7])
        elif sub == 9:
            body = fp(a[4] * a[8])
        elif sub == 10:
            body = fp(a[14] * a[13])
        elif sub == 11:
            body = fp(a[14] * a[22])
        elif sub == 12:
            body = fp(
                linear(a, 5, [(17, 37)]) + CONSTANTS[43] - CONSTANTS[17] - a[18]
            )
        else:
            body = fp(a[14] * a[19])
        return fp(sel * body)

    # 119..155: old-note range checks
    old_note_selectors = (
        (119, 121, 25, [5, 0, 1, 3, 4]),
        (122, 124, 25, [5, 0, 1, 2, 4]),
        (125, 125, 25, [5, 0, 1, 2, 3]),
        (126, 127, 26, [5, 0, 2, 3, 4, 12]),
        (128, 129, 26, [5, 0, 1, 3, 4, 12]),
        (130, 134, 26, [5, 0, 1, 2, 4, 12]),
        (135, 138, 26, [5, 0, 1, 2, 3, 12]),
        (139, 139, 26, [5, 0, 1, 2, 3, 4]),
        (140, 143, 27, [0, 1, 2, 3, 4, 12]),
        (144, 148, 27, [5, 1, 2, 3, 4, 12]),
        (149, 155, 27, [5, 0, 2, 3, 4, 12]),
    )
    if 119 <= index <= 155:
        for lo, hi, q, roots in old_note_selectors:
            if lo <= index <= hi:
                return fp(selector(f, q, roots) * range_body(a, index - 119))
        raise AssertionError("unreachable")

    # 156..192: new-note range checks
    new_note_selectors = (
        (156, 158, 27, [5, 0, 1, 3, 4, 12]),
        (159, 161, 27, [5, 0, 1, 2, 4, 12]),
        (162, 162, 27, [5, 0, 1, 2, 3, 12]),
        (163, 164, 27, [5, 0, 1, 2, 3, 4]),
        (165, 166, 28, [0, 1, 2, 3, 4, 12]),
        (167, 171, 28, [5, 1, 2, 3, 4, 12]),
        (172, 175, 28, [5, 0, 2, 3, 4, 12]),
        (176, 176, 28, [5, 0, 1, 3, 4, 12]),
        (177, 180, 28, [5, 0, 1, 2, 4, 12]),
        (181, 185, 28, [5, 0, 1, 2, 3, 12]),
        (186, 192, 28, [5, 0, 1, 2, 3, 4]),
    )
    if 156 <= index <= 192:
        for lo, hi, q, roots in new_note_selectors:
            if lo <= index <= hi:
                return fp(selector(f, q, roots) * range_body(a, index - 156))
        raise AssertionError("unreachable")

    # 193..194: range-check lookup
    if index == 193:
        return fp(f[14] * select(f[15], digit(a, 9, 10, 6), a[9]))
    if index == 194:
        return fp(f[1])

    # 195..206: Sinsemilla lookups
    if 195 <= index <= 206:
        if index < 201:
            q, ctrl, (x, y, s, t, inp, word) = 16, 10, (0, 1, 3, 4, 2, 12)
        else:
            q, ctrl, (x, y, s, t, inp, word) = 17, 13, (5, 6, 8, 9, 7, 18)
        sub = (index - 195) % 6
        if sub == 0:
            return fp(
                f[q]
                * (
                    a[inp]
                    - (f[ctrl] - f[ctrl] * (f[ctrl] - 1))
                    * a[word]
                    * CONSTANTS[6]
                )
            )
        if sub == 1:
            return fp(f[q] * a[y] + (1 - f[q]) * CONSTANTS[47])
        if sub == 2:
            return fp(
                f[q]
                * (
                    slope_product(a, s, t, x, y) * CONSTANTS[7]
                    - a[s] * (a[x] - a[y])
                )
                + (1 - f[q]) * CONSTANTS[48]
            )
        if sub == 3:
            return fp(f[1])
        if sub == 4:
            return fp(f[11])
        return fp(f[12])

    raise AssertionError("unreachable")


def eval_gate(f: Sequence[int], a: Sequence[int], index: int) -> int:
    assert 0 <= index < GATE_COUNT
    return eval_program(f, a, index)


def eval_lookup(
    f: Sequence[int], a: Sequence[int], index: int, theta: int
) -> Tuple[int, int]:
    ranges = (
        ((193, 194), (194, 195)),
        ((195, 198), (198, 201)),
        ((201, 204), (204, 207)),
    )
    in_range, tbl_range = ranges[index]
    in_acc = 0
    for i in range(in_range[0], in_range[1]):
        in_acc = (in_acc * theta + eval_program(f, a, i)) % P
    tbl_acc = 0
    for i in range(tbl_range[0], tbl_range[1]):
        tbl_acc = (tbl_acc * theta + eval_program(f, a, i)) % P
    return (in_acc, tbl_acc)


def hash_fp(domain: bytes, counter: int) -> int:
    digest = hashlib.sha256(domain + struct.pack("<I", counter)).digest()
    val = int.from_bytes(digest, "little") % P
    return val if val != 0 else 1


def build_vectors() -> List[Tuple[List[int], List[int], int]]:
    vectors: List[Tuple[List[int], List[int], int]] = []

    # Vector 0: arbitrary full-255-bit nonzero values everywhere.
    f0 = [hash_fp(b"zakura-halo-gates-v0-fixed", i) for i in range(FIXED_QUERY_COUNT)]
    a0 = [hash_fp(b"zakura-halo-gates-v0-advice", i) for i in range(ADVICE_QUERY_COUNT)]
    t0 = hash_fp(b"zakura-halo-gates-v0-theta", 0)
    vectors.append((f0, a0, t0))

    # Vector 1: second independent arbitrary full-255-bit nonzero set.
    f1 = [hash_fp(b"zakura-halo-gates-v1-fixed", i) for i in range(FIXED_QUERY_COUNT)]
    a1 = [hash_fp(b"zakura-halo-gates-v1-advice", i) for i in range(ADVICE_QUERY_COUNT)]
    t1 = hash_fp(b"zakura-halo-gates-v1-theta", 0)
    vectors.append((f1, a1, t1))

    # Vector 2: boundary residues near 0 and p-1, including selector values 1..7.
    f2 = [(P - 1 - i) if (i % 3 == 0) else ((i % 7) + 1) for i in range(FIXED_QUERY_COUNT)]
    a2 = [(P - 1 - 2 * i) if (i % 2 == 0) else (3 * i + 1) for i in range(ADVICE_QUERY_COUNT)]
    t2 = P - 1
    vectors.append((f2, a2, t2))

    # Vector 3: all-zero fixed & advice with nonzero theta (exercises lookup fallback S[0]).
    f3 = [0] * FIXED_QUERY_COUNT
    a3 = [0] * ADVICE_QUERY_COUNT
    t3 = hash_fp(b"zakura-halo-gates-v3-theta", 0)
    vectors.append((f3, a3, t3))

    # Vector 4: all-one fixed with arbitrary nonzero advice and theta = 0 (exercises active
    # uncompressed selectors, select(1, ...), and theta=0 Horner folding).
    f4 = [1] * FIXED_QUERY_COUNT
    a4 = [hash_fp(b"zakura-halo-gates-v4-advice", i) for i in range(ADVICE_QUERY_COUNT)]
    t4 = 0
    vectors.append((f4, a4, t4))

    return vectors


def write_vectors(path: pathlib.Path) -> None:
    vectors = build_vectors()
    buf = bytearray()
    buf.extend(b"ZGATES01")
    buf.extend(
        struct.pack(
            "<6I",
            1,
            len(vectors),
            FIXED_QUERY_COUNT,
            ADVICE_QUERY_COUNT,
            GATE_COUNT,
            LOOKUP_COUNT,
        )
    )
    assert len(buf) == 32

    for f_vals, a_vals, theta in vectors:
        for v in f_vals:
            buf.extend(v.to_bytes(32, "little"))
        for v in a_vals:
            buf.extend(v.to_bytes(32, "little"))
        buf.extend(theta.to_bytes(32, "little"))
        for g in range(GATE_COUNT):
            buf.extend(eval_gate(f_vals, a_vals, g).to_bytes(32, "little"))
        for l in range(LOOKUP_COUNT):
            inp, tbl = eval_lookup(f_vals, a_vals, l, theta)
            buf.extend(inp.to_bytes(32, "little"))
            buf.extend(tbl.to_bytes(32, "little"))

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    print(f"Wrote {len(vectors)} vectors ({len(buf)} bytes) to {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=pathlib.Path("src/testdata/halo2/halo-gate-vectors.bin"),
        help="Output binary test vector file.",
    )
    args = parser.parse_args()
    write_vectors(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
