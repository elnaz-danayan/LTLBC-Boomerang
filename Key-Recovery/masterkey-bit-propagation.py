"""
Computes J: the set of plaintext bit positions that can differ between a
plaintext P1 and its Delta-partner P2, for ANY key K0 -- i.e. the smallest
closed, key-independent structure a rectangle attack can be built on for
this distinguisher.

 J is the *backward* (differential) span: the union, over the 36 bit coordinates
of Delta's 9 active nibbles, of the support of L^{-1} applied to each unit
vector.

Bit numbering: position 1 = rightmost(least significant) bit of the 64-bit
word, position 64 = leftmost (most significant) bit.
"""

# ---------------------------------------------------------------------
# 1. The cipher's public linear layer, L = MixWord o PermuteBits
# ---------------------------------------------------------------------

# PermuteBits table B(i)
B = [18, 22, 30, 26, 17, 21, 29, 25, 16, 20, 28, 24, 19, 23, 31, 27,
     54, 58, 62, 50, 53, 57, 61, 49, 52, 56, 60, 48, 55, 59, 63, 51,
      2,  6, 14, 10,  1,  5, 13,  9,  0,  4, 12,  8,  3,  7, 15, 11,
     38, 42, 46, 34, 37, 41, 45, 33, 36, 40, 44, 32, 39, 43, 47, 35]
assert len(B) == 64 and sorted(B) == list(range(64))

B_INV = [0] * 64
for i, dest in enumerate(B):
    B_INV[dest] = i


def permute_bits(x: int) -> int:
    """Apply PermuteBits to a 64-bit integer (bit 0 = MSB)."""
    out = 0
    for i in range(64):
        bit = (x >> (63 - i)) & 1
        out |= bit << (63 - B[i])
    return out


def permute_bits_inv(x: int) -> int:
    """Inverse of permute_bits."""
    out = 0
    for i in range(64):
        bit = (x >> (63 - i)) & 1
        out |= bit << (63 - B_INV[i])
    return out


def rotl16(w: int, r: int) -> int:
    return ((w << r) | (w >> (16 - r))) & 0xFFFF


def mix_word(x: int) -> int:
    """MixWord: splits the 64-bit state into four 16-bit words and mixes
    them with the two rotations (5 and 9). MixWord
    is its own inverse."""
    x0 = (x >> 48) & 0xFFFF
    x1 = (x >> 32) & 0xFFFF
    x2 = (x >> 16) & 0xFFFF
    x3 = x & 0xFFFF
    a = rotl16(x0 ^ x1, 5)
    b = rotl16(x2 ^ x3, 9)
    y0, y1 = x0 ^ a, x1 ^ a
    y2, y3 = x2 ^ b, x3 ^ b
    return (y0 << 48) | (y1 << 32) | (y2 << 16) | y3


def L(x: int) -> int:
    return mix_word(permute_bits(x))


def L_inv(x: int) -> int:
    # MixWord is an involution, so L^{-1} = PermuteBits^{-1} o MixWord.
    return permute_bits_inv(mix_word(x))


# ---------------------------------------------------------------------
# 2. The distinguisher's top difference, Delta, and its active nibbles
# ---------------------------------------------------------------------

DELTA = 0x8242008402020004

# nibble j occupies bit positions 4j, 4j+1, 4j+2, 4j+3 (0-indexed from left)
active_nibbles = [j for j in range(16) if (DELTA >> (60 - 4 * j)) & 0xF]
B_DELTA = [4 * j + k for j in active_nibbles for k in range(4)]  # 36 bit positions

print("Delta's active nibbles:", active_nibbles)
print("B_Delta (36 bit positions):", B_DELTA)

# ---------------------------------------------------------------------
# 3. J = union of supp(L^{-1}(e_r)) over the 36 positions r in B_Delta
# ---------------------------------------------------------------------

def unit_vector(pos: int) -> int:
    """64-bit integer with a single 1 at bit position `pos` (0 = MSB)."""
    return 1 << (63 - pos)


J = set()
for r in B_DELTA:
    v = L_inv(unit_vector(r))
    support = {i for i in range(64) if (v >> (63 - i)) & 1}
    J |= support

J = sorted(J)
print("\n|J| =", len(J))

# ---------------------------------------------------------------------
# 4. Convert to the paper's own bit-numbering convention (1..64, counted
#    from the right): bit d = 64 - i.
# ---------------------------------------------------------------------

J_thesis_numbering = sorted(64 - i for i in J)
fixed_13 = sorted(set(range(1, 65)) - set(J_thesis_numbering))
print("\nJ in paper's numbering (d = 64 - i):")
print(J_thesis_numbering)
print("\nThe 13 bits NOT in J (fixed bits of the closed structure):")
print(fixed_13)
