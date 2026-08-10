def build_ddt(sbox):
    """
    Given an S-box as a list of 2^n integers in [0..2^n-1],
    returns its Difference Distribution Table as a list of lists:
      DDT[Δin][Δout] = # of x in [0..2^n-1] with
                      S[x]⊕S[x⊕Δin] == Δout.
    """
    size = len(sbox)
    # sanity check: size should be a power of two
    assert size & (size-1) == 0, "S-box length must be 2^n"
    n = size.bit_length() - 1

    # initialize DDT with zeros
    ddt = [[0]*size for _ in range(size)]

    # for each input difference Δin
    for delta_in in range(size):
        # for each possible input x
        for x in range(size):
            y1 = sbox[x]
            y2 = sbox[x ^ delta_in]
            delta_out = y1 ^ y2
            ddt[delta_in][delta_out] += 1

    return ddt

# Example usage:
if __name__ == "__main__":
    # Format your S-box as a flat list of 2^n ints, e.g. LTLBC’s 4-bit S-box:
    LTLBC_sbox = [0x9, 0x8, 0xA, 0xC, 0xB, 0x0, 0xE, 0x5, 0x1, 0x2, 0x3, 0x6, 0x7, 0x4, 0xF, 0xD]

    ddt = build_ddt(LTLBC_sbox)

    # Print it in a nice grid
    for row in ddt:
        print(" ".join(f"{v:2d}" for v in row))
