import math
class CryptoCipher:
    rounds = 2  # Default number of rounds

    # Permutation table for upper_permutation (64 entries)
    '''
    B = [
        0x12, 0x16, 0x1E, 0x1A, 0x11, 0x15, 0x1D, 0x19, 0x10, 0x14, 0x1C, 0x18, 0x13, 0x17,
        0x1F, 0x1B, 0x36, 0x3A, 0x3E, 0x32, 0x35, 0x39, 0x3D, 0x31, 0x34, 0x38, 0x3C, 0x30,
        0x37, 0x3B, 0x3F, 0x33, 0x02, 0x06, 0x0E, 0x0A, 0x01, 0x05, 0x0D, 0x09, 0x00, 0x04,
        0x0C, 0x08, 0x03, 0x07, 0x0F, 0x0B, 0x26, 0x2A, 0x2E, 0x22, 0x25, 0x29, 0x2D, 0x21,
        0x24, 0x28, 0x2C, 0x20, 0x27, 0x2B, 0x2F, 0x23
    ]
    '''
    B= [0x28, 0x24, 0x20, 0x2C, 0x29, 0x25, 0x21, 0x2D,
     0x2B, 0x27, 0x23, 0x2F, 0x2A, 0x26, 0x22, 0x2E,
     0x08, 0x04, 0x00, 0x0C, 0x09, 0x05, 0x01, 0x0D,
     0x0B, 0x07, 0x03, 0x0F, 0x0A, 0x06, 0x02, 0x0E,
     0x3B, 0x37, 0x33, 0x3F, 0x38, 0x34, 0x30, 0x3C,
     0x39, 0x35, 0x31, 0x3D, 0x3A, 0x36, 0x32, 0x3E,
     0x1B, 0x17, 0x13, 0x1F, 0x18, 0x14, 0x10, 0x1C,
     0x19, 0x15, 0x11, 0x1D, 0x1A, 0x16, 0x12, 0x1E]

    sbox = [0x9, 0x8, 0xA, 0xC, 0xB, 0x0, 0xE, 0x5, 0x1, 0x2, 0x3, 0x6, 0x7, 0x4, 0xF, 0xD]
    def __init__(self, rounds):
        self.rounds = rounds

    '''
    def upper_permutation(self, state_list):
        # Permute the state using B table
        temp = [0] * 64
        for i in range(64):
            temp[self.B[i]] = state_list[i]
        return temp
    '''

    def upper_permutation(self, state_list):
        # Permute the state using B table
        temp = [0] * 64
        for i in range(64):
            temp[i] = state_list[self.B[i]]
        return temp

    def mixing_layer(self, state_list):
        # Apply mixing operations to the state
        y = [0] * 64
        for bit in range(16):
            a0 = (bit + 5) % 16
            # First block (bits 0-15 and 16-31)
            y[bit] = self.xor(state_list[a0], state_list[16 + a0], state_list[bit])
            y[bit + 16] = self.xor(state_list[a0], state_list[16 + a0], state_list[bit + 16])

            a1 = (bit + 9) % 16
            # Second block (bits 32-47 and 48-63)
            y[bit + 32] = self.xor(state_list[32 + a1], state_list[48 + a1], state_list[bit + 32])
            y[bit + 48] = self.xor(state_list[32 + a1], state_list[48 + a1], state_list[bit + 48])
        return y

    def xor(self, a, b, c):
        ai, bi, ci = int(a), int(b), int(c)

        # sanity checks
        if ai not in (0, 1) or bi not in (0, 1) or ci not in (0, 1):
            raise ValueError("Arguments must be bits (0 or 1) or booleans.")

        return ai ^ bi ^ ci

    def subcell(self, state_list):
        """Apply S-box to each 4-bit nibble of a 64-bit state list.

        - state_list: list (or iterable) of 64 bits (0/1 or bools/ints).
        - Splits the list into 16 nibbles (4 bits each), interprets each nibble
          as a 4-bit integer (MSB first), looks up the replacement 4-bit value in
          self.sbox, and converts that back to 4 bits (MSB first).
        - Returns a list of 64 bits (ints 0/1) in the same nibble order.
        """
        if len(state_list) != 64:
            raise ValueError("subcell expects a 64-bit state list")

        output = []
        for nib in range(16):
            start = nib * 4
            # Ensure we treat bits as integers (in case they are booleans or strings)
            nib_bits = [int(state_list[start + i]) for i in range(4)]
            # Convert MSB-first nibble to integer: b0*8 + b1*4 + b2*2 + b3*1
            nib_num = (nib_bits[0] << 3) | (nib_bits[1] << 2) | (nib_bits[2] << 1) | nib_bits[3]
            # Substitute using sbox (value 0..15)
            new_val = self.sbox[nib_num]
            # Convert substituted value back to 4 binary digits (MSB-first)
            bin_str = format(new_val, '04b')
            output.extend(int(ch) for ch in bin_str)
        return output


    def hex_encrypt(self, xu):
        # Convert 64-bit input to list of integers
        if len(xu) != 64:
            raise ValueError("Input must be 64 bits")
        state = [int(bit) for bit in xu]

        # Helper function to convert binary list to hex string
        def bin_list_to_hex(bin_list):
            bin_str = ''.join(str(b) for b in bin_list)
            # Convert to hex and pad to 16 characters (64 bits = 16 hex digits)
            hex_str = hex(int(bin_str, 2))[2:].upper().zfill(16)
            return hex_str

        print(f"Initial: {bin_list_to_hex(state)}")
        for i in range(self.rounds):
            state = self.upper_permutation(state)
            print(f"x {i}: {bin_list_to_hex(state)}")
            state = self.mixing_layer(state)
            print(f"y {i}: {bin_list_to_hex(state)}")
            state = self.subcell(state)
            # Print round output as hex string
            print(f"Round {i + 1}: {bin_list_to_hex(state)}")
        return ''.join(str(b) for b in state)

    def hex_to_binary(self, hex_str):
        # Remove '0x' prefix if present and convert to binary
        binary_str = bin(int(hex_str, 16))[2:]
        # Pad with leading zeros to maintain byte alignment
        return binary_str.zfill(64)

    def binary_to_hex(self, bin_str):
        # Convert binary string to hex and remove '0x' prefix
        hex_str = hex(int(bin_str, 2))[2:]
        # Pad with leading zero if necessary to ensure even hex digits
        return hex_str.zfill(len(bin_str) // 4 + (len(bin_str) % 4 != 0))

    def binary_encrypt(self, xu):
        # Convert 64-bit input to list of integers
        if len(xu) != 64:
            raise ValueError("Input must be 64 bits")
        state = [int(bit) for bit in xu]

        print(f"Initial: {''.join(str(b) for b in state)}")
        for i in range(self.rounds):
            state = self.upper_permutation(state)
            # x=hex(int((str(b) for b in state),2))
            print(f"x {i}: {''.join(str(b) for b in state)}")
            state = self.mixing_layer(state)
            print(f"y {i}: {''.join(str(b) for b in state)}")
            state = self.subcell(state)
            # Print round output as 64-bit string
            print(f"Round {i + 1}: {''.join(str(b) for b in state)}")
        return ''.join(str(b) for b in state)


# Example usage
if __name__ == "__main__":
    # Initialize with 3 rounds and 64-bit input
    cipher = CryptoCipher(rounds=2)
    # Example input (64 bits)
    hex_str = "0x0842028548028205"
    input_bits = cipher.hex_to_binary(hex_str)
    output_hex = cipher.hex_encrypt(input_bits)
    output_binary = cipher.binary_encrypt(input_bits)