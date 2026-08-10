import math

sbox = [0x9, 0x8, 0xA, 0xC, 0xB, 0x0, 0xE, 0x5, 0x1, 0x2, 0x3, 0x6, 0x7, 0x4, 0xF, 0xD]
# this is the decryption sbox:
#sbox =[5, 8, 9, 0xa, 0xd, 7, 0xb, 0xc, 1, 0, 2, 4, 3, 0xf, 6, 0xe]
ddt = [[0] * 16 for _ in range(16)]

for dx in range(16):
    for x in range(16):
        x2 = x ^ dx
        dy = sbox[x] ^ sbox[x2]
        ddt[dx][dy] += 1

# Print DDT
for dx in range(16):
    for dy in range(16):
        count = ddt[dx][dy]
        if count > 0:
            weight = 4 - math.log2(count)  # Since probability = count/16
            print(f"Δin={dx:01x}, Δout={dy:01x}, count={count}, weight={weight}")
