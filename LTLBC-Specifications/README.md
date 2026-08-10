# LTLBC Specifications

This directory contains the foundational Python scripts used to define, implement, and analyze the LTLBC block cipher. These files provide both the core encryption mechanics and the preliminary differential cryptanalysis tools required before executing advanced attacks (such as Boomerang Cryptanalysis).

## 📁 Directory Contents

### 1. `LTLBC_Cryptography.py`
**Purpose:** The core encryption implementation of the LTLBC block cipher. 

**Description:** This script simulates the step-by-step encryption process of the cipher. By inputting an initial plaintext and defining the desired number of encryption rounds, the script executes the cipher's structural components.

**Outputs:** It serves as an excellent debugging and visualization tool by printing the state of the cipher at the end of every operational stage:
*   **BitPermutation**
*   **MixWord**
*   **Subcell**

All intermediate states and final outputs are printed in both **binary** and **hexadecimal** formats for easy tracking and verification.

---

### 2. `DDT_of_LTLBC.py`
**Purpose:** Difference Distribution Table (DDT) generator.

**Description:** This script takes the cipher's Substitution Box (S-box) as an input and generates its corresponding Difference Distribution Table. 

**Usage Note:** While this specific script is not the primary driver for the boomerang attack, it provides a highly useful visual representation of the DDT, helping researchers manually inspect differential propagations and visually identify potential vulnerabilities.

---

### 3. `DDT_calculator.py`
**Purpose:** Advanced DDT analysis and weight calculation.

**Description:** This is the more analytically valuable version of the DDT script, specifically tailored for differential and boomerang cryptanalysis. Like the previous file, it generates the DDT based on the S-box, but it goes a step further by calculating the cryptographic **weight** of each (input, output) differential pair.

**Weight Formula:** 
The script calculates the weight using the following formula:
`Weight = 4 - math.log2(DDT_number)`

By assigning weights to these pairs, this tool makes it significantly easier to algorithmically search for and string together the high-probability differential trails necessary for a successful boomerang attack.

## 🚀 How to Use
Ensure you have 🐍Python 3 installed. You can run any of the scripts directly from your terminal:

```bash
python LTLBC_Cryptography.py
python DDT_of_LTLBC.py
python DDT_calculator.py
