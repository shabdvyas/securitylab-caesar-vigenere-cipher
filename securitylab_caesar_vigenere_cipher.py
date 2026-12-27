"""Caesar & Vigenere Cipher Lab - classical cipher education (not for real security)."""
ENGLISH_FREQ = [.0817,.0149,.0278,.0425,.1270,.0223,.0202,.0609,.0697,.0015,.0077,.0403,.0241,
                .0675,.0751,.0193,.0010,.0599,.0633,.0906,.0276,.0098,.0236,.0015,.0197,.0007]

def _shift_char(ch, shift):
    if ch.isalpha():
        base = ord("A") if ch.isupper() else ord("a")
        return chr((ord(ch) - base + shift) % 26 + base)
    return ch

def caesar(text, shift):
    return "".join(_shift_char(c, shift) for c in text)

def caesar_decrypt(text, shift):
    return caesar(text, -shift)

def vigenere(text, key, decrypt=False):
    if not key.isalpha(): raise ValueError("key must contain only letters")
    shifts = [ord(c.lower()) - 97 for c in key]
    out, i = [], 0
    for ch in text:
        if ch.isalpha():
            s = shifts[i % len(shifts)]
            out.append(_shift_char(ch, -s if decrypt else s)); i += 1
        else:
            out.append(ch)
    return "".join(out)

def chi_squared(text):
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters: return float("inf")
    total = len(letters)
    return sum((letters.count(chr(97+i)) - ENGLISH_FREQ[i]*total) ** 2 / (ENGLISH_FREQ[i]*total) for i in range(26))

def break_caesar(ciphertext):
    ranked = sorted(((chi_squared(caesar_decrypt(ciphertext, s)), s) for s in range(26)))
    best_shift = ranked[0][1]
    return best_shift, caesar_decrypt(ciphertext, best_shift), ranked[:3]

def main():
    print("=== Caesar & Vigenere Cipher Lab ===\n")
    msg = "Meet me at the library at seven in the evening"
    enc = caesar(msg, 7)
    print(f"Plaintext : {msg}\nCaesar(7) : {enc}\nDecrypted : {caesar_decrypt(enc, 7)}")
    assert caesar_decrypt(enc, 7) == msg
    venc = vigenere(msg, "LEMON")
    print(f"\nVigenere(LEMON): {venc}\nDecrypted      : {vigenere(venc, 'LEMON', decrypt=True)}")
    assert vigenere(venc, "LEMON", decrypt=True) == msg
    secret = caesar("The quick brown fox jumps over the lazy dog and then runs through the forest", 13)
    shift, recovered, top = break_caesar(secret)
    print(f"\nFrequency attack on unknown Caesar shift -> recovered shift {shift}")
    print(f"Recovered: {recovered}")
    print("Top chi-squared candidates (lower = more English-like):", [(s, round(v,1)) for v,s in top])
    print("\nLesson: classical ciphers leak letter frequency. Use modern authenticated encryption (e.g. AES-GCM) for real data.")

if __name__ == "__main__":
    main()
