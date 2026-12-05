# Test PKI

`root.der`, `intermediate.der` and `leaf.der` form a throwaway RSA-2048 chain with the same
root → intermediate → leaf shape as Google's Confidential Space PKI tokens. `leaf_key.pk8` is the
leaf's PKCS#8 key, used only to sign test tokens. None of these are trusted anywhere.
