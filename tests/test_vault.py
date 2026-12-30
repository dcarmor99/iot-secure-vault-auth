from secure_vault.core.vault import SecureVault


def test_vault_analytical_state_bytes():
    vault = SecureVault.generate(n=16, key_bits=128)
    assert vault.analytical_state_bytes() == 16 * 16


def test_derive_challenge_key_length():
    vault = SecureVault.generate(n=16, key_bits=256)
    k1 = vault.derive_challenge_key([0, 3, 7, 15])
    assert len(k1) == 32
