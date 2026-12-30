from secure_vault.security.proxy import AttackProxy


def test_proxy_initialization():
    proxy = AttackProxy(mode="drop-last")
    assert proxy.mode == "drop-last"
