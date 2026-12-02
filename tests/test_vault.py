from pii_service import TokenVault

DOC = ("Investment Agreement for Jane Smith (SSN: 987-65-4321). We guarantee Jane Smith an 18% return. "
       "Contact Ms. Smith or Robert Chen.")


def test_stable_tokens_within_document():
    v = TokenVault()
    r = v.mask("d1", DOC)
    assert r.masked_text.count("[CLIENT_1]") == 3  # two full mentions + "Ms. Smith"
    assert "[CLIENT_2]" in r.masked_text  # Robert Chen
    assert "Jane" not in r.masked_text and "Smith" not in r.masked_text


def test_tokens_are_per_document():
    v = TokenVault()
    v.mask("d1", "Agreement for Jane Smith.")
    r2 = v.mask("d2", "Agreement for Robert Chen.")
    assert "[CLIENT_1]" in r2.masked_text
    assert v.mapping("d2") == {"[CLIENT_1]": "Robert Chen"}


def test_mask_is_idempotent_across_calls():
    v = TokenVault()
    a = v.mask("d1", DOC).masked_text
    b = v.mask("d1", DOC).masked_text
    assert a == b


def test_roundtrip_unmask():
    v = TokenVault()
    masked = v.mask("d1", "Agreement for Jane Smith, SSN 987-65-4321.").masked_text
    assert v.unmask("d1", masked) == "Agreement for Jane Smith, SSN 987-65-4321."


def test_unmask_leaves_unknown_tokens():
    v = TokenVault()
    assert v.unmask("nope", "Hello [CLIENT_9]") == "Hello [CLIENT_9]"


def test_vault_persists_to_disk(tmp_path):
    path = str(tmp_path / "vault.db")
    TokenVault(path).mask("d1", "Agreement for Jane Smith.")
    assert TokenVault(path).mapping("d1") == {"[CLIENT_1]": "Jane Smith"}
