from tests.crypto.test_document_policy import actors, protected, submit  # noqa: F401


def test_document_metadata_and_owner_controls(actors, protected):
    owner, _ = actors["propietario"]
    reader, _ = actors["externo"]
    assert submit(owner, protected + "/grants", {"username": "externo"}).status_code == 302
    for client in (owner, reader):
        listing = client.get("/crypto").data.decode()
        assert all(value in listing for value in
                   ("confidencial.txt", "propietario", "Operaciones", "CONFIDENCIAL"))
        detail = client.get(protected).data.decode()
        assert all(value in detail for value in
                   ("Propietario", "propietario", "Operaciones", "CONFIDENCIAL", "Descifrar y descargar"))
    owner_detail = owner.get(protected).data.decode()
    assert 'action="' + protected + "/grants" + '"' in owner_detail
    assert "externo" in owner_detail and "/revoke" in owner_detail
    reader_detail = reader.get(protected).data.decode()
    assert protected + "/grants" not in reader_detail
    assert protected + "/assign" not in reader_detail
    assert protected + "/sign" not in reader_detail


def test_manager_only_sees_sign_after_assignment(actors, protected):
    owner, _ = actors["propietario"]
    manager, user_id = actors["gerente"]
    assert submit(owner, protected + "/grants", {"username": "gerente"}).status_code == 302
    assert protected + "/sign" not in manager.get(protected).data.decode()
    assert submit(owner, protected + "/assign", {"signer_id": user_id}).status_code == 302
    page = manager.get(protected).data.decode()
    assert protected + "/sign" in page
    assert protected + "/grants" not in page
    assert "/crypto/upload" not in manager.get("/crypto").data.decode()


def test_unauthorized_forms_never_disclose_target_choices(actors, protected):
    reader, _ = actors["companero"]
    assert submit(reader, protected + "/assign", {"signer_id": -1}).status_code == 403
    assert submit(reader, protected + "/grants", {}).status_code == 403
