import pytest


@pytest.mark.django_db
def test_list_organizations_uses_one_query(
    create_user, create_organization, django_assert_num_queries
):
    user = create_user()
    for name in ("orga3", "orga1", "orga2"):
        create_organization(name=name, user=user)

    with django_assert_num_queries(1):
        names = [organization.name for organization in user.list_organizations()]

    assert names == ["orga1", "orga2", "orga3"]
