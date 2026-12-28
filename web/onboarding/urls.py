from django.urls import path

from onboarding.views import (
    OnboardingCompleteView,
    OnboardingFormView,
    SearchVendorsProductsView,
)

urlpatterns = [
    path("onboarding/", OnboardingFormView.as_view(), name="onboarding"),
    path(
        "onboarding/complete/",
        OnboardingCompleteView.as_view(),
        name="onboarding_complete",
    ),
    path(
        "onboarding/search-vendors-products/",
        SearchVendorsProductsView.as_view(),
        name="onboarding_search_vendors_products",
    ),
]
