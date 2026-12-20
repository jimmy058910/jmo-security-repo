"""Segment signups on a team shared by more than one newsletter."""

from unittest.mock import MagicMock

import pytest

from scripts.core import email_service as mail
from scripts.core import newsletter_broadcast as newsletter


class ContactFailure(Exception):
    def __init__(self, code, name):
        self.code = code
        self.error_type = name


@pytest.fixture
def provider(monkeypatch):
    sdk = MagicMock()
    for module in (mail, newsletter):
        monkeypatch.setattr(module, "RESEND_API_KEY", "test-key")
        monkeypatch.setattr(module, "RESEND_AUDIENCE_ID", "updates")
        monkeypatch.setattr(module, "RESEND_AVAILABLE", True)
        monkeypatch.setattr(module, "resend", sdk)
    sdk.Contacts.get.return_value = {
        "id": "person",
        "email": "case+tag@example.org",
        "unsubscribed": False,
    }
    sdk.Contacts.Segments.list.return_value = {
        "data": [{"id": "other"}],
        "has_more": False,
    }
    sdk.Contacts.Segments.add.return_value = {"id": "person"}
    sdk.Contacts.create.return_value = {"id": "new-person"}
    sdk.Emails.send.return_value = {"id": "welcome"}
    return sdk


def subscribe():
    return mail.subscribe_to_newsletter(" Case+Tag@EXAMPLE.org ")


def no_writes(provider):
    provider.Contacts.create.assert_not_called()
    provider.Contacts.Segments.add.assert_not_called()
    provider.Emails.send.assert_not_called()


def test_only_specific_not_found_creates_contact(provider):
    provider.Contacts.get.side_effect = ContactFailure(404, "not_found")
    assert subscribe() == (True, True)
    provider.Contacts.get.assert_called_once_with(email="case+tag@example.org")
    provider.Contacts.create.assert_called_once_with(
        {"email": "case+tag@example.org", "segments": [{"id": "updates"}]}
    )
    assert provider.Emails.send.call_args.args[0]["to"] == ["case+tag@example.org"]
    provider.Contacts.Segments.add.assert_not_called()


@pytest.mark.parametrize("result", [None, {}, {"id": ""}, {"id": " "}, {"id": 23}])
def test_missing_creation_confirmation_never_welcomes(provider, result):
    provider.Contacts.get.side_effect = ContactFailure(404, "not_found")
    provider.Contacts.create.return_value = result
    assert subscribe() == (False, False)
    provider.Emails.send.assert_not_called()


@pytest.mark.parametrize(
    "failure",
    [
        ContactFailure(404, "unrecognized"),
        ContactFailure(429, "not_found"),
        ContactFailure(401, "auth_error"),
        TimeoutError("offline"),
    ],
)
def test_failed_lookup_is_not_an_invitation_to_recreate(provider, failure):
    provider.Contacts.get.side_effect = failure
    assert subscribe() == (False, False)
    no_writes(provider)


@pytest.mark.parametrize(
    "fields",
    [
        {"unsubscribed": True},
        {"unsubscribed": None},
        {"unsubscribed": 0},
        {"email": "other@example.org"},
        {"id": ""},
    ],
)
def test_inactive_or_unexpected_contact_fails_closed(provider, fields):
    provider.Contacts.get.return_value.update(fields)
    assert subscribe() == (False, False)
    no_writes(provider)


def test_existing_active_contact_keeps_other_brand_and_joins_only_requested_segment(
    provider,
):
    assert subscribe() == (True, True)
    provider.Contacts.create.assert_not_called()
    provider.Contacts.Segments.add.assert_called_once_with(
        {"contact_id": "person", "segment_id": "updates"}
    )
    provider.Emails.send.assert_called_once()


def test_member_retry_does_not_send_another_welcome(provider):
    provider.Contacts.Segments.list.return_value["data"].append({"id": "updates"})
    assert subscribe() == (True, False)
    no_writes(provider)


@pytest.mark.parametrize(
    "result",
    [
        {"data": [], "has_more": True},
        {"has_more": False},
        {"data": [{}], "has_more": False},
        None,
    ],
)
def test_uncertain_membership_never_causes_a_second_welcome(provider, result):
    provider.Contacts.Segments.list.return_value = result
    assert subscribe() == (False, False)
    no_writes(provider)


def test_segment_add_failure_does_not_send_or_recreate(provider):
    provider.Contacts.Segments.add.return_value = {"id": "unrelated"}
    assert subscribe() == (False, False)
    provider.Contacts.create.assert_not_called()
    provider.Emails.send.assert_not_called()


def test_failed_lookup_does_not_log_provider_or_recipient_details(provider, caplog):
    provider.Contacts.get.side_effect = TimeoutError("private-material")
    assert subscribe() == (False, False)
    assert "private-material" not in caplog.text
    assert "example.org" not in caplog.text


@pytest.mark.parametrize("configuration", ["", " "])
def test_incomplete_configuration_does_not_send_welcome(
    provider, monkeypatch, configuration
):
    monkeypatch.setattr(mail, "RESEND_AUDIENCE_ID", configuration)
    assert subscribe() == (False, False)
    no_writes(provider)
    provider.Contacts.get.assert_not_called()


def test_draft_uses_exact_signup_segment_and_does_not_send(provider):
    provider.Broadcasts.create.return_value = {"id": "draft"}
    assert (
        newsletter.create_broadcast("Updates", "<p>Test</p>", mail.RESEND_AUDIENCE_ID)
        == "draft"
    )
    payload = provider.Broadcasts.create.call_args.args[0]
    assert payload["segment_id"] == "updates"
    assert "audience_id" not in payload
    assert not payload.get("send")
    provider.Broadcasts.send.assert_not_called()


def test_draft_needs_an_explicit_segment(provider):
    with pytest.raises(ValueError):
        newsletter.create_broadcast("Updates", "<p>Test</p>", " ")
    provider.Broadcasts.create.assert_not_called()
