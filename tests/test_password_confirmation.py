"""Explicit signup confirmation uses protected Vault, never the OTP path."""

import pytest

from test_retained_login_browser import browser, env, backend, registered


def setup(env, confirmation):
    env.page.set_content(
        '<form onsubmit="window.submitted=true;return false">'
        '<input id=first type=password placeholder="Enter Password">'
        + confirmation
        + '</form><script>window.writes=0;document.addEventListener("input",()=>window.writes++)</script>'
    )


@pytest.mark.parametrize('autocomplete', ['', 'autocomplete=new-password'])
def test_explicit_confirmation_fills_only_selected_field(env, monkeypatch, autocomplete):
    setup(env, '<input id=repeat type=password placeholder="Confirm Password" '+autocomplete+'>')
    handle, resolved = backend(env, monkeypatch)
    result = registered(env, monkeypatch, handle, mode='confirmation', field_selector='#repeat', frame='top')
    assert result == {'success': True, 'status': 'filled', 'kind': 'login', 'origin': env.origin, 'filled_fields': 1}
    assert env.page.locator('#repeat').input_value() == 'Synthetic-Long-Password!'
    assert env.page.locator('#first').input_value() == ''
    assert len(resolved) == 1
    assert env.page.evaluate('window.writes') == 1
    assert env.page.evaluate('window.submitted === true') is False


@pytest.mark.parametrize('markup', [
    '<input id=repeat type=text placeholder="Confirm Password">',
    '<textarea id=repeat placeholder="Confirm Password"></textarea>',
    '<input id=repeat type=password placeholder="Current Password">',
    '<input id=repeat type=password placeholder="New Password" autocomplete=new-password>',
    '<input id=repeat type=password placeholder="Confirm Password" autocomplete=current-password>',
    '<input id=repeat type=password placeholder="Confirm Password" autocomplete=one-time-code>',
    '<input id=repeat type=password placeholder="Confirm Password" autocomplete=cc-number>',
    '<input id=repeat type=password placeholder="Confirm Password" readonly>',
    '<input id=repeat type=password placeholder="Confirm Password" disabled>',
    '<input id=repeat type=password placeholder="Confirm Password" style="display:none">',
    '<input id=repeat type=password placeholder="Confirm Password"><input id=repeat type=password placeholder="Confirm Password">',
])
def test_confirmation_refuses_wrong_role_visibility_or_ambiguity_before_resolver(env, monkeypatch, markup):
    setup(env, markup)
    handle, resolved = backend(env, monkeypatch)
    result = registered(env, monkeypatch, handle, mode='confirmation', field_selector='#repeat', frame='top')
    assert result['success'] is False
    assert result['status'] == 'target_refused'
    assert resolved == []
    assert env.page.evaluate('window.writes') == 0


def test_confirmation_requires_explicit_selector_before_resolution(env, monkeypatch):
    setup(env, '<input id=repeat type=password placeholder="Confirm Password">')
    handle, resolved = backend(env, monkeypatch)
    result = registered(env, monkeypatch, handle, mode='confirmation')
    assert result['success'] is False
    assert result['status'] == 'session_binding'
    assert resolved == []
    assert env.page.evaluate('window.writes') == 0


def test_default_login_does_not_gain_confirmation_permission(env, monkeypatch):
    setup(env, '<input id=repeat type=password placeholder="Confirm Password">')
    handle, resolved = backend(env, monkeypatch)
    result = registered(env, monkeypatch, handle, field_selector='#repeat', frame='top')
    assert result['status'] == 'target_refused'
    assert resolved == []
    assert env.page.evaluate('window.writes') == 0


def test_confirmation_checks_saved_origin_before_password_resolution(env, monkeypatch):
    setup(env, '<input id=repeat type=password placeholder="Confirm Password">')
    handle, resolved = backend(env, monkeypatch, origin='https://other.test')
    result = registered(env, monkeypatch, handle, mode='confirmation', field_selector='#repeat', frame='top')
    assert result['status'] == 'target_refused'
    assert resolved == []
    assert env.page.evaluate('window.writes') == 0
