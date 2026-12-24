"""Synthetic login ingress exercised against native encrypted Vault and actual HTTPS server."""
from urllib.parse import urlsplit

import pytest

from test_runtime_e2e import make_runtime, post
from public_capture_helpers import PublicConnection, install_public_registry
from test_retained_login_browser import browser as browser
from secure_env_ingress.vault_ingress import VaultTarget, strict_origin, capture_browser_target



@pytest.mark.parametrize('origin', ['http://site.test', 'https://site.test/', 'https://site.test:443',
    'https://SITE.test', 'https://site.test/a', 'https://site.test?x=1',
    'https://user@site.test', 'https://site.test#x', 'https://site.test:broken'])
def test_strict_origin_rejects_malformed(origin):
    with pytest.raises(ValueError):
        strict_origin(origin)


def test_capture_requires_existing_task_owned_browser(monkeypatch):
    from tools import browser_use_cli
    # Deliberate optional old-host API simulation, confined to this test.
    monkeypatch.setattr(browser_use_cli, 'is_browser_use_cli_mode', lambda: False, raising=False)
    from tools import browser_tool as bt
    from secure_env_ingress.vault_ingress import assert_browser_target
    state = {'href': 'https://site.test/login'}
    connection = PublicConnection(task_id='task-1', page_session_id='page-1',
                                  evaluate=lambda expression: state['href'])
    registry = install_public_registry(monkeypatch, connection)
    monkeypatch.setattr(bt, '_last_active_session_key', {}, raising=False)
    monkeypatch.setattr(bt, '_active_sessions', {}, raising=False)
    with pytest.raises(ValueError, match='browser missing'):
        capture_browser_target('https://site.test', 'Site', 'task-1', 'task-1', 'session-key')
    with pytest.raises(ValueError, match='unbound task'):
        capture_browser_target('https://site.test', 'Site', 'default', 'default', 'session-key')
    record = {'session_key': 'task-1', 'owner_task_id': 'task-1'}
    bt._active_sessions['task-1'] = record
    bt._last_active_session_key['task-1'] = 'task-1'
    target = capture_browser_target('https://site.test', 'Site', 'task-1', 'task-1', 'session-key')
    assert_browser_target(target)
    state['href'] = 'https://elsewhere.test/login'
    with pytest.raises(ValueError, match='page changed'):
        assert_browser_target(target)
    state['href'] = 'https://site.test/login'
    connection.page_session_id = 'page-2'
    with pytest.raises(ValueError, match='page changed'):
        assert_browser_target(target)
    connection.page_session_id = 'page-1'
    registry.connection = PublicConnection(task_id='task-1', page_session_id='page-1')
    with pytest.raises(ValueError):
        assert_browser_target(target)
    registry.connection = connection
    bt._active_sessions['task-1'] = record.copy()
    with pytest.raises(ValueError, match='browser changed'):
        assert_browser_target(target)


def test_browser_use_issues_and_submits_to_native_vault(tmp_path, monkeypatch, browser):
    """Old-host capture simulation, real HTTPS/Vault, then current native CDP fill."""
    from tools import browser_use_cli, browser_tool
    from agent.vault_store import VaultStore

    runtime, cfg, home, root = make_runtime(tmp_path, mini=False)
    monkeypatch.setenv('HERMES_HOME', str(home))
    # Optional retired APIs are simulated only for the compatibility capture.
    monkeypatch.setattr(browser_use_cli, 'is_browser_use_cli_mode', lambda: True, raising=False)
    monkeypatch.setattr(browser_tool, '_last_active_session_key', {}, raising=False)
    monkeypatch.setattr(browser_tool, '_active_sessions', {}, raising=False)
    install_public_registry(monkeypatch)
    try:
        target = capture_browser_target('https://site.test', 'Site', 'task', 'task', 'chat-key')
        links = runtime.create_vault(('telegram', '7'), target)
        token = urlsplit(links['url']).fragment
        assert post(cfg, root, '/session', {'token': token, 'initData': ''})[0] == 200
        status, result = post(cfg, root, '/submit', {'token': token, 'initData': '',
            'values': ['fixture@example.test', 'synthetic-password']})
        assert status == 200 and result == {'saved': True}
        from tools.browser_vault_tool import browser_vault_list
        import json
        listed = json.loads(browser_vault_list())
        item = next(i for i in listed['items'] if i['origin'] == target.origin)
        assert item['identifier'] == 'fixture@example.test'
        assert VaultStore(home / 'vault').resolve_secret(item['handle']) == {'password': 'synthetic-password'}
        assert 'synthetic-password' not in json.dumps(listed)
        # Retire the old-host simulation before exercising the current native
        # wrapper. All JS and read-back now run against disposable real Chromium.
        monkeypatch.undo()
        monkeypatch.setenv('HERMES_HOME', str(home))
        from tools import browser_vault_tool
        url = target.origin + '/login'
        browser.pages[url] = '<form><input id=p type=password autocomplete=current-password></form>'
        page = browser.context.new_page()
        page.goto(url)
        try:
            # Current native wrapper explicitly refuses automatic browser target
            # selection. Verify no fallback write before the retained exact fill.
            refused = json.loads(browser_vault_tool._handle_vault(
                {'action': 'fill', 'handle': item['handle']}, task_id=browser.sup.task_id))
            assert refused['success'] is False
            assert refused['error_type'] == 'retained_target_required'
            assert page.locator('#p').input_value() == ''
            session = browser.context.new_cdp_session(page)
            parent = session.send('Target.getTargetInfo')['targetInfo']['targetId']
            session.detach()
            from types import SimpleNamespace
            from test_retained_login_browser import registered
            selected = SimpleNamespace(home=home, settings=cfg, browser=browser,
                                       parent=parent, origin=target.origin)
            filled = registered(selected, monkeypatch, item['handle'])
            assert filled['success'] is True and filled['filled_fields'] == 1, filled
            assert filled['origin'] == target.origin
            assert page.locator('#p').input_value() == 'synthetic-password'
            assert page.url == url
            assert 'synthetic-password' not in json.dumps(filled)
        finally:
            page.close()
    finally:
        runtime.close()


def test_native_encrypted_vault_https_roundtrip_and_replay(tmp_path, monkeypatch, caplog):
    runtime, cfg, home, root = make_runtime(tmp_path, mini=False)
    monkeypatch.setenv('HERMES_HOME', str(home))
    from secure_env_ingress import runtime as module
    monkeypatch.setattr(module, 'assert_browser_target', lambda target: None)
    target = VaultTarget('https://site.test', 'Synthetic site', 'task', 'task', 123, 'task', 'key')
    from agent.vault_store import VaultStore
    try:
        with pytest.raises(Exception):
            runtime.create_vault(99, target)
        links = runtime.create_vault(('telegram', '7'), target)
        status_text = runtime.status()
        assert 'an active session exists' in status_text
        token = urlsplit(links['url']).fragment
        status, info = post(cfg, root, '/session', {'token': token, 'initData': ''})
        assert status == 200 and info['kind'] == 'browser_vault'
        assert info['keys'] == ['Username', 'Password', 'Authenticator key (optional)']
        secret = 'fixture-${VAULT}-password'
        status, result = post(cfg, root, '/submit', {'token': token, 'initData': '',
                                                   'values': ['alice@example.test', secret]})
        assert status == 200 and result == {'saved': True}
        assert not (home / '.env').exists()
        store = VaultStore(home / 'vault')
        meta = store.list_items()[0]
        assert meta.identifier == 'alice@example.test' and meta.identifier_type == 'username'
        assert meta.origin == target.origin and meta.kind == 'login'
        assert store.resolve_secret(meta.id) == {'password': secret}
        from tools.browser_vault_tool import browser_vault_list
        import json
        native = json.loads(browser_vault_list())
        assert any(item['handle'] == meta.id and item['identifier'] == 'alice@example.test'
                   and item['origin'] == target.origin for item in native['items'])
        assert secret not in json.dumps(native)
        from agent.vault_backends import backend_for_handle
        backend = backend_for_handle(meta.id)
        assert backend is not None and backend.get_meta(meta.id).origin == target.origin
        assert backend.resolve_password(meta.id) == secret
        assert secret.encode() not in (home / 'vault' / 'vault.json.enc').read_bytes()
        assert (home / 'vault' / 'vault.json.enc').stat().st_mode & 0o777 == 0o600
        # After consumption the on-demand listener may already be closed.
        # Both an HTTP 410 and connection refusal are valid transport outcomes;
        # the backend must still reject replay and keep the original item only.
        from secure_env_ingress.server import HTTPError
        with pytest.raises(HTTPError) as replay:
            runtime.submit(token, '', ['bob', 'other'])
        assert replay.value.status == 410
        try:
            status, _ = post(cfg, root, '/submit', {'token': token, 'initData': '', 'values': ['bob', 'other']})
        except ConnectionRefusedError:
            status = None
        assert status in (410, None) and len(store.list_items()) == 1
        assert secret not in caplog.text and token not in caplog.text
    finally:
        runtime.close()


def test_invalid_input_terminal_and_wrong_page_or_profile(tmp_path, monkeypatch):
    runtime, cfg, home, root = make_runtime(tmp_path, mini=False)
    monkeypatch.setenv('HERMES_HOME', str(home))
    from secure_env_ingress import runtime as module
    target = VaultTarget('https://site.test', 'Site', 'task', 'task', 7, 'task', 'key')
    monkeypatch.setattr(module, 'assert_browser_target', lambda target: None)
    try:
        links = runtime.create_vault(('telegram', '7'), target)
        token = urlsplit(links['url']).fragment
        status, _ = post(cfg, root, '/submit', {'token': token, 'initData': '', 'values': ['name', 'bad\npassword']})
        assert status == 400
        assert post(cfg, root, '/session', {'token': token, 'initData': ''})[0] == 410
        monkeypatch.setattr(module, 'assert_browser_target', lambda target: (_ for _ in ()).throw(ValueError('page changed')))
        assert not (home / 'vault' / 'vault.json.enc').exists()
        # Closed/changed browser does not prevent storage; profile remains bound.
        runtime.create_vault(('telegram', '7'), target)
        monkeypatch.setenv('HERMES_HOME', str(tmp_path / 'other-profile'))
        with pytest.raises(ValueError):
            runtime.create_vault(('telegram', '7'), target)
    finally:
        runtime.close()


def test_two_profiles_remain_isolated(tmp_path):
    from agent.vault_store import VaultStore
    first, second = [tmp_path / name for name in ('one', 'two')]
    for path in (first, second):
        store = VaultStore(path / 'vault')
        store.add_item('login', 'Site', {'identifier_type': 'username', 'identifier': 'fixture', 'password': 'fixture-pass'}, origin='https://site.test')
    assert (first / 'vault' / 'vault.key').read_bytes() != (second / 'vault' / 'vault.key').read_bytes()
    assert len(VaultStore(first / 'vault').list_items()) == len(VaultStore(second / 'vault').list_items()) == 1


def _vault_link(runtime, module, monkeypatch):
    monkeypatch.setattr(module, 'assert_browser_target', lambda target: None)
    target = VaultTarget('https://site.test', 'Synthetic site', 'task', 'task', 123, 'task', 'key')
    return target, urlsplit(runtime.create_vault(('telegram', '7'), target)['url']).fragment


@pytest.mark.parametrize('key,canonical', [
    ('jbswy3dpehpk3pxp', 'JBSWY3DPEHPK3PXP'),
    ('otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256',
     'JBSWY3DPEHPK3PXP|8|60|SHA256'),
])
def test_authenticator_key_roundtrip_mints_codes(tmp_path, monkeypatch, key, canonical):
    runtime, cfg, home, root = make_runtime(tmp_path, mini=False)
    monkeypatch.setenv('HERMES_HOME', str(home))
    from secure_env_ingress import runtime as module
    from agent.vault_store import VaultStore
    try:
        target, token = _vault_link(runtime, module, monkeypatch)
        status, info = post(cfg, root, '/session', {'token': token, 'initData': ''})
        assert status == 200 and info['keys'] == ['Username', 'Password', 'Authenticator key (optional)']
        status, result = post(cfg, root, '/submit', {'token': token, 'initData': '',
            'values': ['alice@example.test', 'fixture-pass', key]})
        assert status == 200 and result == {'saved': True}
        store = VaultStore(home / 'vault')
        meta = store.list_items()[0]
        assert meta.has_otp is True and meta.origin == target.origin
        assert store.resolve_secret(meta.id)['otp_secret'] == canonical
        from agent.vault_backends import backend_for_handle
        code = backend_for_handle(meta.id).resolve_otp(meta.id)
        assert isinstance(code, str) and len(code) == (8 if '|' in canonical else 6) and code.isdigit()
        # The seed is secret material: it must not sit in the encrypted file in clear.
        assert b'JBSWY3DPEHPK3PXP' not in (home / 'vault' / 'vault.json.enc').read_bytes()
    finally:
        runtime.close()


def test_optional_authenticator_key_can_be_empty(tmp_path, monkeypatch):
    runtime, cfg, home, root = make_runtime(tmp_path, mini=False)
    monkeypatch.setenv('HERMES_HOME', str(home))
    from secure_env_ingress import runtime as module
    from agent.vault_store import VaultStore
    try:
        _, token = _vault_link(runtime, module, monkeypatch)
        status, result = post(cfg, root, '/submit', {'token': token, 'initData': '',
            'values': ['bob@example.test', 'fixture-pass', '  ']})
        assert status == 200 and result == {'saved': True}
        store = VaultStore(home / 'vault')
        meta = store.list_items()[0]
        assert meta.has_otp is False
        assert 'otp_secret' not in store.resolve_secret(meta.id)
    finally:
        runtime.close()


@pytest.mark.parametrize('bad_key', [
    'not-a-key-0189', 'A', 'ABC', 'ABCDEF',
    'otpauth://totp/Site?secret=A',
    'otpauth://totp/Site?secret=ABC&digits=8&period=60&algorithm=SHA256',
])
def test_invalid_authenticator_key_is_rejected_without_writing(tmp_path, monkeypatch, bad_key):
    runtime, cfg, home, root = make_runtime(tmp_path, mini=False)
    monkeypatch.setenv('HERMES_HOME', str(home))
    from secure_env_ingress import runtime as module
    try:
        _, token = _vault_link(runtime, module, monkeypatch)
        status, body = post(cfg, root, '/submit', {'token': token, 'initData': '',
            'values': ['carl@example.test', 'fixture-pass', bad_key]})
        assert status == 400 and body.get('error') == 'invalid_authenticator_key'
        assert runtime._completion is None
        assert not (home / 'vault' / 'vault.json.enc').exists()
        from secure_env_ingress.server import HTTPError
        with pytest.raises(HTTPError) as replay:
            runtime.submit(token, '', ['carl@example.test', 'fixture-pass', bad_key])
        assert replay.value.status == 410
    finally:
        runtime.close()
