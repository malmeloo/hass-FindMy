"""Regression tests for local Anisette provisioning during setup and re-authentication."""

from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, Mock, patch

from findmy import InvalidCredentialsError, LoginState

from custom_components.findmy import config_flow as flow

EMAIL = "user@example.org"


def login_info(url: str | None = None) -> flow.LoginFlowInput:
    return {"email": EMAIL, "password": "unused", "advanced_options": {"anisette_url": url}}


class TestProvisioning(IsolatedAsyncioTestCase):
    async def test_missing_ptm(self) -> None:
        login = AsyncMock(side_effect=KeyError("ptm"))
        close = AsyncMock()
        setup = flow.InitialSetupConfigFlow()
        with (
            patch.object(flow, "AsyncAppleAccount", return_value=Mock(login=login, close=close)),
            patch.object(setup, "async_set_unique_id", new_callable=AsyncMock),
            patch.object(setup, "_abort_if_unique_id_configured"),
        ):
            result = await setup.async_step_acc_login(login_info())

        assert result.get("step_id") == "acc_login"
        assert result.get("errors") == {"base": "local_provisioning_failed"}
        login.assert_awaited_once()
        close.assert_awaited_once()

    async def test_missing_ptm_during_reauth(self) -> None:
        login = AsyncMock(side_effect=KeyError("ptm"))
        close = AsyncMock()
        setup = flow.InitialSetupConfigFlow()
        setup.context = {"entry_id": "original", "source": "reauth"}
        entry = Mock(unique_id=EMAIL, title="Test")
        entries = Mock(
            async_get_entry=Mock(return_value=entry), async_get_known_entry=Mock(return_value=entry)
        )
        with (
            patch.object(setup, "hass", Mock(config_entries=entries), create=True),
            patch.object(setup, "async_update_reload_and_abort") as update,
            patch.object(flow, "AsyncAppleAccount", return_value=Mock(login=login, close=close)),
        ):
            _ = await setup.async_step_reauth({})
            result = await setup.async_step_reauth_confirm(login_info(""))

        assert result.get("step_id") == "reauth_confirm"
        assert (result.get("description_placeholders") or {}).get("account") == EMAIL
        assert result.get("errors") == {"base": "local_provisioning_failed"}
        login.assert_awaited_once()
        close.assert_awaited_once()
        update.assert_not_called()

    async def test_other_key_errors_propagate(self) -> None:
        setup = flow.InitialSetupConfigFlow()
        for url, key in [(None, "other"), ("https://example.org", "ptm")]:
            login = AsyncMock(side_effect=KeyError(key))
            with (
                self.subTest(url=url, key=key),
                patch.object(flow, "RemoteAnisetteProvider"),
                patch.object(flow, "AsyncAppleAccount", return_value=Mock(login=login)),
                self.assertRaises(KeyError) as caught,  # noqa: PT027 - no pytest dependency
            ):
                _ = await setup.async_step_reauth_confirm(login_info(url))
            assert caught.exception.args == (key,)

    async def test_explicit_retry_can_reach_two_factor(self) -> None:
        setup = flow.InitialSetupConfigFlow()
        failed = Mock(login=AsyncMock(side_effect=KeyError("ptm")), close=AsyncMock())
        login = AsyncMock()
        ready = Mock(login=login, login_state=LoginState.REQUIRE_2FA)
        with (
            patch.object(flow, "AsyncAppleAccount", side_effect=[failed, ready]),
            patch.object(setup, "async_step_acc_2fa_prompt", new_callable=AsyncMock) as prompt,
        ):
            _ = await setup.async_step_reauth_confirm(login_info())
            prompt.assert_not_awaited()
            login.assert_not_awaited()
            _ = await setup.async_step_reauth_confirm(login_info())
            login.assert_awaited_once()
            prompt.assert_awaited_once()

    async def test_invalid_credentials_still_show_invalid_auth(self) -> None:
        setup = flow.InitialSetupConfigFlow()
        login = AsyncMock(side_effect=InvalidCredentialsError())
        with patch.object(flow, "AsyncAppleAccount", return_value=Mock(login=login)):
            result = await setup.async_step_reauth_confirm(login_info())
        assert result.get("errors") == {"base": "invalid_auth"}
        login.assert_awaited_once()
