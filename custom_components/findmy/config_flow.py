# pyright: reportUnknownParameterType=false, reportExplicitAny=false, reportUnknownMemberType=false

"""Integration config flow."""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING, Literal, TypedDict, cast, final, override
from urllib.parse import urlsplit, urlunsplit

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.components.file_upload import process_uploaded_file
from homeassistant.core import callback
from homeassistant.data_entry_flow import section
from homeassistant.helpers.selector import (
    FileSelector,  # pyright: ignore[reportUnknownVariableType]
    FileSelectorConfig,
    NumberSelector,  # pyright: ignore[reportUnknownVariableType]
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectOptionDict,
    SelectSelector,  # pyright: ignore[reportUnknownVariableType]
    SelectSelectorConfig,
)

from findmy import (
    AccountStateMapping,
    AsyncAppleAccount,
    AsyncSmsSecondFactor,
    AsyncTrustedDeviceSecondFactor,
    FindMyAccessory,
    FindMyAccessoryMapping,
    FixedRollingKeyPairAccessory,
    FixedRollingKeyPairAccessoryMapping,
    InvalidCredentialsError,
    KeyPair,
    KeyPairMapping,
    LocalAnisetteProvider,
    LoginState,
    RemoteAnisetteProvider,
    SmsSecondFactorMethod,
    TrustedDeviceSecondFactorMethod,
    UnhandledProtocolError,
)

from .const import (
    CONF_AWAY_TIMEOUT,
    CONFIG_FLOW_VERSION_MAJOR,
    CONFIG_FLOW_VERSION_MINOR,
    DEFAULT_AWAY_TIMEOUT_MINUTES,
    DOMAIN,
)

if TYPE_CHECKING:
    from typing import Any

    from homeassistant.core import HomeAssistant

type AsyncSecondFactorMethod = AsyncSmsSecondFactor | AsyncTrustedDeviceSecondFactor

_LOGGER = logging.getLogger(__name__)

# Form fields whose values must never reach the log: users attach debug logs to issues.
_SECRET_FIELDS = frozenset({"password", "private_key", "code"})
_REDACTED = "**REDACTED**"


def _redact_url(url: str) -> str:
    """Drop the user name and password of a URL, such as an Anisette server's."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid URL>"
    if not parts.netloc:
        # Without "//" there is no host part to keep ("user:pass@host" parses "user" as
        # the scheme); hide the whole value if it might carry credentials.
        return _REDACTED if "@" in url else url
    host = parts.netloc.rpartition("@")[2]
    return urlunsplit(parts._replace(netloc=host))


def _redact(info: Mapping[str, object] | None) -> dict[str, object] | None:
    """Return a copy of form input that is safe to write to the debug log."""
    if info is None:
        return None
    redacted: dict[str, object] = {}
    for key, value in info.items():
        if key in _SECRET_FIELDS:
            redacted[key] = _REDACTED
        elif key == "anisette_url" and isinstance(value, str):
            redacted[key] = _redact_url(value)
        elif isinstance(value, Mapping):
            redacted[key] = _redact(cast("Mapping[str, object]", value))
        else:
            redacted[key] = value
    return redacted


DATA_SCHEMA_ACC_LOGIN = vol.Schema(
    {
        vol.Required("email"): str,
        vol.Required("password"): str,
        "advanced_options": section(
            vol.Schema(
                {
                    vol.Optional("anisette_url"): str,
                },
            ),
            {"collapsed": True},
        ),
    },
)
DATA_SCHEME_ACC_2FA = vol.Schema(
    {
        vol.Required("code"): str,
    },
)

DATA_SCHEME_DEV_CHOOSE = vol.Schema(
    {
        "device_type": SelectSelector(
            SelectSelectorConfig(
                options=["static", "rolling_derived", "rolling_pre_generated"],
                translation_key="device_type",
            ),
        ),
    },
)

DATA_SCHEME_DEV_STATIC = vol.Schema(
    {
        vol.Required("name"): str,
        vol.Required("private_key"): str,
    },
)

DATA_SCHEME_DEV_ROLLING_DERIVED = vol.Schema(
    {
        vol.Optional("name"): str,
        vol.Required("file"): FileSelector(FileSelectorConfig(accept=".json,.plist")),
    },
)

DATA_SCHEME_DEV_ROLLING_PRE_GENERATED = vol.Schema(
    {
        vol.Optional("name"): str,
        vol.Required("file"): FileSelector(FileSelectorConfig(accept=".json")),
    },
)


class LoginFlowAdvancedOptions(TypedDict):
    anisette_url: str | None


class LoginFlowInput(TypedDict):
    """Input to the login step."""

    email: str
    password: str
    advanced_options: LoginFlowAdvancedOptions


class MfaSubmitInput(TypedDict):
    code: str


class DeviceTypeInput(TypedDict):
    device_type: Literal["static", "rolling_derived", "rolling_pre_generated"]


class StaticDeviceInput(TypedDict):
    name: str
    private_key: str


class RollingDeviceInput(TypedDict):
    name: str
    file: str


class EntryDataAccount(TypedDict):
    type: Literal["account"]
    account_data: AccountStateMapping


class EntryDataStaticDevice(TypedDict):
    type: Literal["device_static"]
    data: KeyPairMapping


class EntryDataRollingDerivedDevice(TypedDict):
    type: Literal["device_rolling_derived"]
    data: FindMyAccessoryMapping


class EntryDataRollingPreGeneratedDevice(TypedDict):
    type: Literal["device_rolling_pre_generated"]
    data: FixedRollingKeyPairAccessoryMapping


type DeviceEntryData = (
    EntryDataStaticDevice | EntryDataRollingDerivedDevice | EntryDataRollingPreGeneratedDevice
)
type EntryData = EntryDataAccount | DeviceEntryData


@final
class InitialSetupConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Config flow for initial setup."""

    VERSION, MINOR_VERSION = CONFIG_FLOW_VERSION_MAJOR, CONFIG_FLOW_VERSION_MINOR

    @staticmethod
    @callback
    @override
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> config_entries.OptionsFlow:
        """Options for rolling-key accessories."""
        return RollingDeviceOptionsFlow()

    @classmethod
    @callback
    @override
    def async_supports_options_flow(cls, config_entry: config_entries.ConfigEntry) -> bool:
        """Only accessories that are matched locally have presence options."""
        entry_type: object = config_entry.data.get("type")
        return entry_type == "device_rolling_derived"

    def __init__(self, *args, **kwargs) -> None:  # pyright: ignore[reportMissingParameterType]
        """Initialize."""
        super().__init__(*args, **kwargs)

        self._account: AsyncAppleAccount | None = None
        self._2fa_method: AsyncSecondFactorMethod | None = None

        self._error: Exception | None = None
        self._2fa_methods: list[AsyncSecondFactorMethod] = []

        # Set while re-authenticating an existing entry (see async_step_reauth).
        self._reauth_entry: config_entries.ConfigEntry | None = None

    @override
    async def async_step_user(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: user - %s", self.__class__.__name__, _redact(user_input))

        return self.async_show_menu(
            step_id="user",
            menu_options={
                "start_acc": "Apple Account",
                "start_dev": "FindMy Device",
            },
        )

    ##########################
    ### Account Setup Flow ###
    ##########################

    async def async_step_start_acc(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: start_acc - %s", self.__class__.__name__, _redact(user_input))

        return self.async_show_form(
            step_id="acc_login",
            data_schema=DATA_SCHEMA_ACC_LOGIN,
        )

    async def async_step_acc_login(
        self,
        info: LoginFlowInput | None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug(
            "%s Step: acc_login - %s",
            self.__class__.__name__,
            _redact(info),
        )

        if info is None:
            _LOGGER.warning("Login step called without info data")
            return self.async_show_form(
                step_id="acc_login",
                data_schema=DATA_SCHEMA_ACC_LOGIN,
            )

        _ = await self.async_set_unique_id(info["email"].lower())
        self._abort_if_unique_id_configured()

        _LOGGER.info("Logging into Apple account: %s", info["email"])

        anisette_url = info.get("advanced_options", {}).get("anisette_url") or None
        _LOGGER.info(
            "Using Anisette URL: %s",
            _redact_url(anisette_url) if anisette_url else "<integrated>",
        )

        if anisette_url is None:
            anisette = LocalAnisetteProvider()
        else:
            anisette = RemoteAnisetteProvider(anisette_url)
        self._account = AsyncAppleAccount(anisette=anisette)

        # Attempt login
        try:
            await self._account.login(info["email"], info["password"])
        except InvalidCredentialsError:
            return self.async_show_form(
                step_id="acc_login",
                data_schema=DATA_SCHEMA_ACC_LOGIN,
                errors={"base": "invalid_auth"},
            )
        except UnhandledProtocolError:
            _LOGGER.exception("Unhandled protocol exception during login")
            return self.async_abort(reason="protocol_error")

        _LOGGER.debug("State after login: %s", self._account.login_state)

        if self._account.login_state == LoginState.REQUIRE_2FA:
            return await self.async_step_acc_2fa_prompt()
        return await self.async_step_acc_done()

    async def async_step_acc_2fa_prompt(
        self,
        info: dict[Any, Any] | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: acc_2fa_prompt - %s", self.__class__.__name__, _redact(info))

        if self._account is None or self._account.login_state != LoginState.REQUIRE_2FA:
            _LOGGER.error("2FA step called but account configured incorrectly")
            return self.async_abort(reason="unknown_error")

        self._2fa_methods = cast(
            "list[AsyncSecondFactorMethod]",
            await self._account.get_2fa_methods(),
        )

        menu_options: list[SelectOptionDict] = []
        for i, method in enumerate(self._2fa_methods):
            if isinstance(method, TrustedDeviceSecondFactorMethod):
                menu_options.append(
                    {
                        "label": "Trusted Device",
                        "value": str(i),
                    },
                )
            elif isinstance(method, SmsSecondFactorMethod):  # pyright: ignore[reportUnnecessaryIsInstance]
                menu_options.append(
                    {
                        "label": f"SMS - {method.phone_number}",
                        "value": str(i),
                    },
                )
            else:
                _LOGGER.warning("Unknown 2FA method: %s", method)
                continue

        if not menu_options:
            return self.async_show_form(
                step_id="acc_login",
                data_schema=DATA_SCHEMA_ACC_LOGIN,
                errors={"base": "2fa_unavailable"},
            )

        schema = vol.Schema(
            {
                "method_id": SelectSelector(
                    SelectSelectorConfig(
                        options=menu_options,
                    ),
                ),
            },
        )
        return self.async_show_form(
            step_id="acc_2fa_request",
            data_schema=schema,
        )

    async def async_step_acc_2fa_request(
        self,
        info: dict[Any, Any] | None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: acc_2fa_request - %s", self.__class__.__name__, _redact(info))

        if info is None:
            _LOGGER.error("2FA requested but no method ID")
            return self.async_abort(reason="unknown_error")

        try:
            method_id: int = int(cast("int", info["method_id"]))
            self._2fa_method = self._2fa_methods[method_id]
        except KeyError, ValueError:
            _LOGGER.exception("Unable to look up method ID")
            return self.async_abort(reason="unknown_error")

        await self._2fa_method.request()

        return self.async_show_form(
            step_id="acc_2fa_submit",
            data_schema=DATA_SCHEME_ACC_2FA,
        )

    async def async_step_acc_2fa_submit(
        self,
        info: MfaSubmitInput,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: acc_2fa_submit - %s", self.__class__.__name__, _redact(info))

        code = info.get("code")
        if not code:
            _LOGGER.error("No 2FA code submitted")
            return self.async_show_form(
                step_id="2fa_submit",
                data_schema=DATA_SCHEME_ACC_2FA,
            )

        if self._2fa_method is None:
            _LOGGER.error("No active 2FA method in the flow")
            return self.async_abort(reason="unknown_error")

        try:
            _ = await self._2fa_method.submit(code)
        except UnhandledProtocolError:
            _LOGGER.exception("Unhandled protocol exception during 2FA submit")
            return self.async_show_form(
                step_id="acc_2fa_submit",
                data_schema=DATA_SCHEME_ACC_2FA,
                errors={"base": "2fa_invalid"},
            )

        return await self.async_step_acc_done()

    async def async_step_acc_done(
        self,
        info: dict[Any, Any] | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: acc_done - %s", self.__class__.__name__, _redact(info))

        if self._account is None:
            _LOGGER.error("No account configured")
            return self.async_abort(reason="unknown_error")

        data = EntryDataAccount(
            type="account",
            account_data=self._account.to_json(),
        )

        if self._reauth_entry is not None:
            # Re-authentication: refresh the stored session on the existing
            # entry rather than creating a duplicate account entry.
            return self.async_update_reload_and_abort(
                self._reauth_entry,
                data=data,
            )

        return self.async_create_entry(
            title=f"Account: {self._account.account_name}",
            data=data,
        )

    ###########################
    ### Re-authentication   ###
    ###########################

    async def async_step_reauth(
        self,
        _entry_data: dict[str, Any],
    ) -> config_entries.ConfigFlowResult:
        """Start re-authentication for an account whose session expired."""
        _LOGGER.debug("%s Step: reauth", self.__class__.__name__)

        entry_id = self.context.get("entry_id")
        if entry_id is not None:
            self._reauth_entry = self.hass.config_entries.async_get_entry(entry_id)

        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self,
        info: LoginFlowInput | None = None,
    ) -> config_entries.ConfigFlowResult:
        """Log the account in again, then reuse the normal 2FA steps."""
        _LOGGER.debug(
            "%s Step: reauth_confirm - %s",
            self.__class__.__name__,
            _redact(info),
        )

        entry = self._reauth_entry
        # The unique_id is the account email, so the address can be pre-filled
        # and the user only has to supply the password and 2FA code.
        suggested = {"email": (entry.unique_id or "") if entry else ""}

        if info is None:
            return self.async_show_form(
                step_id="reauth_confirm",
                data_schema=self.add_suggested_values_to_schema(
                    DATA_SCHEMA_ACC_LOGIN,
                    suggested,
                ),
                description_placeholders={"account": suggested["email"]},
            )

        anisette_url = info.get("advanced_options", {}).get("anisette_url") or None
        _LOGGER.info(
            "Re-authenticating %s (anisette: %s)",
            info["email"],
            _redact_url(anisette_url) if anisette_url else "<integrated>",
        )

        if anisette_url is None:
            anisette = LocalAnisetteProvider()
        else:
            anisette = RemoteAnisetteProvider(anisette_url)
        self._account = AsyncAppleAccount(anisette=anisette)

        try:
            await self._account.login(info["email"], info["password"])
        except InvalidCredentialsError:
            return self.async_show_form(
                step_id="reauth_confirm",
                data_schema=self.add_suggested_values_to_schema(
                    DATA_SCHEMA_ACC_LOGIN,
                    suggested,
                ),
                errors={"base": "invalid_auth"},
                description_placeholders={"account": suggested["email"]},
            )
        except UnhandledProtocolError:
            _LOGGER.exception("Unhandled protocol exception during re-authentication")
            return self.async_abort(reason="protocol_error")

        _LOGGER.debug("State after re-login: %s", self._account.login_state)

        if self._account.login_state == LoginState.REQUIRE_2FA:
            return await self.async_step_acc_2fa_prompt()
        return await self.async_step_acc_done()

    #########################
    ### Device Setup Flow ###
    #########################

    async def async_step_start_dev(
        self,
        info: dict[Any, Any] | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: start_dev - %s", self.__class__.__name__, _redact(info))

        return self.async_show_form(
            step_id="dev_choose",
            data_schema=DATA_SCHEME_DEV_CHOOSE,
        )

    async def async_step_dev_choose(
        self,
        info: DeviceTypeInput | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: dev_choose - %s", self.__class__.__name__, _redact(info))

        dev_type = (info or {}).get("device_type", None)
        if dev_type == "static":
            return self.async_show_form(
                step_id="dev_static",
                data_schema=DATA_SCHEME_DEV_STATIC,
            )
        if dev_type == "rolling_derived":
            return self.async_show_form(
                step_id="dev_rolling_derived",
                data_schema=DATA_SCHEME_DEV_ROLLING_DERIVED,
            )
        if dev_type == "rolling_pre_generated":
            return self.async_show_form(
                step_id="dev_rolling_pre_generated",
                data_schema=DATA_SCHEME_DEV_ROLLING_PRE_GENERATED,
            )

        return self.async_show_form(
            step_id="dev_choose",
            data_schema=DATA_SCHEME_DEV_CHOOSE,
            errors={"base": "invalid_dev"},
        )

    async def async_step_dev_static(
        self,
        info: StaticDeviceInput | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: dev_static - %s", self.__class__.__name__, _redact(info))

        if not info:
            return self.async_show_form(
                step_id="dev_static",
                data_schema=DATA_SCHEME_DEV_STATIC,
                errors={"base": "invalid_dev"},
            )

        name = info.get("name", "Unknown")
        key = info.get("private_key", "")

        try:
            device = KeyPair.from_b64(key)
        except ValueError:
            return self.async_show_form(
                step_id="dev_static",
                data_schema=DATA_SCHEME_DEV_STATIC,
                errors={"base": "invalid_dev_key"},
            )
        device.name = name or "Unknown"

        data = EntryDataStaticDevice(
            type="device_static",
            data=device.to_json(),
        )

        return self.async_create_entry(
            title=f"Device (Static): {name}",
            data=data,
        )

    async def async_step_dev_rolling_derived(
        self,
        info: RollingDeviceInput | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug("%s Step: dev_rolling_derived - %s", self.__class__.__name__, _redact(info))

        if not info:
            return self.async_show_form(
                step_id="dev_rolling_derived",
                data_schema=DATA_SCHEME_DEV_ROLLING_DERIVED,
                errors={"base": "invalid_dev"},
            )

        name = info.get("name", None)
        file_id = info.get("file", "")

        device = await self.hass.async_add_executor_job(
            _get_derived_key_device_from_file,
            self.hass,
            file_id,
        )
        if device is None:
            return self.async_show_form(
                step_id="dev_rolling_derived",
                data_schema=DATA_SCHEME_DEV_ROLLING_DERIVED,
                errors={"base": "invalid_dev_key"},
            )
        device.name = name or device.name or "Unknown"

        data = EntryDataRollingDerivedDevice(
            type="device_rolling_derived",
            data=device.to_json(),
        )

        return self.async_create_entry(
            title=f"Device (Rolling, derived): {device.name}",
            data=data,
        )

    async def async_step_dev_rolling_pre_generated(
        self,
        info: RollingDeviceInput | None = None,
    ) -> config_entries.ConfigFlowResult:
        _LOGGER.debug(
            "%s Step: dev_rolling_pre_generated - %s", self.__class__.__name__, _redact(info)
        )

        if not info:
            return self.async_show_form(
                step_id="dev_rolling_pre_generated",
                data_schema=DATA_SCHEME_DEV_ROLLING_PRE_GENERATED,
                errors={"base": "invalid_dev"},
            )

        name = info.get("name", None)
        file_id = info.get("file", "")

        device = await self.hass.async_add_executor_job(
            _get_pre_generated_key_device_from_file,
            self.hass,
            file_id,
        )
        if device is None:
            return self.async_show_form(
                step_id="dev_rolling_pre_generated",
                data_schema=DATA_SCHEME_DEV_ROLLING_PRE_GENERATED,
                errors={"base": "invalid_dev_key"},
            )
        device.name = name or device.name or "Unknown"

        data = EntryDataRollingPreGeneratedDevice(
            type="device_rolling_pre_generated",
            data=device.to_json(),
        )

        return self.async_create_entry(
            title=f"Device (Rolling, pre-generated): {device.name}",
            data=data,
        )


def _get_derived_key_device_from_file(hass: HomeAssistant, file_id: str) -> FindMyAccessory | None:
    """Load a FindMyAccessory from an uploaded file."""
    with process_uploaded_file(hass, file_id) as f:
        device = None

        # try plist
        with contextlib.suppress(ValueError):
            device = FindMyAccessory.from_plist(f)

        # try json
        if device is None:
            with contextlib.suppress(ValueError):
                device = FindMyAccessory.from_json(f)

    return device


def _get_pre_generated_key_device_from_file(
    hass: HomeAssistant,
    file_id: str,
) -> FixedRollingKeyPairAccessory | None:
    """Load a FixedRollingKeyPairAccessory from an uploaded file."""
    with process_uploaded_file(hass, file_id) as f:
        device = None

        with contextlib.suppress(ValueError):
            device = FixedRollingKeyPairAccessory.from_json(f)

    return device


DATA_SCHEMA_ROLLING_OPTIONS = vol.Schema(
    {
        vol.Required(CONF_AWAY_TIMEOUT, default=DEFAULT_AWAY_TIMEOUT_MINUTES): NumberSelector(
            NumberSelectorConfig(
                min=1,
                max=240,
                step=1,
                unit_of_measurement="min",
                mode=NumberSelectorMode.BOX,
            ),
        ),
    },
)


@final
class RollingDeviceOptionsFlow(config_entries.OptionsFlow):
    """Local presence options of a rolling-key accessory."""

    async def async_step_init(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> config_entries.ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(
                data={CONF_AWAY_TIMEOUT: int(cast("float", user_input[CONF_AWAY_TIMEOUT]))},
            )

        return self.async_show_form(
            step_id="init",
            data_schema=self.add_suggested_values_to_schema(
                DATA_SCHEMA_ROLLING_OPTIONS,
                self.config_entry.options,
            ),
        )
