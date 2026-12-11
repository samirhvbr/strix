"""Strix application settings.

Public surface:

- :class:`Settings` — composite model. Get via :func:`load_settings`.
- :class:`LlmSettings`, :class:`RuntimeSettings`, :class:`TelemetrySettings`,
  :class:`IntegrationSettings` — sub-models, attribute-accessed off
  ``Settings``.
- :func:`load_settings` — memoized resolve (env > JSON file > defaults).
- :func:`apply_config_override` — switch the JSON source to a custom path.
- :func:`persist_current` — write currently-set env vars to the active file.
- :func:`pin_run_model` — set the model for this process only; never persisted.
- :func:`pin_run_credentials` — set the API key for this process only, clearing the base URL
  and extra headers/body it could be paired with; never persisted. The key comes from
  :mod:`strix.config.ephemeral`.
- :func:`pin_web_run_settings` — turn off, for this process only, the sub-agent models, action
  approvals and provider-quota pause a WEB-authorized run must not use; never persisted.
"""

from strix.config.loader import (
    apply_config_override,
    load_settings,
    persist_current,
    pin_run_credentials,
    pin_run_model,
    pin_web_run_settings,
)
from strix.config.settings import (
    ActionApprovalSettings,
    ContextSettings,
    DedupeSettings,
    IntegrationSettings,
    LlmSettings,
    RuntimeSettings,
    Settings,
    TelemetrySettings,
)


__all__ = [
    "ActionApprovalSettings",
    "ContextSettings",
    "DedupeSettings",
    "IntegrationSettings",
    "LlmSettings",
    "RuntimeSettings",
    "Settings",
    "TelemetrySettings",
    "apply_config_override",
    "load_settings",
    "persist_current",
    "pin_run_credentials",
    "pin_run_model",
    "pin_web_run_settings",
]
