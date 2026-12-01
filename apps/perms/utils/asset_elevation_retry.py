"""Request timing and explicit creator-authorized retries; never grant access here."""
from rest_framework.exceptions import ValidationError

from .asset_elevation import CONNECT, valid_additional_actions

BUFFER_MINUTES = 5


def advertised_duration(source_minutes, connect_minutes):
    if connect_minutes is None:
        return source_minutes
    return max(0, min(source_minutes, connect_minutes - BUFFER_MINUTES))


def duration_error(code, remaining):
    remaining = max(0, int(remaining))
    detail = (f"Temporary Connect has only {remaining} minute(s) remaining. "
              "The requested duration no longer fits. Choose a shorter duration or request Connect again."
              if code == 'connect_window' else
              f"The source authorization has only {remaining} minute(s) remaining. Choose a shorter duration.")
    return ValidationError({'code': code, 'detail': detail, 'remaining_minutes': remaining})


def connect_window(record, option):
    """Return remaining Connect minutes if an existing request no longer fits.

    This classifies timing only when the same scope still allows the requested
    non-Connect actions. No permission is added or silently changed.
    """
    if not option or record.actions & CONNECT or record.actions & ~option['eligible_actions']:
        return None
    if not option['current_actions'] & CONNECT:
        return 0 if option['eligible_actions'] & CONNECT else None
    remaining = option['connect_max_duration_minutes']
    if remaining is not None and record.duration_minutes > remaining:
        return remaining
    return None


def retry_delta_valid(protocol, current, requested, option):
    """Only a separately approved retry may renew temporary Connect.

    Existing permanent Connect or a conflicting action requires a normal request.
    """
    if not requested & CONNECT or not requested & ~CONNECT:
        return False
    if current & CONNECT and not option['connect_grant_id']:
        return False
    delta = requested & ~CONNECT if current & CONNECT else requested
    return (valid_additional_actions(protocol, current, delta)
            and not delta & ~option['eligible_actions'])
