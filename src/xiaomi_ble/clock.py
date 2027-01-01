"""Set the time on Xiaomi BLE clocks.

Supported: LYWSD02 and LYWSD02MMC (e-ink clock with temperature and humidity).

The clock keeps a Unix timestamp (UTC) and a time zone offset in whole hours.
Writing both to the time characteristic sets the clock. The format is the one
used by https://github.com/h4/lywsd02 and
https://github.com/koenvervloesem/bluetooth-clocks.
"""

from __future__ import annotations

import logging
import struct
from datetime import datetime, timedelta, timezone
from time import monotonic

from bleak.backends.device import BLEDevice
from bleak.exc import BleakError
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection

from .const import CHARACTERISTIC_LYWSD02_TIME

_LOGGER = logging.getLogger(__name__)

SECONDS_IN_HOUR = 3600


def pack_lywsd02_time(dt: datetime) -> bytes:
    """Return the bytes that set an LYWSD02 clock to `dt`.

    The payload is a little-endian uint32 Unix timestamp followed by an int8
    time zone offset in hours. The clock adds the offset to the timestamp to
    get the local time it shows.

    The offset byte holds whole hours only. For a time zone with a part-hour
    offset (for example UTC+05:30), the remaining minutes are added to the
    timestamp, so that the clock still shows the correct local time.
    """
    offset = dt.utcoffset()
    if offset is None:
        raise ValueError("timezone aware datetime object expected")

    offset_seconds = int(offset.total_seconds())
    # int() rounds toward zero: -03:30 gives -3 hours and -30 minutes.
    offset_hours = int(offset_seconds / SECONDS_IN_HOUR)
    remainder_seconds = offset_seconds - offset_hours * SECONDS_IN_HOUR
    timestamp = int(dt.timestamp()) + remainder_seconds

    return struct.pack("<Ib", timestamp, offset_hours)


async def async_set_lywsd02_time(ble_device: BLEDevice, dt: datetime) -> None:
    """Connect to an LYWSD02 or LYWSD02MMC clock and set it to `dt`.

    `dt` is the time at the moment of the call. The time it takes to connect is
    added before the write, so that the clock is not late by that amount.
    """
    pack_lywsd02_time(dt)  # Check `dt` before we connect
    start = monotonic()
    client = await establish_connection(
        BleakClientWithServiceCache, ble_device, ble_device.address
    )
    try:
        char = client.services.get_characteristic(CHARACTERISTIC_LYWSD02_TIME)
        if char is None:
            # The service cache can be stale. Clear it, so that the next
            # connection reads the services from the device again.
            await client.clear_cache()
            raise BleakError(
                f"{ble_device.address}: time characteristic "
                f"{CHARACTERISTIC_LYWSD02_TIME} not found"
            )
        # Add the connection time in UTC. On an aware datetime, `dt + timedelta`
        # adds to the wall clock time and keeps the old UTC offset, which is
        # one hour wrong if a DST change happens while we connect.
        elapsed = timedelta(seconds=monotonic() - start)
        now = (dt.astimezone(timezone.utc) + elapsed).astimezone(dt.tzinfo)
        payload = pack_lywsd02_time(now)
        await client.write_gatt_char(char, payload, response="write" in char.properties)
    finally:
        try:
            await client.disconnect()
        except Exception as err:
            # Do not hide the result of the write: the clock is already set,
            # or the write error is the one the caller must get.
            _LOGGER.debug("%s: failed to disconnect: %s", ble_device.address, err)
