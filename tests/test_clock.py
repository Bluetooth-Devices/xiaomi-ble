"""Tests for setting the time on Xiaomi BLE clocks."""

import asyncio
import struct
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch
from zoneinfo import ZoneInfo

import pytest
from bleak.exc import BleakError
from home_assistant_bluetooth import BluetoothServiceInfo

from xiaomi_ble.clock import pack_lywsd02_time
from xiaomi_ble.const import CHARACTERISTIC_LYWSD02_TIME
from xiaomi_ble.devices import DEVICE_TYPES, SET_TIME_DEVICE_MODELS
from xiaomi_ble.parser import XiaomiBluetoothDeviceData

# 2024-01-02 03:04:05 UTC
TIMESTAMP = 1704164645


def _service_info(address: str, service_data: bytes) -> BluetoothServiceInfo:
    return BluetoothServiceInfo(
        name="Test",
        address=address,
        rssi=-60,
        manufacturer_data={},
        service_data={"0000fe95-0000-1000-8000-00805f9b34fb": service_data},
        service_uuids=["0000fe95-0000-1000-8000-00805f9b34fb"],
        source="",
    )


# Same advertisements as in test_parser.py
LYWSD02_SERVICE_INFO = _service_info(
    "A4:C1:38:B4:94:4C",
    b"P0[\x04\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01",
)
LYWSDCGQ_SERVICE_INFO = _service_info(
    "58:2D:34:3B:2E:BF",
    b"P \xaa\x01\xa3\xbf.;4-X\r\x10\x04\xb4\x00\x95\x02\n\x10\x01;",
)


@pytest.mark.parametrize(
    ("offset", "expected_timestamp", "expected_hours"),
    [
        (timedelta(0), TIMESTAMP, 0),
        (timedelta(hours=1), TIMESTAMP, 1),
        (timedelta(hours=-5), TIMESTAMP, -5),
        (timedelta(hours=14), TIMESTAMP, 14),
        # Part-hour offsets: the minutes go into the timestamp
        (timedelta(hours=5, minutes=30), TIMESTAMP + 30 * 60, 5),
        (timedelta(hours=5, minutes=45), TIMESTAMP + 45 * 60, 5),
        (timedelta(hours=-3, minutes=-30), TIMESTAMP - 30 * 60, -3),
        (timedelta(minutes=-30), TIMESTAMP - 30 * 60, 0),
    ],
)
def test_pack_lywsd02_time(
    offset: timedelta, expected_timestamp: int, expected_hours: int
) -> None:
    dt = datetime.fromtimestamp(TIMESTAMP, timezone(offset))
    payload = pack_lywsd02_time(dt)
    assert len(payload) == 5
    assert struct.unpack("<Ib", payload) == (expected_timestamp, expected_hours)


def test_pack_lywsd02_time_shows_local_time() -> None:
    """The clock shows timestamp + offset hours: that must be the local time."""
    for offset in (timedelta(hours=2), timedelta(hours=-9, minutes=-30)):
        dt = datetime(2024, 6, 30, 23, 59, 58, tzinfo=timezone(offset))
        timestamp, hours = struct.unpack("<Ib", pack_lywsd02_time(dt))
        shown = datetime.fromtimestamp(timestamp + hours * 3600, timezone.utc)
        assert shown.replace(tzinfo=None) == dt.replace(tzinfo=None)


def test_pack_lywsd02_time_needs_timezone() -> None:
    with pytest.raises(ValueError):
        pack_lywsd02_time(datetime(2024, 1, 2, 3, 4, 5))


def test_supports_set_time() -> None:
    # Unknown until the first advertisement
    assert XiaomiBluetoothDeviceData().supports_set_time is False

    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    assert device.device_type == "LYWSD02"
    assert device.supports_set_time is True

    other = XiaomiBluetoothDeviceData()
    assert other.supported(LYWSDCGQ_SERVICE_INFO)
    assert other.device_type == "LYWSDCGQ"
    assert other.supports_set_time is False


def test_set_time_device_models_are_known() -> None:
    """A model renamed in DEVICE_TYPES must not silently lose set time support."""
    models = {entry.model for entry in DEVICE_TYPES.values()}
    assert SET_TIME_DEVICE_MODELS <= models


def _mock_client(properties: list[str]) -> MagicMock:
    char = MagicMock(properties=properties)
    client = MagicMock()
    client.services.get_characteristic.return_value = char
    client.write_gatt_char = AsyncMock()
    client.disconnect = AsyncMock()
    client.clear_cache = AsyncMock()
    return client


@pytest.mark.parametrize(
    ("properties", "response"),
    [(["read", "write"], True), (["read", "write-without-response"], False)],
)
def test_async_set_time(properties: list[str], response: bool) -> None:
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    ble_device = MagicMock(address="E7:2E:00:B1:38:96")
    client = _mock_client(properties)
    dt = datetime.fromtimestamp(TIMESTAMP, timezone(timedelta(hours=2)))

    # The connection takes 3.5 seconds
    with (
        patch(
            "xiaomi_ble.clock.establish_connection", AsyncMock(return_value=client)
        ) as establish,
        patch("xiaomi_ble.clock.monotonic", side_effect=[100.0, 103.5]),
    ):
        asyncio.run(device.async_set_time(ble_device, dt))

    establish.assert_awaited_once()
    client.services.get_characteristic.assert_called_once_with(
        CHARACTERISTIC_LYWSD02_TIME
    )
    client.write_gatt_char.assert_awaited_once_with(
        client.services.get_characteristic.return_value,
        struct.pack("<Ib", TIMESTAMP + 3, 2),
        response=response,
    )
    client.disconnect.assert_awaited_once()


@pytest.mark.parametrize(
    ("local", "expected_local", "expected_offset"),
    [
        # Spring: 01:59:58 CET + 5 s is 03:00:03 CEST (02:00:03 does not exist)
        (datetime(2024, 3, 31, 1, 59, 58), datetime(2024, 3, 31, 3, 0, 3), 2),
        # Autumn: 02:59:58 CEST (first pass) + 5 s is 02:00:03 CET
        (datetime(2024, 10, 27, 2, 59, 58), datetime(2024, 10, 27, 2, 0, 3), 1),
    ],
)
def test_async_set_time_across_dst_change(
    local: datetime, expected_local: datetime, expected_offset: int
) -> None:
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    client = _mock_client(["write"])
    tz = ZoneInfo("Europe/Amsterdam")
    dt = local.replace(tzinfo=tz)  # fold=0: the first pass in autumn
    expected = dt.timestamp() + 5
    assert datetime.fromtimestamp(expected, tz).replace(tzinfo=None) == expected_local

    # The connection takes 5 seconds and runs across the DST change
    with (
        patch("xiaomi_ble.clock.establish_connection", AsyncMock(return_value=client)),
        patch("xiaomi_ble.clock.monotonic", side_effect=[100.0, 105.0]),
    ):
        asyncio.run(device.async_set_time(MagicMock(address="E7"), dt))

    client.write_gatt_char.assert_awaited_once_with(
        client.services.get_characteristic.return_value,
        struct.pack("<Ib", int(expected), expected_offset),
        response=True,
    )


def test_async_set_time_disconnects_on_error() -> None:
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    client = _mock_client(["write"])
    client.write_gatt_char.side_effect = BleakError("write failed")
    dt = datetime.fromtimestamp(TIMESTAMP, timezone.utc)

    with (
        patch("xiaomi_ble.clock.establish_connection", AsyncMock(return_value=client)),
        pytest.raises(BleakError, match="write failed"),
    ):
        asyncio.run(device.async_set_time(MagicMock(address="E7"), dt))
    client.disconnect.assert_awaited_once()


def test_async_set_time_disconnect_error_after_write() -> None:
    """The clock is set, so a failed disconnect is not an error."""
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    client = _mock_client(["write"])
    client.disconnect.side_effect = BleakError("disconnect failed")
    dt = datetime.fromtimestamp(TIMESTAMP, timezone.utc)

    with patch("xiaomi_ble.clock.establish_connection", AsyncMock(return_value=client)):
        asyncio.run(device.async_set_time(MagicMock(address="E7"), dt))
    client.write_gatt_char.assert_awaited_once()
    client.disconnect.assert_awaited_once()


def test_async_set_time_write_and_disconnect_error() -> None:
    """The caller gets the write error, not the disconnect error."""
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    client = _mock_client(["write"])
    client.write_gatt_char.side_effect = BleakError("write failed")
    client.disconnect.side_effect = BleakError("disconnect failed")
    dt = datetime.fromtimestamp(TIMESTAMP, timezone.utc)

    with (
        patch("xiaomi_ble.clock.establish_connection", AsyncMock(return_value=client)),
        pytest.raises(BleakError, match="write failed"),
    ):
        asyncio.run(device.async_set_time(MagicMock(address="E7"), dt))
    client.disconnect.assert_awaited_once()


def test_async_set_time_characteristic_missing() -> None:
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSD02_SERVICE_INFO)
    client = _mock_client(["write"])
    client.services.get_characteristic.return_value = None
    dt = datetime.fromtimestamp(TIMESTAMP, timezone.utc)

    with (
        patch("xiaomi_ble.clock.establish_connection", AsyncMock(return_value=client)),
        pytest.raises(BleakError, match="not found"),
    ):
        asyncio.run(device.async_set_time(MagicMock(address="E7"), dt))
    client.write_gatt_char.assert_not_awaited()
    client.clear_cache.assert_awaited_once()
    client.disconnect.assert_awaited_once()


def test_async_set_time_unsupported_device() -> None:
    device = XiaomiBluetoothDeviceData()
    assert device.supported(LYWSDCGQ_SERVICE_INFO)
    dt = datetime.fromtimestamp(TIMESTAMP, timezone.utc)

    with (
        patch("xiaomi_ble.clock.establish_connection") as establish,
        pytest.raises(NotImplementedError),
    ):
        asyncio.run(device.async_set_time(MagicMock(address="E7"), dt))
    establish.assert_not_called()
