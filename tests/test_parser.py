"""The tests for the Xiaomi ble parser."""

import asyncio
import datetime
import logging
import struct
import time
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, Mock, patch
from zoneinfo import ZoneInfo

import pytest
from bleak.exc import BleakError
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from home_assistant_bluetooth import BluetoothServiceInfo
from sensor_state_data import (
    BinarySensorDescription,
    BinarySensorDeviceClass,
    BinarySensorValue,
    DeviceClass,
    DeviceKey,
    Event,
    SensorDescription,
    SensorDeviceInfo,
    SensorUpdate,
    SensorValue,
    Units,
)

from xiaomi_ble.const import SERVICE_HHCCJCY10, SERVICE_SCALE1, SERVICE_SCALE2
from xiaomi_ble.parser import (
    EncryptionScheme,
    ExtendedBinarySensorDeviceClass,
    ExtendedSensorDeviceClass,
    XiaomiBluetoothDeviceData,
    _scale_v2_clock_needs_sync,
    mmc_t201_body_temperature,
    obj4a08,
    obj4a68,
    obj487b,
    obj4806,
)

KEY_BATTERY = DeviceKey(key="battery", device_id=None)
KEY_BINARY_DOOR = DeviceKey(key="door", device_id=None)
KEY_BINARY_FINGERPRINT = DeviceKey(key="fingerprint", device_id=None)
KEY_BINARY_MOTION = DeviceKey(key="motion", device_id=None)
KEY_BINARY_OCCUPANCY = DeviceKey(key="occupancy", device_id=None)
KEY_BINARY_OCCUPANCY_CLOSE_RANGE = DeviceKey(
    key="occupancy_close_range", device_id=None
)
KEY_BINARY_LIGHT = DeviceKey(key="light", device_id=None)
KEY_BINARY_LOCK = DeviceKey(key="lock", device_id=None)
KEY_BINARY_OPENING = DeviceKey(key="opening", device_id=None)
KEY_BINARY_DOOR_LEFT_OPEN = DeviceKey(key="door_left_open", device_id=None)
KEY_BINARY_DEVICE_FORCIBLY_REMOVED = DeviceKey(
    key="device_forcibly_removed", device_id=None
)
KEY_BINARY_PRY_THE_DOOR = DeviceKey(key="pry_the_door", device_id=None)
KEY_BINARY_TOOTHBRUSH = DeviceKey(key="toothbrush", device_id=None)
KEY_CONDUCTIVITY = DeviceKey(key="conductivity", device_id=None)
KEY_CONSUMABLE = DeviceKey(key=ExtendedSensorDeviceClass.CONSUMABLE, device_id=None)
KEY_COUNTER = DeviceKey(key="counter", device_id=None)
KEY_EVENT_BUTTON = DeviceKey(key="button", device_id=None)
KEY_EVENT_BUTTON_LEFT = DeviceKey(key="button_left", device_id=None)
KEY_EVENT_CUBE = DeviceKey(key="cube", device_id=None)
KEY_EVENT_DIMMER = DeviceKey(key="dimmer", device_id=None)
KEY_EVENT_FINGERPRINT = DeviceKey(key="fingerprint", device_id=None)
KEY_FORMALDEHYDE = DeviceKey(key="formaldehyde", device_id=None)
UNIT_FORMALDEHYDE = Units.CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER
KEY_EVENT_MOTION = DeviceKey(key="motion", device_id=None)
KEY_HUMIDITY = DeviceKey(key="humidity", device_id=None)
KEY_ILLUMINANCE = DeviceKey(key="illuminance", device_id=None)
KEY_IMPEDANCE = DeviceKey(key="impedance", device_id=None)
KEY_KEY_ID = DeviceKey(key="key_id", device_id=None)
KEY_LOCK_METHOD = DeviceKey(key="lock_method", device_id=None)
KEY_MASS_NON_STABILIZED = DeviceKey(key="mass_non_stabilized", device_id=None)
KEY_MASS = DeviceKey(key="mass", device_id=None)
KEY_MEASUREMENT_STATUS = DeviceKey(key="measurement_status", device_id=None)
KEY_MOISTURE = DeviceKey(key="moisture", device_id=None)
KEY_BOTTOM_SUBMERSION = DeviceKey(key="bottom_submersion", device_id=None)
KEY_TOP_SPLASH = DeviceKey(key="top_splash", device_id=None)
KEY_POWER = DeviceKey(key="power", device_id=None)
KEY_SCORE = DeviceKey(key="score", device_id=None)
KEY_SIGNAL_STRENGTH = DeviceKey(key="signal_strength", device_id=None)
KEY_SMOKE = DeviceKey(key="smoke", device_id=None)
KEY_TEMPERATURE = DeviceKey(key="temperature", device_id=None)
KEY_IMPEDANCE_LOW = DeviceKey(key="impedance_low", device_id=None)
KEY_IMPEDANCE_HIGH = DeviceKey(key="impedance_high", device_id=None)
KEY_HEART_RATE = DeviceKey(key="heart_rate", device_id=None)
KEY_PROFILE_ID = DeviceKey(key="profile_id", device_id=None)
KEY_STABILIZED = DeviceKey(key="stabilized", device_id=None)
KEY_TIMESTAMP = DeviceKey(key="timestamp", device_id=None)
KEY_VOLTAGE = DeviceKey(key="voltage", device_id=None)
KEY_CHARGING_STATE = DeviceKey(key="charging_state", device_id=None)
KEY_ASLEEP = DeviceKey(key="asleep", device_id=None)
KEY_WEARING = DeviceKey(key="wearing", device_id=None)
KEY_DURATION_DETECTED = DeviceKey(key="duration_detected", device_id=None)
KEY_DURATION_CLEARED = DeviceKey(key="duration_cleared", device_id=None)
KEY_PRESSURE_PRESENT_DURATION = DeviceKey(
    key="pressure_present_duration", device_id=None
)
KEY_PRESSURE_NOT_PRESENT_DURATION = DeviceKey(
    key="pressure_not_present_duration", device_id=None
)


@pytest.fixture(autouse=True)
def logging_config(caplog):
    caplog.set_level(logging.DEBUG)


@pytest.fixture(autouse=True)
def mock_platform():
    with patch("sys.platform") as p:
        p.return_value = "linux"
        yield p


def bytes_to_service_info(
    payload: bytes, address: str = "00:00:00:00:00:00"
) -> BluetoothServiceInfo:
    return BluetoothServiceInfo(
        name="Test",
        address=address,
        rssi=-60,
        manufacturer_data={},
        service_data={"0000fe95-0000-1000-8000-00805f9b34fb": payload},
        service_uuids=["0000fe95-0000-1000-8000-00805f9b34fb"],
        source="",
    )


SAFE_BOX_BINDKEY = "00112233445566778899aabbccddeeff"


def sjws02lm_encrypted_service_info(
    objects: bytes,
    *,
    counter: int,
    product_id: int = 0x6375,
) -> BluetoothServiceInfo:
    """Build a synthetic encrypted SJWS02LM MiBeacon v5 advertisement."""
    address = "12:34:56:78:9A:BC"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")
    frame_control = 0x5958
    product_id = product_id
    header = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([counter])
        + mac[::-1]
    )
    extended_counter = bytes([counter, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    return bytes_to_service_info(payload, address=address)


def fwkge2_encrypted_service_info(
    objects: bytes,
    *,
    counter: int,
) -> BluetoothServiceInfo:
    """Build a synthetic encrypted AFWXKG220000 MiBeacon v5 advertisement."""
    address = "12:34:56:78:9A:BC"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")
    frame_control = 0x5958
    product_id = 0x78A3
    header = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([counter])
        + mac[::-1]
    )
    extended_counter = bytes([counter, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    return bytes_to_service_info(payload, address=address)


def lemesh_remote_ts00_encrypted_service_info(
    objects: bytes,
    *,
    counter: int,
) -> BluetoothServiceInfo:
    """Build a synthetic encrypted lemesh.remote.ts00 MiBeacon v5 advertisement."""
    address = "12:34:56:78:9A:BD"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")
    frame_control = 0x5958
    product_id = 0x5149
    header = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([counter])
        + mac[::-1]
    )
    extended_counter = bytes([counter, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    return bytes_to_service_info(payload, address=address)


def mho_h413_encrypted_service_info(
    objects: bytes,
    *,
    counter: int,
) -> BluetoothServiceInfo:
    """Build a synthetic encrypted MHO-H413 MiBeacon v5 advertisement.

    The real device sends frame control 0x5948 (encrypted, object included,
    no MAC in the frame), one object per advertisement.
    """
    address = "A4:C1:38:12:34:56"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")
    frame_control = 0x5948
    product_id = 0x6BDF
    header = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([counter])
    )
    extended_counter = bytes([0, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    return bytes_to_service_info(payload, address=address)


def test_blank_advertisements_then_encrypted():
    """Test that we can reject empty payloads."""
    device = XiaomiBluetoothDeviceData()

    # First advertisement has a header but no payload, so we can't tell
    # if it has encryption
    data_string = b"0X[\x05\x02H<\xd48\xc1\xa4\x08"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:D4:3C:48")
    assert device.supported(advertisement)

    assert device.encryption_scheme == EncryptionScheme.NONE
    assert device.pending is True
    assert device.last_service_info is None

    # Second advertisement has encryption
    data_string = b"XX[\x05\x01H<\xd48\xc1\xa4\x9c\xf2U\xcf\xdd\x00\x00\x00/\xae/\xf2"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:D4:3C:48")
    device.update(advertisement)

    assert device.encryption_scheme == EncryptionScheme.MIBEACON_4_5
    assert device.pending is False  # type: ignore


def test_blank_advertisements_then_unencrypted():
    """Test that we can reject empty payloads."""

    # NOTE: THIS IS SYNTHETIC TEST DATA - i took a known unencrypted device and flipped
    # frctrl_object_include, then truncated it to not include the data payload

    device = XiaomiBluetoothDeviceData()

    # First advertisement has a header but no payload, so we can't tell
    # if it has encryption
    data_string = b"1 \x98\x00\x12\xf3Ok\x8d|\xc4\r"
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:6B:4F:F3")
    assert device.supported(advertisement)

    assert device.encryption_scheme == EncryptionScheme.NONE
    assert device.pending is True

    # Second advertisement has encryption
    data_string = b"q \x98\x00\x12\xf3Ok\x8d|\xc4\r\x04\x10\x02\xc4\x00"
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:6B:4F:F3")
    device.update(advertisement)

    assert device.encryption_scheme == EncryptionScheme.NONE
    assert device.pending is False


def test_blank_advertisements_then_encrypted_last_service_info():
    """Test that we can capture valid service info records"""
    device = XiaomiBluetoothDeviceData()

    # First advertisement has a header but no payload, so we can't tell
    # if it has encryption
    data_string = b"0X[\x05\x02H<\xd48\xc1\xa4\x08"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:D4:3C:48")
    assert device.supported(advertisement)

    assert device.last_service_info is None

    # Second advertisement has encryption
    data_string = b"XX[\x05\x01H<\xd48\xc1\xa4\x9c\xf2U\xcf\xdd\x00\x00\x00/\xae/\xf2"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:D4:3C:48")
    device.update(advertisement)

    assert device.last_service_info == advertisement


def test_blank_advertisements_then_unencrypted_last_service_info():
    """Test that we can capture valid service info records."""

    # NOTE: THIS IS SYNTHETIC TEST DATA - i took a known unencrypted device and flipped
    # frctrl_object_include, then truncated it to not include the data payload

    device = XiaomiBluetoothDeviceData()

    # First advertisement has a header but no payload, so we can't tell
    # if it has encryption
    data_string = b"1 \x98\x00\x12\xf3Ok\x8d|\xc4\r"
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:6B:4F:F3")
    assert device.supported(advertisement)

    assert device.last_service_info is None

    # Second advertisement has encryption
    data_string = b"q \x98\x00\x12\xf3Ok\x8d|\xc4\r\x04\x10\x02\xc4\x00"
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:6B:4F:F3")
    device.update(advertisement)

    assert device.last_service_info == advertisement


def test_encryption_needs_v2():
    """Test that we can detect what kind of encryption key a device needs."""
    data_string = b"X0\xb6\x03\xd2\x8b\x98\xc5A$\xf8\xc3I\x14vu~\x00\x00\x00\x99"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:C5:98:8B")

    device = XiaomiBluetoothDeviceData()

    assert device.supported(advertisement)
    assert device.encryption_scheme == EncryptionScheme.MIBEACON_LEGACY
    assert not device.bindkey_verified


def test_encryption_needs_v5():
    """Test that we can detect what kind of encryption key a device needs."""
    data_string = b"XXH\x0bh_\x124-XZ\x0b\x18A\xe2\xaa\x00\x0e\x00\xa4\x96O\xb5"
    advertisement = bytes_to_service_info(data_string, address="5A:58:2D:34:12:5F")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.encryption_scheme == EncryptionScheme.MIBEACON_4_5
    assert not device.bindkey_verified


def test_bindkey_wrong():
    """Test Xiaomi parser for RTCGQ02LM with wrong encryption key."""
    bindkey = "814aac74c4f17b6c1581e1ab87816b99"
    data_string = (
        b"XY\x8d\n\x17\x0f\xc4\xe0D\xefT|" b"\xc2z\\\x03\xa1\x00\x00\x00y\r\xf2X"
    )
    advertisement = bytes_to_service_info(data_string, address="54:EF:44:E0:C4:0F")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.decryption_failed
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor C40F (RTCGQ02LM)",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor C40F",
                manufacturer="Xiaomi",
                model="RTCGQ02LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_bindkey_verified_can_be_unset_v4():
    """Test Xiaomi parser for RTCGQ02LM with wrong encryption key."""
    bindkey = "814aac74c4f17b6c1581e1ab87816b99"
    data_string = (
        b"XY\x8d\n\x17\x0f\xc4\xe0D\xefT|" b"\xc2z\\\x03\xa1\x00\x00\x00y\r\xf2X"
    )
    advertisement = bytes_to_service_info(data_string, address="54:EF:44:E0:C4:0F")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    device.bindkey_verified = True
    device.decryption_failed = False

    assert device.supported(advertisement)
    # the first advertisement will fail decryption, but we don't ask to reauth yet
    assert device.bindkey_verified
    assert device.decryption_failed

    data_string = b"XY\x8d\n\x18\x0f\xc4\xe0D\xefT|\xc2z\\\x03\xa1\x00\x00\x00y"
    advertisement = bytes_to_service_info(data_string, address="54:EF:44:E0:C4:0F")
    assert device.supported(advertisement)
    # the second advertisement will fail decryption again, but now we ask to reauth
    assert device.decryption_failed
    assert not device.bindkey_verified


def test_bindkey_wrong_legacy():
    """Test Xiaomi parser for YLKG07YL with wrong encryption key."""
    bindkey = "b853075158487aa39a5b5ea9"
    data_string = b"X0\xb6\x03\xd2\x8b\x98\xc5A$\xf8\xc3I\x14vu~\x00\x00\x00\x99"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:C5:98:8B")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.decryption_failed
    assert device.update(advertisement) == SensorUpdate(
        title="Dimmer Switch 988B (YLKG07YL/YLKG08YL)",
        devices={
            None: SensorDeviceInfo(
                name="Dimmer Switch 988B",
                manufacturer="Xiaomi",
                model="YLKG07YL/YLKG08YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )
    assert device.unhandled == {}


def test_bindkey_verified_can_be_unset_legacy():
    """Test Xiaomi parser for YLKG07YL with wrong encryption key."""
    bindkey = "b853075158487aa39a5b5ea9"
    data_string = b"X0\xb6\x03\xd2\x8b\x98\xc5A$\xf8\xc3I\x14vu~\x00\x00\x00\x99"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:C5:98:8B")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    device.bindkey_verified = True
    device.decryption_failed = False

    assert device.supported(advertisement)
    # the first advertisement will fail decryption, but we don't ask to reauth yet
    assert device.bindkey_verified
    assert device.decryption_failed

    data_string = b"X0\xb6\x03\xd3\x8b\x98\xc5A$\xf8\xc3I\x14vu~\x00\x00\x00\x99"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:C5:98:8B")
    assert device.supported(advertisement)
    # the second advertisement will fail decryption again, but now we ask to reauth
    assert device.decryption_failed
    assert not device.bindkey_verified


def test_Xiaomi_unknown_device_logs_product_id(caplog):
    """An UNKNOWN Xiaomi device logs its decoded product_id and a readable MAC.

    This is the single datum maintainers need to add support for a new device,
    so it must appear in the INFO log rather than only being buried in the raw
    advertisement bytes.
    """
    # A valid MiBeacon V2 frame (the LYWSDCGQ advert) with the product_id bytes
    # (data[2:4], little-endian) replaced by 0xFFFF, which is not registered.
    data_string = b"P \xff\xff\xa3\xbf.;4-X\r\x10\x04\xb4\x00\x95\x02\n\x10\x01;"
    advertisement = bytes_to_service_info(data_string, address="58:2D:34:3B:2E:BF")

    device = XiaomiBluetoothDeviceData()
    with caplog.at_level(logging.INFO):
        assert not device.supported(advertisement)

    assert "product_id: 0xffff" in caplog.text
    # MAC is rendered human-readable, not as a raw bytes repr.
    assert "58:2D:34:3B:2E:BF" in caplog.text


def test_Xiaomi_LYWSDCGQ(caplog):
    """Test Xiaomi parser for LYWSDCGQ."""
    data_string = b"P \xaa\x01\xa3\xbf.;4-X\r\x10\x04\xb4\x00\x95\x02\n\x10\x01;"
    advertisement = bytes_to_service_info(data_string, address="58:2D:34:3B:2E:BF")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert not device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 2EBF (LYWSDCGQ)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 2EBF",
                manufacturer="Xiaomi",
                model="LYWSDCGQ",
                sw_version="Xiaomi (MiBeacon V2)",
                hw_version=None,
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_VOLTAGE: SensorDescription(
                device_key=KEY_VOLTAGE,
                device_class=DeviceClass.VOLTAGE,
                native_unit_of_measurement="V",
            ),
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                device_key=KEY_TEMPERATURE, name="Temperature", native_value=18.0
            ),
            KEY_HUMIDITY: SensorValue(
                device_key=KEY_HUMIDITY, name="Humidity", native_value=66.1
            ),
            KEY_VOLTAGE: SensorValue(
                device_key=KEY_VOLTAGE, name="Voltage", native_value=1.272
            ),
            KEY_BATTERY: SensorValue(
                device_key=KEY_BATTERY, name="Battery", native_value=59.0
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_CGG1():
    """Test Xiaomi parser for CGG1."""
    bindkey = "814aac74c4f17b6c1581e1ab87816b99"
    data_string = b"XXH\x0bh_\x124-XZ\x0b\x18A\xe2\xaa\x00\x0e\x00\xa4\x96O\xb5"
    advertisement = bytes_to_service_info(data_string, address="5A:58:2D:34:12:5F")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 125F (CGG1-ENCRYPTED)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 125F",
                manufacturer="Xiaomi",
                model="CGG1-ENCRYPTED",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=59.6
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_CGDK2():
    """Test Xiaomi parser for CGDK2."""
    data_string = b"XXo\x06\x07\x89 \x124-X_\x17m\xd5O\x02\x00\x00/\xa4S\xfa"
    bindkey = "a3bfe9853dd85a620debe3620caaa351"

    advertisement = bytes_to_service_info(data_string, address="58:2D:34:12:20:89")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 2089 (CGDK2)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 2089",
                manufacturer="Xiaomi",
                model="CGDK2",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=22.6
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_CGDK3():
    """Test Xiaomi parser for CGDK3."""
    data_string = b"HXYO\xefTo\x0etPr\x93!\x01\x008\xd7C3"
    bindkey = "872ea1bb02ba9713e885cb054c537368"

    advertisement = bytes_to_service_info(data_string, address="58:2D:34:87:94:0C")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 940C (CGDK3)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 940C",
                manufacturer="Xiaomi",
                model="CGDK3",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=23.8
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def _assert_temp_humidity_v3(data_string, address, name, model):
    """Assert an unencrypted MiBeacon V3 obj100d temp/humidity decode.

    Shared by the alarm-clock / temp-humidity variants (LYWSD02, CGC1, CGD1,
    MHO-C303, MHO-C401) that all reuse the same obj100d combined decoder.
    """
    advertisement = bytes_to_service_info(data_string, address=address)

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title=f"{name} ({model})",
        devices={
            None: SensorDeviceInfo(
                name=name,
                manufacturer="Xiaomi",
                model=model,
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=27.2
            ),
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=49.0
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_LYWSD02():
    """Test Xiaomi parser for LYWSD02."""
    _assert_temp_humidity_v3(
        b"P0[\x04\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01",
        address="A4:C1:38:B4:94:4C",
        name="Temperature/Humidity Sensor 944C",
        model="LYWSD02",
    )


def test_Xiaomi_LYWSD03MMC():
    """Test Xiaomi parser for LYWSD03MMC without encryption."""
    data_string = b"P0[\x05\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:B4:94:4C")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 944C (LYWSD03MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 944C",
                manufacturer="Xiaomi",
                model="LYWSD03MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=27.2
            ),
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=49.0
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_LYWSD02MMC():
    """Test Xiaomi parser for LYWSD02MMC."""
    bindkey = "a115210eed7a88e50ad52662e732a9fb"
    data_string = b"XX\xe4\x16,\x84SV8\xc1\xa4+n\xf2\xe9\x12\x00\x00l\x88M\x9e"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:56:53:84")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 5384 (LYWSD02MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 5384",
                manufacturer="Xiaomi",
                model="LYWSD02MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=58
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_LYWSD02MMC_v2_temperature():
    """Test Xiaomi parser for LYWSD02MMC updated version temperature."""
    bindkey = "19b1c678ab0a8bc3dc77765f059188d4"
    data_string = b'HXB%) -\x8czv\xb7V\xa8*\x00x\xb8"N'
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:0E:FD:78")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor FD78 (LYWSD02MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor FD78",
                manufacturer="Xiaomi",
                model="LYWSD02MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=26.10
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_LYWSD02MMC_v2_humidity():
    """Test Xiaomi parser for LYWSD02MMC updated version humidity."""
    bindkey = "19b1c678ab0a8bc3dc77765f059188d4"
    data_string = b"XXB%\x88x\xfd\x0e8\xc1\xa4\x05\xf6S\x8a\xa7*\x00b\xb1\xa9f"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:0E:FD:78")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor FD78 (LYWSD02MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor FD78",
                manufacturer="Xiaomi",
                model="LYWSD02MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=38
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_LYWSD03MMC_encrypted():
    """Test Xiaomi parser for LYWSD03MMC with encryption."""
    data_string = (
        b"XX[\x05P\xf4\x83\x028" b"\xc1\xa4\x95\xefXv<&\x00\x00\x97\xe2\xab\xb5"
    )
    bindkey = "e9ea895fac7cca6d30532432a516f3a8"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:02:83:F4")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 83F4 (LYWSD03MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 83F4",
                manufacturer="Xiaomi",
                model="LYWSD03MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=46
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_XMWSDJ04MMC():
    """Test Xiaomi parser for XMWSDJ04MMC with encryption."""
    bindkey = "b2cf9a553d53571b5657defd582d676e"
    data_string = b"HY\x03\x12\xa4\x1bwn|\x96\xad\xd7\x00\x00\x00\xf2\xbfT["
    advertisement = bytes_to_service_info(data_string, address="2C:11:65:25:70:04")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Thermometer 7004 (XMWSDJ04MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Thermometer 7004",
                manufacturer="Xiaomi",
                model="XMWSDJ04MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=45.0
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_XMMF01JQD():
    """Test Xiaomi parser for XMMF01JQD."""
    data_string = b"P0\xe1\x04\x8eT\xd3\xe60S\xe2\x01\x10\x03\x01\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="E2:53:30:E6:D3:54")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Magic Cube D354 (XMMF01JQD)",
        devices={
            None: SensorDeviceInfo(
                name="Magic Cube D354",
                manufacturer="Xiaomi",
                model="XMMF01JQD",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_CUBE: Event(
                device_key=KEY_EVENT_CUBE,
                name="Cube",
                event_type="rotate_left",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_CGC1():
    """Test Xiaomi parser for CGC1."""
    _assert_temp_humidity_v3(
        b"P0<\x0c\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01",
        address="A4:C1:38:B4:94:4C",
        name="Alarm Clock 944C",
        model="CGC1",
    )


def test_Xiaomi_CGD1():
    """Test Xiaomi parser for CGD1."""
    _assert_temp_humidity_v3(
        b"P0v\x05\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01",
        address="A4:C1:38:B4:94:4C",
        name="3-in-1 Alarm Clock 944C",
        model="CGD1",
    )


def test_Xiaomi_CGP1W():
    """Test Xiaomi parser for CGP1W."""


def test_Xiaomi_MHO_C303():
    """Test Xiaomi parser for MHO-C303."""
    _assert_temp_humidity_v3(
        b"P0\xd3\x06\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01",
        address="A4:C1:38:B4:94:4C",
        name="Alarm Clock 944C",
        model="MHO-C303",
    )


def test_Xiaomi_MHO_C401():
    """Test Xiaomi parser for MHO-C401."""
    _assert_temp_humidity_v3(
        b"P0\x87\x03\x03L\x94\xb48\xc1\xa4\r\x10\x04\x10\x01\xea\x01",
        address="A4:C1:38:B4:94:4C",
        name="Temperature/Humidity Sensor 944C",
        model="MHO-C401",
    )


def test_Xiaomi_JQJCY01YM1():
    """Test Xiaomi parser for JQJCY01YM (formaldehyde sensor)."""
    # Synthesized unencrypted MiBeacon V4 (frctrl 0x4050) for product_id 0x02DF
    # carrying obj1010 formaldehyde raw=125 -> 1.25 mg/m³.
    data_string = bytes.fromhex("5040df0201df02008d7cc41010027d00")
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:00:02:DF")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Formaldehyde Sensor 02DF (JQJCY01YM)",
        devices={
            None: SensorDeviceInfo(
                name="Formaldehyde Sensor 02DF",
                manufacturer="Xiaomi",
                model="JQJCY01YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_FORMALDEHYDE: SensorDescription(
                device_key=KEY_FORMALDEHYDE,
                device_class=DeviceClass.FORMALDEHYDE,
                native_unit_of_measurement=UNIT_FORMALDEHYDE,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_FORMALDEHYDE: SensorValue(
                name="Formaldehyde", device_key=KEY_FORMALDEHYDE, native_value=1.25
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_JTYJGD03MI_smoke():
    """Test Xiaomi parser for JTYJGD03MI."""
    bindkey = "5b51a7c91cde6707c9ef18dfda143a58"
    data_string = (
        b"XY\x97\tf\xbc\x9c\xe3D\xefT\x01" b"\x08\x12\x05\x00\x00\x00q^\xbe\x90"
    )
    advertisement = bytes_to_service_info(data_string, address="54:EF:44:E3:9C:BC")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smoke Detector 9CBC (JTYJGD03MI)",
        devices={
            None: SensorDeviceInfo(
                name="Smoke Detector 9CBC",
                manufacturer="Xiaomi",
                model="JTYJGD03MI",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_SMOKE: BinarySensorDescription(
                device_key=KEY_SMOKE,
                device_class=BinarySensorDeviceClass.SMOKE,
            ),
        },
        binary_entity_values={
            KEY_SMOKE: BinarySensorValue(
                name="Smoke", device_key=KEY_SMOKE, native_value=True
            ),
        },
    )


def test_Xiaomi_JTYJGD03MI_press():
    """Test Xiaomi parser for JTYJGD03MI."""
    bindkey = "5b51a7c91cde6707c9ef18dfda143a58"
    data_string = (
        b'XY\x97\td\xbc\x9c\xe3D\xefT" `' b"\x88\xfd\x00\x00\x00\x00:\x14\x8f\xb3"
    )
    advertisement = bytes_to_service_info(data_string, address="54:EF:44:E3:9C:BC")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smoke Detector 9CBC (JTYJGD03MI)",
        devices={
            None: SensorDeviceInfo(
                name="Smoke Detector 9CBC",
                manufacturer="Xiaomi",
                model="JTYJGD03MI",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_HHCCJCY01():
    """Test Xiaomi parser for HHCCJCY01."""
    data_string = b"q \x98\x00\x12\xf3Ok\x8d|\xc4\r\x04\x10\x02\xc4\x00"
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:6B:4F:F3")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Plant Sensor 4FF3 (HHCCJCY01)",
        devices={
            None: SensorDeviceInfo(
                name="Plant Sensor 4FF3",
                manufacturer="Xiaomi",
                model="HHCCJCY01",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=19.6
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_HHCCJCY01_all_values():
    """Test Xiaomi parser for HHCCJCY01."""

    device = XiaomiBluetoothDeviceData()
    device.update(
        bytes_to_service_info(
            b"q \x98\x00fz>j\x8d|\xc4\r\x07\x10\x03\x00\x00\x00",
            address="C4:7C:8D:6A:3E:7A",
        )
    )
    device.update(
        bytes_to_service_info(
            b"q \x98\x00hz>j\x8d|\xc4\r\t\x10\x02W\x02", address="C4:7C:8D:6A:3E:7A"
        )
    )
    device.update(
        bytes_to_service_info(
            b"q \x98\x00Gz>j\x8d|\xc4\r\x08\x10\x01@", address="C4:7C:8D:6A:3E:7A"
        )
    )
    assert device.update(
        bytes_to_service_info(
            b"q \x98\x00iz>j\x8d|\xc4\r\x04\x10\x02\xf4\x00",
            address="C4:7C:8D:6A:3E:7A",
        )
    ) == SensorUpdate(
        title="Plant Sensor 3E7A (HHCCJCY01)",
        devices={
            None: SensorDeviceInfo(
                name="Plant Sensor 3E7A",
                manufacturer="Xiaomi",
                model="HHCCJCY01",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement=Units.TEMP_CELSIUS,
            ),
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_CONDUCTIVITY: SensorDescription(
                device_key=KEY_CONDUCTIVITY,
                device_class=DeviceClass.CONDUCTIVITY,
                native_unit_of_measurement=Units.CONDUCTIVITY,
            ),
            KEY_MOISTURE: SensorDescription(
                device_key=KEY_MOISTURE,
                device_class=DeviceClass.MOISTURE,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=24.4
            ),
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=0
            ),
            KEY_CONDUCTIVITY: SensorValue(
                name="Conductivity", device_key=KEY_CONDUCTIVITY, native_value=599
            ),
            KEY_MOISTURE: SensorValue(
                name="Moisture", device_key=KEY_MOISTURE, native_value=64
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_HHCCJCY10():
    """Test Xiaomi parser for HHCCJCY10."""

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="Test",
            address="DC:23:4D:E5:5B:FC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_HHCCJCY10: b"\x0e\x00n\x014\xa4(\x00["},
            service_uuids=[SERVICE_HHCCJCY10],
            source="",
        )
    ) == SensorUpdate(
        title="Plant Sensor 5BFC (HHCCJCY10)",
        devices={
            None: SensorDeviceInfo(
                name="Plant Sensor 5BFC",
                manufacturer="HHCC Plant Technology Co. Ltd",
                model="HHCCJCY10",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement=Units.TEMP_CELSIUS,
            ),
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_CONDUCTIVITY: SensorDescription(
                device_key=KEY_CONDUCTIVITY,
                device_class=DeviceClass.CONDUCTIVITY,
                native_unit_of_measurement=Units.CONDUCTIVITY,
            ),
            KEY_MOISTURE: SensorDescription(
                device_key=KEY_MOISTURE,
                device_class=DeviceClass.MOISTURE,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=11.0
            ),
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=79012
            ),
            KEY_CONDUCTIVITY: SensorValue(
                name="Conductivity", device_key=KEY_CONDUCTIVITY, native_value=91
            ),
            KEY_MOISTURE: SensorValue(
                name="Moisture", device_key=KEY_MOISTURE, native_value=14
            ),
            KEY_BATTERY: SensorValue(
                name="Battery", device_key=KEY_BATTERY, native_value=40
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_Scale1():
    """Test Xiaomi parser for Mi Smart Scale (MiScale V1)"""
    data_string = b"\x22\x9e\x43\xe5\x07\x04\x0b\x10\x13\x01"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MISCA",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE1: data_string},
            service_uuids=[SERVICE_SCALE1],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Smart Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Smart Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC01HM/XMTZC04HM",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=86.55,
            ),
            KEY_MASS: SensorValue(
                name="Mass",
                device_key=KEY_MASS,
                native_value=86.55,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=True
            ),
        },
    )


def test_Xiaomi_Scale1_mass_removed():
    """Test Xiaomi parser for Mi Smart Scale (MiScale V1) mass removed"""
    data_string = b"\xa2 D\xb2\x07\x01\x01\n\x1a\x15"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MISCA",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE1: data_string},
            service_uuids=[SERVICE_SCALE1],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Smart Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Smart Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC01HM/XMTZC04HM",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=87.2,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=False
            ),
        },
    )


def test_Xiaomi_Scale1_non_stabilized():
    """Test Xiaomi parser for Mi Smart Scale (MiScale V1) non stabilized"""
    data_string = b"\x82\x14\x00\xe5\x07\x04\x0b\x10\x17\x08"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MISCA",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE1: data_string},
            service_uuids=[SERVICE_SCALE1],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Smart Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Smart Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC01HM/XMTZC04HM",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=0.1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=False
            ),
        },
    )


def test_Xiaomi_Scale2():
    """Test Xiaomi parser for Mi Body Composition Scale (MiScale V2)"""
    data_string = b"\x02&\xb2\x07\x05\x04\x0f\x02\x01\xac\x01\x86B"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MIBFS",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE2: data_string},
            service_uuids=[SERVICE_SCALE2],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Body Composition Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Body Composition Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC02HM/XMTZC05HM/NUN4049CN",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_IMPEDANCE: SensorDescription(
                device_key=KEY_IMPEDANCE,
                device_class=DeviceClass.IMPEDANCE,
                native_unit_of_measurement=Units.OHM,
            ),
            KEY_MEASUREMENT_STATUS: SensorDescription(
                device_key=KEY_MEASUREMENT_STATUS,
                device_class=ExtendedSensorDeviceClass.MEASUREMENT_STATUS,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=85.15,
            ),
            KEY_MASS: SensorValue(
                name="Mass",
                device_key=KEY_MASS,
                native_value=85.15,
            ),
            KEY_IMPEDANCE: SensorValue(
                name="Impedance", device_key=KEY_IMPEDANCE, native_value=428
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_MEASUREMENT_STATUS: SensorValue(
                name="Measurement Status",
                device_key=KEY_MEASUREMENT_STATUS,
                native_value="complete",
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=True
            ),
        },
    )


def test_Xiaomi_Scale2_non_stabilized():
    """Test Xiaomi parser for Mi Body Composition Scale (MiScale v2) (non stabilized)"""
    data_string = b"\x02\x04\xb2\x07\x01\x01\x12\x10\x1a\x00\x00\xa8R"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MIBFS",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE2: data_string},
            service_uuids=[SERVICE_SCALE2],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Body Composition Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Body Composition Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC02HM/XMTZC05HM/NUN4049CN",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_MEASUREMENT_STATUS: SensorDescription(
                device_key=KEY_MEASUREMENT_STATUS,
                device_class=ExtendedSensorDeviceClass.MEASUREMENT_STATUS,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=105.8,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_MEASUREMENT_STATUS: SensorValue(
                name="Measurement Status",
                device_key=KEY_MEASUREMENT_STATUS,
                native_value="weighing",
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=False
            ),
        },
    )


def test_Xiaomi_Scale1_reset():
    """Test Xiaomi parser for Mi Smart Scale (MiScale V1) — person stepped off scale."""
    # control_byte=0x80 (mass_removed=True), mass=0
    data_string = b"\x80\x00\x00\xe5\x07\x04\x0b\x10\x13\x01"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MISCA",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE1: data_string},
            service_uuids=[SERVICE_SCALE1],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Smart Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Smart Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC01HM/XMTZC04HM",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=0.0,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=False
            ),
        },
    )


def test_Xiaomi_Scale2_reset():
    """Test Xiaomi parser for Mi Body Composition Scale (MiScale V2).

    Person stepped off scale.
    """
    # control_bytes: mass_removed=True, mass_stabilized=False, mass=0
    data_string = b"\x02\x82\xb2\x07\x05\x04\x0f\x02\x01\x00\x00\x00\x00"

    device = XiaomiBluetoothDeviceData()
    assert device.update(
        BluetoothServiceInfo(
            name="MIBFS",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE2: data_string},
            service_uuids=[SERVICE_SCALE2],
            source="",
        )
    ) == SensorUpdate(
        title="Mi Body Composition Scale (B5DC)",
        devices={
            None: SensorDeviceInfo(
                name="Mi Body Composition Scale (B5DC)",
                manufacturer="Xiaomi",
                model="XMTZC02HM/XMTZC05HM/NUN4049CN",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_MASS_NON_STABILIZED: SensorDescription(
                device_key=KEY_MASS_NON_STABILIZED,
                device_class=DeviceClass.MASS_NON_STABILIZED,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_MEASUREMENT_STATUS: SensorDescription(
                device_key=KEY_MEASUREMENT_STATUS,
                device_class=ExtendedSensorDeviceClass.MEASUREMENT_STATUS,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_MASS_NON_STABILIZED: SensorValue(
                name="Mass Non Stabilized",
                device_key=KEY_MASS_NON_STABILIZED,
                native_value=0.0,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_MEASUREMENT_STATUS: SensorValue(
                name="Measurement Status",
                device_key=KEY_MEASUREMENT_STATUS,
                native_value="interrupted",
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=False
            ),
        },
    )


@pytest.mark.parametrize(
    "frames",
    [
        pytest.param(
            [
                ("0204b2070a1b020d1c00004042", "weighing"),
                ("0224b2070a1b020d1c00004042", "measuring_impedance"),
                ("0224b2070a1b020d1cfeff4042", "measuring_impedance"),
                ("0226b2070a1b020d1ccb014042", "complete"),
                ("02a6b2070a1b020d2fcb014042", "complete"),
            ],
            id="barefoot",
        ),
        pytest.param(
            [
                ("0204b2070a1b02081300004817", "weighing"),
                ("0224b2070a1b02081300004817", "measuring_impedance"),
                ("0224b2070a1b020813feff4817", "measuring_impedance"),
                ("0224b2070a1b020813fdff4817", "impedance_failed"),
                ("02a4b2070a1b020819fdff4817", "impedance_failed"),
            ],
            id="socks",
        ),
        pytest.param(
            [
                ("0224b2070a1b02090400004817", "measuring_impedance"),
                ("0224b2070a1b020904feff4817", "measuring_impedance"),
                ("0284b2070a1b02090a0000f447", "interrupted"),
            ],
            id="stepped-off-while-measuring",
        ),
        pytest.param(
            [
                ("0224ea070c1f131d0a00001a4a", "measuring_impedance"),
                ("0224ea070c1f131d0afeff1a4a", "measuring_impedance"),
                # The scale reports no contact as the feet leave
                ("02a4ea070c1f131d10fdff1a4a", "interrupted"),
                # It repeats the step-off frame
                ("02a4ea070c1f131d10fdff1a4a", "interrupted"),
            ],
            id="stepped-off-while-measuring-no-contact-code",
        ),
        pytest.param(
            [
                ("0204ea070c1f13221f0000b806", "weighing"),
                # 8.75 kg bag: the scale flags it and skips impedance
                ("0624ea070c1f1322200000d606", "weight_only"),
                ("06a4ea070c1f1322330000d606", "weight_only"),
            ],
            id="object",
        ),
        pytest.param(
            [
                # Objects stacked without stepping off: the scale locks again
                # on every change and only measures impedance from 10 kg
                ("0624ea070c1f13250100007607", "weight_only"),
                ("0224ea070c1f1325060000ac08", "measuring_impedance"),
                ("0224ea070c1f132506feffac08", "measuring_impedance"),
                ("0224ea070c1f132506fdffac08", "impedance_failed"),
                ("0624ea070c1f13250e00007607", "weight_only"),
            ],
            id="objects-around-10-kg",
        ),
        pytest.param(
            [
                ("0204b2070a1b02081c0000560e", "weighing"),
                ("0284b2070a1b02081e00006c07", "interrupted"),
            ],
            id="stepped-off-while-weighing",
        ),
    ],
)
def test_Xiaomi_Scale2_measurement_status(frames):
    """Replay MiScale V2 weighings captured from a real XMTZC05HM."""
    device = XiaomiBluetoothDeviceData()
    for frame, expected in frames:
        update = device.update(
            BluetoothServiceInfo(
                name="MIBFS",
                address="50:FB:19:1B:B5:DC",
                rssi=-60,
                manufacturer_data={},
                service_data={SERVICE_SCALE2: bytes.fromhex(frame)},
                service_uuids=[SERVICE_SCALE2],
                source="",
            )
        )
        status = update.entity_values[KEY_MEASUREMENT_STATUS].native_value
        assert status == expected, frame


def test_Xiaomi_Scale2_idle_frame_keeps_status():
    """An empty-scale frame must not overwrite the outcome of the last weighing."""
    device = XiaomiBluetoothDeviceData()
    for frame in ("0226b2070a1b020d1ccb014042", "0204b2070a1b020d3000000000"):
        update = device.update(
            BluetoothServiceInfo(
                name="MIBFS",
                address="50:FB:19:1B:B5:DC",
                rssi=-60,
                manufacturer_data={},
                service_data={SERVICE_SCALE2: bytes.fromhex(frame)},
                service_uuids=[SERVICE_SCALE2],
                source="",
            )
        )
    assert update.entity_values[KEY_MEASUREMENT_STATUS].native_value == "complete"


@pytest.mark.parametrize(
    "data_string",
    [
        # Stepped off mid-weighing, load cell read 44.50 kg as the feet left
        # (the stable reading a second earlier was 94.80 kg).
        b"\x02\x84\xb2\x07\x0a\x1b\x02\x0c\x33\x00\x00\xc4\x22",
        # Stepped off while measuring impedance: stabilized bit still set,
        # the no-contact code in the impedance field, junk weight
        b"\x02\xa4\xeb\x07\x01\x01\x02\x04\x37\xfd\xff\x7e\x09",
    ],
)
def test_Xiaomi_Scale2_step_off_weight_ignored(data_string):
    """Step-off frames of the MiScale V2 must not report their weight field."""
    device = XiaomiBluetoothDeviceData()
    update = device.update(
        BluetoothServiceInfo(
            name="MIBFS",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE2: data_string},
            service_uuids=[SERVICE_SCALE2],
            source="",
        )
    )
    assert update.entity_values[KEY_MASS_NON_STABILIZED].native_value == 0.0
    assert KEY_MASS not in update.entity_values
    assert KEY_IMPEDANCE not in update.entity_values
    assert update.binary_entity_values[KEY_STABILIZED].native_value is False


@pytest.mark.parametrize(
    ("frame", "mass", "impedance"),
    [
        # Each repeats the reading of the frames sent before the step-off
        ("02a6b2070a1b020d2fcb014042", 84.8, 459),
        ("02a6b2070a1b02092988024817", 29.8, 648),
        # HA missed the frames before this one
        ("02a6eb0701010b28344902b649", 94.35, 585),
    ],
)
def test_Xiaomi_Scale2_step_off_after_full_measurement(frame, mass, impedance):
    """Step-off frames of a full measurement still carry its result."""
    device = XiaomiBluetoothDeviceData()
    update = device.update(_scale2_service_info(bytes.fromhex(frame)))
    assert update.entity_values[KEY_MASS].native_value == mass
    assert update.entity_values[KEY_IMPEDANCE].native_value == impedance
    assert update.entity_values[KEY_MASS_NON_STABILIZED].native_value == 0.0
    assert update.binary_entity_values[KEY_STABILIZED].native_value is False
    # The clock ran again at step-off: not the time of the measurement
    assert KEY_TIMESTAMP not in update.entity_values


def test_Xiaomi_Scale2_wake_up_repeat_of_step_off_weight_ignored():
    """The first frame after waking up may repeat the last step-off weight."""
    device = XiaomiBluetoothDeviceData()
    values = []
    for frame in (
        # Quick on/off: the step-off frame read 55.40 kg as the feet left
        "0284ea070c1f131d370000482b",
        # Next weighing, first frame: same 55.40 kg, removed flag cleared
        "0204ea070c1f131f000000482b",
        # Real readings
        "0204ea070c1f131f000000ce4a",
        "0204ea070c1f131f010000744a",
    ):
        update = device.update(
            BluetoothServiceInfo(
                name="MIBFS",
                address="50:FB:19:1B:B5:DC",
                rssi=-60,
                manufacturer_data={},
                service_data={SERVICE_SCALE2: bytes.fromhex(frame)},
                service_uuids=[SERVICE_SCALE2],
                source="",
            )
        )
        values.append(update.entity_values[KEY_MASS_NON_STABILIZED].native_value)
    assert values == [0.0, 0.0, 95.75, 95.3]


def _scale2_update(frame: str) -> SensorUpdate:
    return XiaomiBluetoothDeviceData().update(
        BluetoothServiceInfo(
            name="MIBFS",
            address="50:FB:19:1B:B5:DC",
            rssi=-60,
            manufacturer_data={},
            service_data={SERVICE_SCALE2: bytes.fromhex(frame)},
            service_uuids=[SERVICE_SCALE2],
            source="",
        )
    )


@pytest.fixture
def zurich_local_time(monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Zurich")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_Xiaomi_Scale2_timestamp(zurich_local_time):
    """A stabilized frame from a scale with a set clock reports its time."""
    # 2026-12-31 19:11:08 local, 84.80 kg, 459 ohm
    update = _scale2_update("0226ea070c1f130b08cb014042")
    assert update.entity_values[KEY_TIMESTAMP].native_value == datetime.datetime(
        2026, 12, 31, 18, 11, 8, tzinfo=datetime.timezone.utc
    )


@pytest.mark.parametrize(
    "frame",
    [
        # Clock never set: the scale counts from 1970
        "0226b2070a1b020d1ccb014042",
        # Not stabilized yet: the field still runs with the clock
        "0204ea070c1f130b0800004042",
        # Step-off frame
        "02a6ea070c1f130b08cb014042",
        # Impossible date (month 13)
        "0226ea070d1f130b08cb014042",
    ],
)
def test_Xiaomi_Scale2_no_timestamp(frame, zurich_local_time):
    """Frames without a trustworthy measurement time report no timestamp."""
    assert KEY_TIMESTAMP not in _scale2_update(frame).entity_values


SCALE2_STEP_OFF_CLOCK_UNSET = bytes.fromhex("02a6b2070a1b020d2fcb014042")
SCALE2_STEP_OFF_2026 = bytes.fromhex("0284ea070c1f130b080000a41a")
SCALE2_WEIGHING_CLOCK_UNSET = bytes.fromhex("0204b2070a1b020d1c00004042")
SCALE2_STEP_OFF_TIME = datetime.datetime(2026, 12, 31, 19, 11, 8)


def _scale2_service_info(frame: bytes) -> BluetoothServiceInfo:
    return BluetoothServiceInfo(
        name="MIBFS",
        address="50:FB:19:1B:B5:DC",
        rssi=-60,
        manufacturer_data={},
        service_data={SERVICE_SCALE2: frame},
        service_uuids=[SERVICE_SCALE2],
        source="",
    )


@pytest.mark.parametrize(
    ("frame", "last_poll", "now", "expected"),
    [
        # Clock never set, person just stepped off
        (SCALE2_STEP_OFF_CLOCK_UNSET, None, SCALE2_STEP_OFF_TIME, True),
        # Clock never set but someone is on the scale: wait for the step-off
        (SCALE2_WEIGHING_CLOCK_UNSET, None, SCALE2_STEP_OFF_TIME, False),
        # Clock right
        (SCALE2_STEP_OFF_2026, None, SCALE2_STEP_OFF_TIME, False),
        # Clock 90 s off: still fine
        (
            SCALE2_STEP_OFF_2026,
            None,
            SCALE2_STEP_OFF_TIME + datetime.timedelta(seconds=90),
            False,
        ),
        # Clock 10 min off
        (
            SCALE2_STEP_OFF_2026,
            None,
            SCALE2_STEP_OFF_TIME + datetime.timedelta(minutes=10),
            True,
        ),
        # Clock 10 min ahead
        (
            SCALE2_STEP_OFF_2026,
            None,
            SCALE2_STEP_OFF_TIME - datetime.timedelta(minutes=10),
            True,
        ),
        # Synced 10 minutes ago and still wrong: don't hammer the scale
        (SCALE2_STEP_OFF_CLOCK_UNSET, 600, SCALE2_STEP_OFF_TIME, False),
        # Last attempt over an hour ago: retry
        (SCALE2_STEP_OFF_CLOCK_UNSET, 3700, SCALE2_STEP_OFF_TIME, True),
        # Impossible date (month 13)
        (
            bytes.fromhex("0284ea070d1f130b080000a41a"),
            None,
            SCALE2_STEP_OFF_TIME,
            True,
        ),
        # Truncated frame
        (SCALE2_STEP_OFF_CLOCK_UNSET[:12], None, SCALE2_STEP_OFF_TIME, False),
    ],
)
def test_Xiaomi_Scale2_clock_needs_sync(frame, last_poll, now, expected):
    assert _scale_v2_clock_needs_sync(frame, last_poll, now) is expected


def test_Xiaomi_Scale2_poll_needed():
    device = XiaomiBluetoothDeviceData()
    assert not device.poll_needed(
        _scale2_service_info(SCALE2_STEP_OFF_CLOCK_UNSET), None
    )  # pending: nothing parsed yet
    device.update(_scale2_service_info(SCALE2_WEIGHING_CLOCK_UNSET))
    assert not device.poll_needed(
        _scale2_service_info(SCALE2_WEIGHING_CLOCK_UNSET), None
    )
    device.update(_scale2_service_info(SCALE2_STEP_OFF_CLOCK_UNSET))
    assert device.poll_needed(_scale2_service_info(SCALE2_STEP_OFF_CLOCK_UNSET), None)
    # The scale repeats its step-off frame; only the first one may poll
    device.update(_scale2_service_info(SCALE2_STEP_OFF_CLOCK_UNSET))
    assert not device.poll_needed(
        _scale2_service_info(SCALE2_STEP_OFF_CLOCK_UNSET), None
    )


def test_Xiaomi_Scale2_no_poll_on_cached_step_off():
    """A step-off frame not preceded by a weighing is a stale cached frame."""
    device = XiaomiBluetoothDeviceData()
    device.update(_scale2_service_info(SCALE2_STEP_OFF_2026))
    assert not device.poll_needed(_scale2_service_info(SCALE2_STEP_OFF_2026), None)


def _scale2_step_off_with_unset_clock() -> XiaomiBluetoothDeviceData:
    """A device that just saw a weighing end on a scale whose clock is unset."""
    device = XiaomiBluetoothDeviceData()
    device.update(_scale2_service_info(SCALE2_WEIGHING_CLOCK_UNSET))
    step_off = _scale2_service_info(SCALE2_STEP_OFF_CLOCK_UNSET)
    device.update(step_off)
    assert device.poll_needed(step_off, None)
    return device


def test_Xiaomi_Scale2_poll_sets_clock_and_versions():
    """Polling writes local time to 0x2A2B and reads the revision strings."""
    device = _scale2_step_off_with_unset_clock()
    client = _scale2_client()

    class FakeDatetime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 31, 19, 10, 41)

    with patch("xiaomi_ble.parser.datetime.datetime", FakeDatetime):
        update = _scale2_poll(device, client)

    client.write_gatt_char.assert_awaited_once_with(
        "00002a2b-0000-1000-8000-00805f9b34fb",
        bytes.fromhex("ea070c1f130a29000001"),
        response=True,
    )
    client.disconnect.assert_awaited_once()
    assert update.devices[None].sw_version == "V1.0.0.12"
    assert update.devices[None].hw_version == "V0.24.131.09"


def test_Xiaomi_Scale2_poll_disconnects_on_failed_write():
    device = _scale2_step_off_with_unset_clock()
    client = Mock()
    client.write_gatt_char = AsyncMock(side_effect=BleakError("write failed"))
    client.disconnect = AsyncMock()
    with patch(
        "xiaomi_ble.parser.establish_connection", AsyncMock(return_value=client)
    ):
        with pytest.raises(BleakError):
            asyncio.run(device.async_poll(Mock(address="50:FB:19:1B:B5:DC")))
    client.disconnect.assert_awaited_once()
    assert device.scale_v2_diagnostics()["last_poll_error"] == (
        "BleakError: write failed"
    )
    assert device.scale_v2_diagnostics()["last_poll"] is not None


SCALE2_WEIGHING_2026 = bytes.fromhex("0204ea070c1f132b1f0000fc53")
SCALE2_STEP_OFF_2026_LIVE = bytes.fromhex("0284ea070c1f132b2900005212")


def _scale2_client() -> Mock:
    client = Mock()
    client.write_gatt_char = AsyncMock()
    client.disconnect = AsyncMock()
    client.read_gatt_char = AsyncMock(
        side_effect={
            "00002a28-0000-1000-8000-00805f9b34fb": b"V1.0.0.12",
            "00002a27-0000-1000-8000-00805f9b34fb": b"V0.24.131.09",
        }.get
    )
    return client


def _scale2_poll(device: XiaomiBluetoothDeviceData, client: Mock) -> SensorUpdate:
    with patch(
        "xiaomi_ble.parser.establish_connection", AsyncMock(return_value=client)
    ):
        return asyncio.run(device.async_poll(Mock(address="50:FB:19:1B:B5:DC")))


def _scale2_weigh(device: XiaomiBluetoothDeviceData, now: datetime.datetime) -> bool:
    """Run one live weighing and return whether HA would poll on step-off."""
    device.update(_scale2_service_info(SCALE2_WEIGHING_2026))
    step_off = _scale2_service_info(SCALE2_STEP_OFF_2026_LIVE)
    device.update(step_off)

    class FakeDatetime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    with patch("xiaomi_ble.parser.datetime.datetime", FakeDatetime):
        return device.poll_needed(step_off, None)


SCALE2_CLOCK_RIGHT = datetime.datetime(2026, 12, 31, 19, 43, 41)


@pytest.mark.parametrize(
    ("frame", "unit"),
    [
        ("0224ea070c1f132b1f00004042", "kg"),
        ("0324ea070c1f132c380000a451", "lb"),
        ("02e4eb070101020528fdffd809", "catty"),
    ],
)
def test_Xiaomi_Scale2_unit(frame, unit):
    device = XiaomiBluetoothDeviceData()
    device.update(_scale2_service_info(bytes.fromhex(frame)))
    assert device.scale_v2_unit == unit


def test_Xiaomi_Scale2_versions_read_once():
    """With a correct clock, one connection still picks up the versions."""
    device = XiaomiBluetoothDeviceData()
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    client = _scale2_client()
    update = _scale2_poll(device, client)
    client.write_gatt_char.assert_not_awaited()  # clock was right
    assert update.devices[None].sw_version == "V1.0.0.12"
    assert update.devices[None].hw_version == "V0.24.131.09"
    assert not _scale2_weigh(device, SCALE2_CLOCK_RIGHT)


@pytest.mark.parametrize(
    ("unit", "command", "broadcast"),
    [
        ("lb", "06040001", "0324ea070c1f132c380000a451"),
        ("catty", "06040002", "02e4eb070101020528fdffd809"),
    ],
)
def test_Xiaomi_Scale2_switch_unit(unit, command, broadcast):
    """The request stays until a broadcast reports the new unit."""
    device = XiaomiBluetoothDeviceData()
    device.request_scale_v2_unit(unit)
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    client = _scale2_client()
    _scale2_poll(device, client)
    client.write_gatt_char.assert_awaited_once_with(
        "00001542-0000-3512-2118-0009af100700",
        bytes.fromhex(command),
        response=True,
    )
    assert device.scale_v2_change_pending

    device.update(_scale2_service_info(bytes.fromhex(broadcast)))
    assert device.scale_v2_unit == unit
    assert not device.scale_v2_change_pending


def test_Xiaomi_Scale2_request_current_unit_is_a_no_op():
    device = XiaomiBluetoothDeviceData()
    device.update(_scale2_service_info(SCALE2_WEIGHING_2026))
    device.request_scale_v2_unit("lb")
    device.request_scale_v2_unit("kg")
    assert not device.scale_v2_change_pending
    with pytest.raises(ValueError):
        device.request_scale_v2_unit("stone")


def test_Xiaomi_Scale2_clock_factory_reset():
    """Reset writes 1970 and keeps the automatic sync from undoing it."""
    device = XiaomiBluetoothDeviceData()
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    _scale2_poll(device, _scale2_client())

    device.request_scale_v2_clock_reset()
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    client = _scale2_client()
    _scale2_poll(device, client)
    write = client.write_gatt_char.await_args
    assert write.args[1] == bytes.fromhex("b2070101000000000001")
    assert not device.scale_v2_change_pending

    # Clock now far off, but the automatic sync stays out of it
    assert not _scale2_weigh(device, SCALE2_CLOCK_RIGHT + datetime.timedelta(days=1))

    # Asking for a sync turns it back on
    device.request_scale_v2_clock_sync()
    assert device.scale_v2_auto_clock_sync
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)


def test_Xiaomi_GCLS002():
    """Test Xiaomi parser for GCLS002 / HHCCJCY09."""
    data_string = b"q \xbc\x03\xcd>Ym\x8d|\xc4\r\x04\x10\x02<\x01"
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:6D:59:3E")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Grow Care Garden 593E (GCLS002)",
        devices={
            None: SensorDeviceInfo(
                name="Grow Care Garden 593E",
                manufacturer="Xiaomi",
                model="GCLS002",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=31.6
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_HHCCPOT002():
    """Test Xiaomi parser for HHCCPOT002 (moisture + conductivity)."""
    # Synthesized unencrypted MiBeacon V2 (frctrl 0x2071, capability byte 0x0D)
    # for product_id 0x015D carrying obj1008 moisture=64% and obj1009
    # conductivity=599 µS/cm.
    data_string = bytes.fromhex("71205d01015d01008d7cc40d081001400910025702")
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:00:01:5D")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Flower Pot 015D (HHCCPOT002)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Flower Pot 015D",
                manufacturer="Xiaomi",
                model="HHCCPOT002",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_CONDUCTIVITY: SensorDescription(
                device_key=KEY_CONDUCTIVITY,
                device_class=DeviceClass.CONDUCTIVITY,
                native_unit_of_measurement=Units.CONDUCTIVITY,
            ),
            KEY_MOISTURE: SensorDescription(
                device_key=KEY_MOISTURE,
                device_class=DeviceClass.MOISTURE,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_CONDUCTIVITY: SensorValue(
                name="Conductivity", device_key=KEY_CONDUCTIVITY, native_value=599
            ),
            KEY_MOISTURE: SensorValue(
                name="Moisture", device_key=KEY_MOISTURE, native_value=64
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_WX08ZM():
    """Test Xiaomi parser for WX08ZM (mosquito repellent consumable)."""
    # Synthesized unencrypted MiBeacon V4 (frctrl 0x4050) for product_id 0x040A
    # carrying obj1013 consumable (tablet) = 90%.
    data_string = bytes.fromhex("50400a04010a04008d7cc41310015a")
    advertisement = bytes_to_service_info(data_string, address="C4:7C:8D:00:04:0A")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Mosquito Repellent 040A (WX08ZM)",
        devices={
            None: SensorDeviceInfo(
                name="Mosquito Repellent 040A",
                manufacturer="Xiaomi",
                model="WX08ZM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_CONSUMABLE: SensorDescription(
                device_key=KEY_CONSUMABLE,
                device_class=ExtendedSensorDeviceClass.CONSUMABLE,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_CONSUMABLE: SensorValue(
                name="Consumable", device_key=KEY_CONSUMABLE, native_value=90
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_loock_safe_v1():
    """Test Xiaomi parser for the Mi Smart Safe Box (loock.safe.v1)."""
    # MiBeacon V5 encrypted, product_id 0x09B0, obj100f = 0x01 (door closed).
    data_string = b"XU\xb0\t:\xcc\xbb\xaa\x9c\xc5p+e\rv\x98\x03\x00\xac\xfa\xda\xb9"
    advertisement = bytes_to_service_info(data_string, address="70:C5:9C:AA:BB:CC")
    bindkey = "00112233445566778899aabbccddeeff"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Safe Box BBCC (loock.safe.v1)",
        devices={
            None: SensorDeviceInfo(
                name="Safe Box BBCC",
                manufacturer="Xiaomi",
                model="loock.safe.v1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_DOOR: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR,
                device_class=BinarySensorDeviceClass.DOOR,
            ),
            KEY_BINARY_LOCK: BinarySensorDescription(
                device_key=KEY_BINARY_LOCK,
                device_class=BinarySensorDeviceClass.LOCK,
            ),
        },
        binary_entity_values={
            KEY_BINARY_DOOR: BinarySensorValue(
                device_key=KEY_BINARY_DOOR, name="Door", native_value=False
            ),
            KEY_BINARY_LOCK: BinarySensorValue(
                device_key=KEY_BINARY_LOCK, name="Lock", native_value=False
            ),
        },
    )


@pytest.mark.parametrize(
    ("door_state", "expected"), [(0x00, True), (0x01, False), (0xFF, None)]
)
def test_Xiaomi_loock_safe_v1_door_state(
    door_state: int, expected: bool | None
) -> None:
    """Door state (obj100f): 0x00 open, 0x01 closed, 0xFF abnormal."""
    advertisement = sjws02lm_encrypted_service_info(
        bytes([0x0F, 0x10, 0x01, door_state]), counter=1, product_id=0x09B0
    )
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    assert device.supported(advertisement)
    door = device.update(advertisement).binary_entity_values.get(KEY_BINARY_DOOR)
    assert (door.native_value if door else None) == expected


@pytest.mark.parametrize(
    "door_closed",
    [
        "0f100101",  # obj100f door state: closed
        "07000501a908f06a",  # obj0007 door event: closed
    ],
)
def test_Xiaomi_loock_safe_v1_relocks_on_door_close(door_closed: str) -> None:
    """The safe sends no lock action, so a closed door means locked again."""
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    unlock = sjws02lm_encrypted_service_info(
        bytes.fromhex("0b0009200100018000000000"), counter=1, product_id=0x09B0
    )
    close = sjws02lm_encrypted_service_info(
        bytes.fromhex(door_closed), counter=2, product_id=0x09B0
    )
    assert device.supported(unlock)
    assert device.update(unlock).binary_entity_values[KEY_BINARY_LOCK].native_value
    lock = device.update(close).binary_entity_values[KEY_BINARY_LOCK]
    assert lock.native_value is False


def test_Xiaomi_loock_safe_v1_battery_has_no_voltage() -> None:
    """The safe reports battery percentage only, no CR2032 voltage estimate."""
    advertisement = sjws02lm_encrypted_service_info(
        bytes([0x0A, 0x10, 0x01, 0x19]), counter=1, product_id=0x09B0
    )
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    assert device.supported(advertisement)
    values = device.update(advertisement).entity_values
    assert values[KEY_BATTERY].native_value == 25
    assert KEY_VOLTAGE not in values


def test_Xiaomi_loock_safe_v1_unlock_with_fingerprint() -> None:
    """Lock event sets the key id, the fingerprint event that follows keeps it."""
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    # obj000b: unlock outside the door with biometrics, key id 0x80010001
    lock = sjws02lm_encrypted_service_info(
        bytes.fromhex("0b0009200100018000000000"), counter=1, product_id=0x09B0
    )
    # obj0006 as sent by the safe for fingerprint 1, match successful
    fingerprint = sjws02lm_encrypted_service_info(
        bytes.fromhex("0600050100462000"), counter=2, product_id=0x09B0
    )
    assert device.supported(lock)
    device.update(lock)
    update = device.update(fingerprint)
    assert update.entity_values[KEY_KEY_ID].native_value == "Fingerprint key id 1"
    assert update.binary_entity_values[KEY_BINARY_FINGERPRINT].native_value is True


def test_Xiaomi_MCCGQ02HL():
    """Test Xiaomi parser for MCCGQ02HL."""
    data_string = b"XX\x8b\t\xa3\xae!\x81\xec\xaa\xe4\x0e,U<\x04\x00\x00\xd2\x8aP\x0c"
    advertisement = bytes_to_service_info(data_string, address="E4:AA:EC:81:21:AE")
    bindkey = "017e52d2684779298709b117c0a75a7b"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door/Window Sensor 21AE (MCCGQ02HL)",
        devices={
            None: SensorDeviceInfo(
                name="Door/Window Sensor 21AE",
                manufacturer="Xiaomi",
                model="MCCGQ02HL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OPENING: BinarySensorDescription(
                device_key=KEY_BINARY_OPENING,
                device_class=BinarySensorDeviceClass.OPENING,
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OPENING: BinarySensorValue(
                device_key=KEY_BINARY_OPENING, name="Opening", native_value=True
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorValue(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                name="Door left open",
                native_value=True,
            ),
        },
    )


def test_Xiaomi_CGH1():
    """Test Xiaomi parser for CGH1 (door/window sensor via obj1019)."""
    # Unencrypted MiBeacon V4: product_id 0x03D6, obj1019 = 0x00 (opened).
    data_string = b"P@\xd6\x03\x01\xd6\x03\n8\xc1\xa4\x19\x10\x01\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:0A:03:D6")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door/Window Sensor 03D6 (CGH1)",
        devices={
            None: SensorDeviceInfo(
                name="Door/Window Sensor 03D6",
                manufacturer="Xiaomi",
                model="CGH1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OPENING: BinarySensorDescription(
                device_key=KEY_BINARY_OPENING,
                device_class=BinarySensorDeviceClass.OPENING,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OPENING: BinarySensorValue(
                device_key=KEY_BINARY_OPENING, name="Opening", native_value=True
            ),
        },
    )


def test_Xiaomi_YM_K1501():
    """Test Xiaomi parser for YM-K1501."""


def test_Xiaomi_V_SK152():
    """Test Xiaomi parser for V-SK152."""


def test_Xiaomi_SJWS01LM():
    """Test Xiaomi parser for SJWS01LM (flood detector button press)."""
    # Unencrypted MiBeacon V4: product_id 0x0863, obj1001 button (press).
    # SJWS01LM takes the shared press-only branch (obj1001) and fires a
    # generic BUTTON event.
    data_string = b"P@c\x08\x01\x01c\x088\xc1\xa4\x01\x10\x03\x00\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:08:63:01")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Flood Detector 6301 (SJWS01LM)",
        devices={
            None: SensorDeviceInfo(
                name="Flood Detector 6301",
                manufacturer="Xiaomi",
                model="SJWS01LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_MJWSD06MMC_temperature():
    """Test Xiaomi parser for MJWSD06MMC without encryption."""
    data_string = b"HY\xb5U:\x86\x99\xbd\xa0SD\x8f\x12\x00\x00[\x04mj"
    bindkey = "4d8f1373fb4d3bab557d0ebd1c78f8c4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:80:15:07")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 1507 (MJWSD06MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 1507",
                manufacturer="Xiaomi",
                model="MJWSD06MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=25.2
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_MJWSD06MMC_humidity():
    """Test Xiaomi parser for MJWSD06MMC with encryption."""
    data_string = b"XY\xb5U4\x07\x15\x808\xc1\xa4\xbc\xc72\x98\x0e\x00\x00f\x96\x0f\x10"
    bindkey = "4d8f1373fb4d3bab557d0ebd1c78f8c4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:80:15:07")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 1507 (MJWSD06MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 1507",
                manufacturer="Xiaomi",
                model="MJWSD06MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=39
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_MJWSD06MMC_new_hw_revision():
    """Test MJWSD06MMC new hw revision (product_id 0x5BEA, July 2025 batch).

    Same model as 0x55B5 but Xiaomi shipped units broadcasting product_id
    0x5BEA, which left them undiscovered. See GH #277. The advert below is
    the 0x55B5 temperature payload re-encrypted under the new product_id, so
    it must decode identically.
    """
    data_string = b"HY\xea[:\xe4\xda\x12\xe2\xb1\xfb\xf5\x12\x00\x00B\xb2\x9fP"
    bindkey = "4d8f1373fb4d3bab557d0ebd1c78f8c4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:80:15:07")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 1507 (MJWSD06MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 1507",
                manufacturer="Xiaomi",
                model="MJWSD06MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=25.2
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_MJWSD07MMC_temperature():
    """Test Xiaomi parser for MJWSD07MMC temperature (product_id 0x9AB9).

    The advertisement is synthetic (no physical device): the MJWSD06MMC
    temperature payload re-encrypted under the MJWSD07MMC product_id, so it
    must decode identically. See GH #416.
    """
    data_string = b"HY\xb9\x9a:\x06zb\x05\xfaJ\xa9\x12\x00\x00a,9z"
    bindkey = "4d8f1373fb4d3bab557d0ebd1c78f8c4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:80:15:07")
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor 1507 (MJWSD07MMC)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor 1507",
                manufacturer="Xiaomi",
                model="MJWSD07MMC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=25.2
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_ESM787_discovery():
    """Test Xiaomi parser for the Yanmi ESM787 (product_id 0x78DB).

    The raw advertisement reported in GH #295 is an unencrypted MiBeacon V5
    discovery beacon (object_include=0): it carries the MAC but no measurement
    object. Registering 0x78DB is enough to identify the device so Home
    Assistant can discover it; sensor values arrive on later object-bearing
    adverts (see test_Xiaomi_ESM787_temperature_humidity).
    """
    data_string = b"\x10Y\xdbx\r\xf4\xf8\x028\xc1\xa4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:02:F8:F4")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor F8F4 (ESM787)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor F8F4",
                manufacturer="Yanmi",
                model="ESM787",
                hw_version=None,
                sw_version=None,
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_ESM787_temperature_humidity():
    """Test Xiaomi parser for the Yanmi ESM787 temperature + humidity.

    Synthesized unencrypted MiBeacon V5 advert for product_id 0x78DB carrying a
    standard combined temperature/humidity object (obj100d). Built from the real
    MAC/product_id reported in GH #295 with the object_include frame-control bit
    set, so it exercises the registered device through the established obj100d
    decoder (temp=23.5 °C, humidity=48.7 %).
    """
    data_string = b"PY\xdbx\r\xf4\xf8\x028\xc1\xa4\r\x10\x04\xeb\x00\xe7\x01"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:02:F8:F4")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor F8F4 (ESM787)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor F8F4",
                manufacturer="Yanmi",
                model="ESM787",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=23.5
            ),
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=48.7
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_malformed_object_does_not_crash_parser():
    """A truncated object must not abort parsing the whole advertisement.

    Adverts from non-Xiaomi devices that happen to reuse a registered
    product_id (or corrupted frames) can carry an object whose declared length
    is shorter than the decoder expects. Here obj4a08 (illuminance, a 4-byte
    float) is declared with only 3 bytes — its decoder would previously raise
    ``struct.error`` and abort the entire parse. The parser must instead skip
    the bad object and still surface the device.
    """
    # Unencrypted MiBeacon V5 frame for product_id 0x78DB (ESM787) carrying a
    # single malformed obj4a08 (typecode 0x4a08 LE, declared length 3).
    data_string = b"PY\xdbx\r\xf4\xf8\x028\xc1\xa4\x08J\x03\x00\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:02:F8:F4")

    device = XiaomiBluetoothDeviceData()
    # supported() runs the parse; it must not raise on the malformed object.
    assert device.supported(advertisement)
    update = device.update(advertisement)

    # The device is still identified and the malformed illuminance is dropped.
    assert update.entity_values[KEY_SIGNAL_STRENGTH].native_value == -60
    assert KEY_ILLUMINANCE not in update.entity_values


def test_malformed_object_followed_by_valid_object_still_parses():
    """A bad object must not swallow valid objects later in the same payload."""
    # Same frame as above but the malformed obj4a08 is followed by a valid
    # obj100d (temperature 23.5 °C, humidity 48.7 %).
    data_string = (
        b"PY\xdbx\r\xf4\xf8\x028\xc1\xa4"
        b"\x08J\x03\x00\x00\x00"
        b"\r\x10\x04\xeb\x00\xe7\x01"
    )
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:02:F8:F4")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    update = device.update(advertisement)

    assert update.entity_values[KEY_TEMPERATURE].native_value == 23.5
    assert update.entity_values[KEY_HUMIDITY].native_value == 48.7
    assert KEY_ILLUMINANCE not in update.entity_values


def test_Xiaomi_MJYD02YL():
    """Test Xiaomi parser for MJYD02YL (motion + light binary sensor)."""
    # Unencrypted MiBeacon V4: product_id 0x07F6, obj000f carrying 100.
    # MJYD02YL takes the device-specific obj000f branch: motion=True plus a
    # light *binary* sensor (True when the raw value >= 100), distinct from the
    # CGPR1 lux path.
    data_string = b"P@\xf6\x07\x01\x01\xf6\x078\xc1\xa4\x0f\x00\x03d\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:07:F6:01")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Nightlight F601 (MJYD02YL)",
        devices={
            None: SensorDeviceInfo(
                name="Nightlight F601",
                manufacturer="Xiaomi",
                model="MJYD02YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
            KEY_BINARY_LIGHT: BinarySensorDescription(
                device_key=KEY_BINARY_LIGHT,
                device_class=BinarySensorDeviceClass.LIGHT,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=True
            ),
            KEY_BINARY_LIGHT: BinarySensorValue(
                device_key=KEY_BINARY_LIGHT, name="Light", native_value=True
            ),
        },
    )


def test_Xiaomi_MUE4094RT():
    """Test Xiaomi parser for MUE4094RT."""
    # MUE4094RT only sends motion detected as an event.
    data_string = b"@0\xdd\x03$\x03\x00\x01\x01"
    advertisement = bytes_to_service_info(data_string, address="DE:70:E8:B2:39:0C")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Nightlight 390C (MUE4094RT)",
        devices={
            None: SensorDeviceInfo(
                name="Nightlight 390C",
                manufacturer="Xiaomi",
                model="MUE4094RT",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_MOTION: Event(
                device_key=KEY_EVENT_MOTION,
                name="Motion",
                event_type="motion_detected",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_CGPR1():
    """Test Xiaomi parser for CGPR1 (motion + illuminance in lux)."""
    # Unencrypted MiBeacon V4: product_id 0x0A83, obj000f carrying 100 lux.
    # CGPR1 takes the device-specific obj000f branch that reports the raw
    # illuminance value as lux (distinct from the MJYD02YL/RTCGQ02LM
    # light *binary* sensor path).
    data_string = b"P@\x83\n\x01\x83\x00\n8\xc1\xa4\x0f\x00\x03d\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:0A:00:83")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion/Light Sensor 0083 (CGPR1)",
        devices={
            None: SensorDeviceInfo(
                name="Motion/Light Sensor 0083",
                manufacturer="Xiaomi",
                model="CGPR1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=100
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=True
            ),
        },
    )


def test_Xiaomi_MMC_T201_1():
    """Test Xiaomi parser for MMC-T201-1."""
    data_string = b'p"\xdb\x00o\xc1o\xdd\xf9\x81\x00\t\x00 \x05\xc6\rc\rQ'
    advertisement = bytes_to_service_info(data_string, address="00:81:F9:DD:6F:C1")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Baby Thermometer 6FC1 (MMC-T201-1)",
        devices={
            None: SensorDeviceInfo(
                name="Baby Thermometer 6FC1",
                manufacturer="Xiaomi",
                model="MMC-T201-1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_BATTERY: SensorValue(
                name="Battery", device_key=KEY_BATTERY, native_value=81
            ),
            KEY_TEMPERATURE: SensorValue(
                name="Temperature",
                device_key=KEY_TEMPERATURE,
                native_value=36.431621704000015,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_mmc_t201_body_temperature_matches_app():
    """Body temperature of MMC-T201 against values shown by the vendor app."""
    # (skin, outer, shown in the app); the app reads a few seconds apart
    for temp1, temp2, app in (
        (37.35, 36.60, 37.93),
        (37.40, 36.75, 37.91),
        (37.46, 37.05, 37.87),
        (37.47, 37.15, 37.86),
    ):
        assert mmc_t201_body_temperature(temp1, temp2) == pytest.approx(app, abs=0.04)
    # below the prediction range and without an outer reading: skin temperature
    assert mmc_t201_body_temperature(30.0, 29.0) == 30.0
    assert mmc_t201_body_temperature(37.0, 0.0) == 37.0


def test_Xiaomi_MMC_T201_1_error_codes():
    """MMC-T201-1 error codes (raw >= 0x7FF0) are not reported as temperatures."""
    # outer sensor error 0x7FF2 (sent off-body): skin temperature only
    data_string = b'p"\xdb\x00o\xc1o\xdd\xf9\x81\x00\t\x00 \x05\xf8\x08\xf2\x7fB'
    advertisement = bytes_to_service_info(data_string, address="00:81:F9:DD:6F:C1")
    device = XiaomiBluetoothDeviceData()
    values = device.update(advertisement).entity_values
    assert values[KEY_TEMPERATURE].native_value == 22.96
    assert values[KEY_BATTERY].native_value == 66

    # skin sensor error: no temperature at all, battery still reported
    data_string = b'p"\xdb\x00o\xc1o\xdd\xf9\x81\x00\t\x00 \x05\xf0\x7f\xf2\x7fB'
    advertisement = bytes_to_service_info(data_string, address="00:81:F9:DD:6F:C1")
    device = XiaomiBluetoothDeviceData()
    values = device.update(advertisement).entity_values
    assert KEY_TEMPERATURE not in values
    assert values[KEY_BATTERY].native_value == 66


def test_Xiaomi_MMC_W505():
    """Test Xiaomi parser for MMC-W505."""
    data_string = b'p"\x91\x03\x0f\xdb\xabS\x18$\xd0\t\n\x00\x02u\r\x07'
    advertisement = bytes_to_service_info(data_string, address="D0:24:18:53:AB:DB")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Body Thermometer ABDB (MMC-W505)",
        devices={
            None: SensorDeviceInfo(
                name="Body Thermometer ABDB",
                manufacturer="Xiaomi",
                model="MMC-W505",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement="°C",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature",
                device_key=KEY_TEMPERATURE,
                native_value=34.45,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_M1S_T500():
    """Test Xiaomi parser for M1S-T500."""
    data_string = b"q0\x89\x047\x11[\x17Cq\xe6\t\x10\x00\x02\x00\x03"
    advertisement = bytes_to_service_info(data_string, address="E6:71:43:17:5B:11")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Toothbrush 5B11 (M1S-T500)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush 5B11",
                manufacturer="Xiaomi",
                model="M1S-T500",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_COUNTER: SensorDescription(
                device_key=KEY_COUNTER,
                device_class=ExtendedSensorDeviceClass.COUNTER,
                native_unit_of_measurement=None,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_COUNTER: SensorValue(
                name="Counter", device_key=KEY_COUNTER, native_value=3
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_TOOTHBRUSH: BinarySensorDescription(
                device_key=KEY_BINARY_TOOTHBRUSH,
                device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            ),
        },
        binary_entity_values={
            KEY_BINARY_TOOTHBRUSH: BinarySensorValue(
                device_key=KEY_BINARY_TOOTHBRUSH, name="Toothbrush", native_value=True
            ),
        },
    )


def test_Xiaomi_T700():
    """Test Xiaomi parser for T700."""
    bindkey = "1330b99cded13258acc391627e9771f7"
    data_string = (
        b"\x48\x58\x06\x08\xc9H\x0e\xf1\x12\x81\x07\x973\xfc\x14\x00\x00VD\xdbA"
    )
    advertisement = bytes_to_service_info(data_string, address="ED:DE:34:3F:48:0C")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Toothbrush 480C (T700)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush 480C",
                manufacturer="Xiaomi",
                model="T700",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_SCORE: SensorDescription(
                device_key=KEY_SCORE,
                device_class=ExtendedSensorDeviceClass.SCORE,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_SCORE: SensorValue(name="Score", device_key=KEY_SCORE, native_value=83),
        },
        binary_entity_descriptions={
            KEY_BINARY_TOOTHBRUSH: BinarySensorDescription(
                device_key=KEY_BINARY_TOOTHBRUSH,
                device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            ),
        },
        binary_entity_values={
            KEY_BINARY_TOOTHBRUSH: BinarySensorValue(
                device_key=KEY_BINARY_TOOTHBRUSH, name="Toothbrush", native_value=False
            ),
        },
    )


def test_Xiaomi_ZNMS16LM_fingerprint():
    """Test Xiaomi parser for ZNMS16LM."""
    data_string = (
        b"PD\x9e\x06B\x91\x8a\xebD\x1f\xd7" b"\x06\x00\x05\xff\xff\xff\xff\x00"
    )
    advertisement = bytes_to_service_info(data_string, address="D7:1F:44:EB:8A:91")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock 8A91 (ZNMS16LM)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock 8A91",
                manufacturer="Xiaomi",
                model="ZNMS16LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_KEY_ID: SensorDescription(
                device_key=KEY_KEY_ID,
                device_class=ExtendedSensorDeviceClass.KEY_ID,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_KEY_ID: SensorValue(
                name="Key id", device_key=KEY_KEY_ID, native_value="unknown operator"
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_FINGERPRINT: BinarySensorDescription(
                device_key=KEY_BINARY_FINGERPRINT,
                device_class=ExtendedBinarySensorDeviceClass.FINGERPRINT,
            ),
        },
        binary_entity_values={
            KEY_BINARY_FINGERPRINT: BinarySensorValue(
                device_key=KEY_BINARY_FINGERPRINT, name="Fingerprint", native_value=True
            ),
        },
        events={
            KEY_EVENT_FINGERPRINT: Event(
                device_key=KEY_EVENT_FINGERPRINT,
                name="Fingerprint",
                event_type="match_successful",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_ZNMS16LM_fingerprint_low_quality():
    """Test ZNMS16LM low-quality fingerprint result (match_byte 0x03)."""
    data_string = (
        b"PD\x9e\x06B\x91\x8a\xebD\x1f\xd7" b"\x06\x00\x05\x00\x00\x00\x00\x03"
    )
    advertisement = bytes_to_service_info(data_string, address="D7:1F:44:EB:8A:91")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock 8A91 (ZNMS16LM)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock 8A91",
                manufacturer="Xiaomi",
                model="ZNMS16LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_KEY_ID: SensorDescription(
                device_key=KEY_KEY_ID,
                device_class=ExtendedSensorDeviceClass.KEY_ID,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_KEY_ID: SensorValue(
                name="Key id", device_key=KEY_KEY_ID, native_value="administrator"
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_FINGERPRINT: BinarySensorDescription(
                device_key=KEY_BINARY_FINGERPRINT,
                device_class=ExtendedBinarySensorDeviceClass.FINGERPRINT,
            ),
        },
        binary_entity_values={
            KEY_BINARY_FINGERPRINT: BinarySensorValue(
                device_key=KEY_BINARY_FINGERPRINT,
                name="Fingerprint",
                native_value=False,
            ),
        },
        events={
            KEY_EVENT_FINGERPRINT: Event(
                device_key=KEY_EVENT_FINGERPRINT,
                name="Fingerprint",
                event_type="low_quality_too_light_fuzzy",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_ZNMS16LM_lock():
    """Test Xiaomi parser for ZNMS16LM."""
    data_string = b"PD\x9e\x06C\x91\x8a\xebD\x1f\xd7\x0b\x00\t" b" \x02\x00\x01\x80|D/a"
    advertisement = bytes_to_service_info(data_string, address="D7:1F:44:EB:8A:91")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified

    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock 8A91 (ZNMS16LM)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock 8A91",
                manufacturer="Xiaomi",
                model="ZNMS16LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_LOCK_METHOD: SensorDescription(
                device_key=KEY_LOCK_METHOD,
                device_class=ExtendedSensorDeviceClass.LOCK_METHOD,
            ),
            KEY_KEY_ID: SensorDescription(
                device_key=KEY_KEY_ID,
                device_class=ExtendedSensorDeviceClass.KEY_ID,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_LOCK_METHOD: SensorValue(
                name="Lock method",
                device_key=KEY_LOCK_METHOD,
                native_value="biometrics",
            ),
            KEY_KEY_ID: SensorValue(
                name="Key id",
                device_key=KEY_KEY_ID,
                native_value="Fingerprint key id 2",
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_LOCK: BinarySensorDescription(
                device_key=KEY_BINARY_LOCK,
                device_class=BinarySensorDeviceClass.LOCK,
            ),
        },
        binary_entity_values={
            KEY_BINARY_LOCK: BinarySensorValue(
                device_key=KEY_BINARY_LOCK, name="Lock", native_value=True
            ),
        },
        events={
            DeviceKey(key="lock", device_id=None): Event(
                device_key=DeviceKey(key="lock", device_id=None),
                name="Lock",
                event_type="unlock_outside_the_door",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_ZNMS16LM_lock_bluetooth_key():
    """A high Bluetooth key_id must not be misread as a method-encoded key.

    key_id 0x10000000 (268435456) lies above the old (typo'd) 0x7FFFFFF
    boundary but below the real int32 max 0x7FFFFFFF, so it must decode as a
    Bluetooth key rather than spilling into the 0x8000xxxx fingerprint bucket.
    """
    # Same advert as test_Xiaomi_ZNMS16LM_lock, key_id bytes set to
    # 00 00 00 10 (little-endian 0x10000000).
    data_string = b"PD\x9e\x06C\x91\x8a\xebD\x1f\xd7\x0b\x00\t" b" \x00\x00\x00\x10|D/a"
    advertisement = bytes_to_service_info(data_string, address="D7:1F:44:EB:8A:91")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)

    result = device.update(advertisement)
    assert result.entity_values[KEY_KEY_ID] == SensorValue(
        name="Key id",
        device_key=KEY_KEY_ID,
        native_value="Bluetooth key 268435456",
    )


def test_Xiaomi_Lockin_SV40_lock():
    """Test Xiaomi parser for Locking SV40."""
    bindkey = "54d84797cb77f9538b224b305c877d1e"
    data_string = (
        b"\x48\x55\xc2\x11\x16\x50\x68\xb6\xfe\x3c\x87"
        b"\x80\x95\xc8\xa5\x83\x4f\x00\x00\x00\x46\x32\x21\xc6"
    )
    advertisement = bytes_to_service_info(data_string, address="98:0C:33:A3:04:3D")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock 043D (Lockin-SV40)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock 043D",
                manufacturer="Xiaomi",
                model="Lockin-SV40",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_LOCK_METHOD: SensorDescription(
                device_key=KEY_LOCK_METHOD,
                device_class=ExtendedSensorDeviceClass.LOCK_METHOD,
            ),
            KEY_KEY_ID: SensorDescription(
                device_key=KEY_KEY_ID,
                device_class=ExtendedSensorDeviceClass.KEY_ID,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_LOCK_METHOD: SensorValue(
                name="Lock method", device_key=KEY_LOCK_METHOD, native_value="automatic"
            ),
            KEY_KEY_ID: SensorValue(
                name="Key id", device_key=KEY_KEY_ID, native_value="administrator"
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_LOCK: BinarySensorDescription(
                device_key=KEY_BINARY_LOCK,
                device_class=BinarySensorDeviceClass.LOCK,
            ),
        },
        binary_entity_values={
            KEY_BINARY_LOCK: BinarySensorValue(
                device_key=KEY_BINARY_LOCK, name="Lock", native_value=True
            ),
        },
        events={
            DeviceKey(key="lock", device_id=None): Event(
                device_key=DeviceKey(key="lock", device_id=None),
                name="Lock",
                event_type="unlock_inside_the_door",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_Lockin_SV40_door():
    """Test Xiaomi parser for Locking SV40."""
    bindkey = "54d84797cb77f9538b224b305c877d1e"
    data_string = (
        b"\x48\x55\xc2\x11\x14\x4e\x28\x70\x32"
        b"\x76\xfc\xcd\x3d\x00\x00\x00\x80\xe7\x22\x80"
    )
    advertisement = bytes_to_service_info(data_string, address="98:0C:33:A3:04:3D")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock 043D (Lockin-SV40)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock 043D",
                manufacturer="Xiaomi",
                model="Lockin-SV40",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_DOOR: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR,
                device_class=BinarySensorDeviceClass.DOOR,
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            ),
            KEY_BINARY_PRY_THE_DOOR: BinarySensorDescription(
                device_key=KEY_BINARY_PRY_THE_DOOR,
                device_class=ExtendedBinarySensorDeviceClass.PRY_THE_DOOR,
            ),
        },
        binary_entity_values={
            KEY_BINARY_DOOR: BinarySensorValue(
                device_key=KEY_BINARY_DOOR, name="Door", native_value=False
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorValue(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                name="Door left open",
                native_value=False,
            ),
            KEY_BINARY_PRY_THE_DOOR: BinarySensorValue(
                device_key=KEY_BINARY_PRY_THE_DOOR,
                name="Pry the door",
                native_value=False,
            ),
        },
    )


def test_Xiaomi_YLAI003():
    """Test Xiaomi parser for YLAI003 (wireless switch press)."""
    # Unencrypted MiBeacon V4: product_id 0x07BF, obj1001 button (press).
    # YLAI003 supports press/double_press/long_press; press_type 0 -> press.
    data_string = b"P@\xbf\x07\x01\x01\xbf\x078\xc1\xa4\x01\x10\x03\x00\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:07:BF:01")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Wireless Switch BF01 (YLAI003)",
        devices={
            None: SensorDeviceInfo(
                name="Wireless Switch BF01",
                manufacturer="Xiaomi",
                model="YLAI003",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_YLYK01YL():
    """Test Xiaomi parser for YLYK01YL."""
    data_string = b"P0S\x01?tP\xe9A$\xf8\x01\x10\x03\x00\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:E9:50:74")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Remote Control 5074 (YLYK01YL)",
        devices={
            None: SensorDeviceInfo(
                name="Remote Control 5074",
                manufacturer="Xiaomi",
                model="YLYK01YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_POWER: BinarySensorDescription(
                device_key=KEY_POWER,
                device_class=BinarySensorDeviceClass.POWER,
            ),
        },
        binary_entity_values={
            KEY_POWER: BinarySensorValue(
                name="Power", device_key=KEY_POWER, native_value=True
            ),
        },
        events={
            DeviceKey(key="button_on", device_id=None): Event(
                device_key=DeviceKey(key="button_on", device_id=None),
                name="Button On",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_YLYK01YL_legacy_frame():
    """Test Xiaomi parser for YLYK01YL with old firmware (MiBeacon V0 frame)."""
    data_string = bytes.fromhex("5001530136381dce38c1a4011003040000")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:CE:1D:38")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Remote Control 1D38 (YLYK01YL)",
        devices={
            None: SensorDeviceInfo(
                name="Remote Control 1D38",
                manufacturer="Xiaomi",
                model="YLYK01YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V0)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_M", device_id=None): Event(
                device_key=DeviceKey(key="button_M", device_id=None),
                name="Button M",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_legacy_frame_unsupported_device():
    """Test that MiBeacon V0 frames of other devices are still ignored."""
    # LYWSDCGQ product id (0x01AA) with a version 0 frame control
    data_string = bytes.fromhex("5001aa0136381dce38c1a4011003040000")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:CE:1D:38")

    device = XiaomiBluetoothDeviceData()
    assert not device.supported(advertisement)


def test_Xiaomi_YLYK01YL_FANCL():
    """Test Xiaomi parser for YLYK01YL-FANCL (fan remote, product_id 0x068E)."""
    # MiBeacon V3 button object (obj0010), button_type=0 press -> "fan" command.
    data_string = bytes.fromhex("50308e063f7450e94124f8011003000000")
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:E9:50:74")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Fan Remote Control 5074 (YLYK01YL-FANCL)",
        devices={
            None: SensorDeviceInfo(
                name="Fan Remote Control 5074",
                manufacturer="Xiaomi",
                model="YLYK01YL-FANCL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_fan", device_id=None): Event(
                device_key=DeviceKey(key="button_fan", device_id=None),
                name="Button Fan",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_YLYK01YL_VENFAN():
    """Test Xiaomi parser for YLYK01YL-VENFAN (product_id 0x04E6)."""
    # MiBeacon V3 button object (obj0010), button_type=0 press -> "swing" command.
    data_string = bytes.fromhex("5030e6043f7450e94124f8011003000000")
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:E9:50:74")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Ventilator Fan Remote Control 5074 (YLYK01YL-VENFAN)",
        devices={
            None: SensorDeviceInfo(
                name="Ventilator Fan Remote Control 5074",
                manufacturer="Xiaomi",
                model="YLYK01YL-VENFAN",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_swing", device_id=None): Event(
                device_key=DeviceKey(key="button_swing", device_id=None),
                name="Button Swing",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_YLYB01YL_BHFRC():
    """Test Xiaomi parser for YLYB01YL-BHFRC (product_id 0x03BF)."""
    # MiBeacon V3 button object (obj0010), button_type=0 press -> "stop" command.
    data_string = bytes.fromhex("5030bf033f7450e94124f8011003000000")
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:E9:50:74")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Bathroom Heater Remote 5074 (YLYB01YL-BHFRC)",
        devices={
            None: SensorDeviceInfo(
                name="Bathroom Heater Remote 5074",
                manufacturer="Xiaomi",
                model="YLYB01YL-BHFRC",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_stop", device_id=None): Event(
                device_key=DeviceKey(key="button_stop", device_id=None),
                name="Button Stop",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_YLKG07YL_press():
    """Test Xiaomi parser for YLKG07YL, YLKG08YL while pressing dimmer (no rotation)."""
    bindkey = "b853075158487ca39a5b5ea9"
    data_string = b"X0\xb6\x03\xd2\x8b\x98\xc5A$\xf8\xc3I\x14vu~\x00\x00\x00\x99"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:C5:98:8B")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Dimmer Switch 988B (YLKG07YL/YLKG08YL)",
        devices={
            None: SensorDeviceInfo(
                name="Dimmer Switch 988B",
                manufacturer="Xiaomi",
                model="YLKG07YL/YLKG08YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_DIMMER: Event(
                device_key=KEY_EVENT_DIMMER,
                name="Dimmer",
                event_type="press",
                event_properties={"number_of_presses": 1},
            ),
        },
    )


def test_Xiaomi_YLKG07YL_rotate():
    """Test Xiaomi parser for YLKG07YL, YLKG08YL while rotating dimmer."""
    data_string = b"X0\xb6\x036\x8b\x98\xc5A$\xf8\x8b\xb8\xf2f" b"\x13Q\x00\x00\x00\xd6"
    advertisement = bytes_to_service_info(data_string, address="F8:24:41:C5:98:8B")
    bindkey = "b853075158487ca39a5b5ea9"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Dimmer Switch 988B (YLKG07YL/YLKG08YL)",
        devices={
            None: SensorDeviceInfo(
                name="Dimmer Switch 988B",
                manufacturer="Xiaomi",
                model="YLKG07YL/YLKG08YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V3 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_DIMMER: Event(
                device_key=KEY_EVENT_DIMMER,
                name="Dimmer",
                event_type="rotate_left",
                event_properties={"steps": 1},
            ),
        },
    )


def test_Xiaomi_K9B():
    """Test Xiaomi parser for K9B 1/2/3-button switches (obj1001)."""
    # Unencrypted MiBeacon V4, obj1001 button. The K9B branches map the raw
    # press_type to press/double_press/long_press and fan the event out to the
    # left/middle/right buttons the pressed button_type touches.
    signal = {
        KEY_SIGNAL_STRENGTH: SensorDescription(
            device_key=KEY_SIGNAL_STRENGTH,
            device_class=DeviceClass.SIGNAL_STRENGTH,
            native_unit_of_measurement="dBm",
        ),
    }
    signal_val = {
        KEY_SIGNAL_STRENGTH: SensorValue(
            name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
        ),
    }
    key_button_middle = DeviceKey(key="button_middle", device_id=None)
    key_button_right = DeviceKey(key="button_right", device_id=None)

    # K9B-1BTN (0x1568): single button, press.
    data_string = b"P@h\x15\x01\x01h\x158\xc1\xa4\x01\x10\x03\x00\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:15:68:01")
    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (single button) 6801 (K9B-1BTN)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (single button) 6801",
                manufacturer="Xiaomi",
                model="K9B-1BTN",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions=signal,
        entity_values=signal_val,
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )

    # K9B-2BTN (0x1569): button_type 2 presses both left and right.
    data_string = b"P@i\x15\x01\x01i\x158\xc1\xa4\x01\x10\x03\x02\x00\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:15:69:01")
    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (double button) 6901 (K9B-2BTN)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (double button) 6901",
                manufacturer="Xiaomi",
                model="K9B-2BTN",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions=signal,
        entity_values=signal_val,
        events={
            KEY_EVENT_BUTTON_LEFT: Event(
                device_key=KEY_EVENT_BUTTON_LEFT,
                name="Button Left",
                event_type="press",
                event_properties=None,
            ),
            key_button_right: Event(
                device_key=key_button_right,
                name="Button Right",
                event_type="press",
                event_properties=None,
            ),
        },
    )

    # K9B-3BTN (0x0DFD): button_type 6 presses all three; press_type 1 = long_press.
    data_string = b"P@\xfd\r\x01\x01\xfd\r8\xc1\xa4\x01\x10\x03\x06\x00\x01"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:0D:FD:01")
    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (triple button) FD01 (K9B-3BTN)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (triple button) FD01",
                manufacturer="Xiaomi",
                model="K9B-3BTN",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions=signal,
        entity_values=signal_val,
        events={
            KEY_EVENT_BUTTON_LEFT: Event(
                device_key=KEY_EVENT_BUTTON_LEFT,
                name="Button Left",
                event_type="long_press",
                event_properties=None,
            ),
            key_button_middle: Event(
                device_key=key_button_middle,
                name="Button Middle",
                event_type="long_press",
                event_properties=None,
            ),
            key_button_right: Event(
                device_key=key_button_right,
                name="Button Right",
                event_type="long_press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_HS1BB_MI_obj4803():
    """Test Xiaomi parser for Linptech HS1BB(MI) battery (4803)."""
    data_string = b"XY\xeb*\x9e\xe9\x8e\x058\xc1\xa4\xd0z\xd3\xe38\x00\x003c]\x10"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:05:8E:E9")
    bindkey = "7475a4a77584401780ffc3ee62dd353c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8EE9 (HS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8EE9",
                manufacturer="Xiaomi",
                model="HS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_BATTERY: SensorValue(
                name="Battery", device_key=KEY_BATTERY, native_value=100
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_HS1BB_MI_obj4818():
    """Test Xiaomi parser for Linptech HS1BB(MI) no motion time (4818)."""
    data_string = b"XY\xeb*\xc1\xe9\x8e\x058\xc1\xa4\x07YS\x0f\x8d8\x00\x00\xb7zp\xf8"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:05:8E:E9")
    bindkey = "7475a4a77584401780ffc3ee62dd353c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8EE9 (HS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8EE9",
                manufacturer="Xiaomi",
                model="HS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=False
            ),
        },
    )


def test_Xiaomi_MS1BB_MI_obj4a08():
    """Test Xiaomi parser for Linptech HS1BB(MI) motion + illuminance (4a08)."""
    data_string = b"HY\xeb*\xc2\xfc\xe0,\xa0\xb4:\xf28\x00\x00\xa2\xd9\xf0_"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:05:8E:E9")
    bindkey = "7475a4a77584401780ffc3ee62dd353c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8EE9 (HS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8EE9",
                manufacturer="Xiaomi",
                model="HS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=228
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=True
            ),
        },
    )


def test_Xiaomi_MS1BB_MI_obj4804():
    """Test Xiaomi parser for Linptech MS1BB(MI) with obj4804."""
    data_string = b"XY\x89\x18\x9ag\xe5f8\xc1\xa4\x9d\xd9z\xf3&\x00\x00\xc8\xa6\x0b\xd5"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:66:E5:67")
    bindkey = "0fdcc30fe9289254876b5ef7c11ef1f0"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door/Window Sensor E567 (MS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Door/Window Sensor E567",
                manufacturer="Xiaomi",
                model="MS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OPENING: BinarySensorDescription(
                device_key=KEY_BINARY_OPENING,
                device_class=BinarySensorDeviceClass.OPENING,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OPENING: BinarySensorValue(
                device_key=KEY_BINARY_OPENING, name="Opening", native_value=True
            ),
        },
    )


def test_Xiaomi_MS1BB_MI_obj4a12():
    """Test Xiaomi parser for Linptech MS1BB(MI) with obj4a12."""
    data_string = b"XY\x89\x18ug\xe5f8\xc1\xa4i\xdd\xf3\xa1&\x00\x00\xa2J\x1bE"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:66:E5:67")
    bindkey = "0fdcc30fe9289254876b5ef7c11ef1f0"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door/Window Sensor E567 (MS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Door/Window Sensor E567",
                manufacturer="Xiaomi",
                model="MS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OPENING: BinarySensorDescription(
                device_key=KEY_BINARY_OPENING,
                device_class=BinarySensorDeviceClass.OPENING,
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            ),
            KEY_BINARY_DEVICE_FORCIBLY_REMOVED: BinarySensorDescription(
                device_key=KEY_BINARY_DEVICE_FORCIBLY_REMOVED,
                device_class=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OPENING: BinarySensorValue(
                device_key=KEY_BINARY_OPENING, name="Opening", native_value=False
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorValue(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                name="Door left open",
                native_value=False,
            ),
            KEY_BINARY_DEVICE_FORCIBLY_REMOVED: BinarySensorValue(
                device_key=KEY_BINARY_DEVICE_FORCIBLY_REMOVED,
                name="Device forcibly removed",
                native_value=False,
            ),
        },
    )


def test_Xiaomi_MS1BB_MI_obj4a1a():
    """Test Xiaomi parser for Linptech MS1BB(MI) with obj4a1a."""
    data_string = b"PY\x89\x18\x01g\xe5f8\xc1\xa4\x1a\x4a\x01\x01"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:66:E5:67")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.update(advertisement) == SensorUpdate(
        title="Door/Window Sensor E567 (MS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Door/Window Sensor E567",
                manufacturer="Xiaomi",
                model="MS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OPENING: BinarySensorDescription(
                device_key=KEY_BINARY_OPENING,
                device_class=BinarySensorDeviceClass.OPENING,
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OPENING: BinarySensorValue(
                device_key=KEY_BINARY_OPENING, name="Opening", native_value=True
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorValue(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                name="Door left open",
                native_value=True,
            ),
        },
    )


def test_Xiaomi_MS1BB_MI_obj4a13():
    """Test Xiaomi parser for Linptech MS1BB(MI) with obj4a13."""
    data_string = b"XY\x89\x18\x91g\xe5f8\xc1\xa4\xd6\x12\rm&\x00\x00o\xbc\x0c\xb4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:66:E5:67")
    bindkey = "0fdcc30fe9289254876b5ef7c11ef1f0"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door/Window Sensor E567 (MS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Door/Window Sensor E567",
                manufacturer="Xiaomi",
                model="MS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_RS1BB_MI_obj4806():
    """Test Xiaomi parser for Linptech RS1BB(MI) with obj4806."""
    data_string = b"XY\x0f?JgL\xb98\xc1\xa4\xd6\xe5{\x83\x04\x00\x00\xd0\x1e\x0bK"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:B9:4C:67")
    bindkey = "33ede53321bc73c790a8daae4581f3d5"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Flood and Rain Sensor 4C67 (RS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Flood and Rain Sensor 4C67",
                manufacturer="Xiaomi",
                model="RS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_MOISTURE: BinarySensorDescription(
                device_key=KEY_MOISTURE,
                device_class=BinarySensorDeviceClass.MOISTURE,
            ),
        },
        binary_entity_values={
            KEY_MOISTURE: BinarySensorValue(
                name="Moisture", device_key=KEY_MOISTURE, native_value=False
            ),
        },
    )


@pytest.mark.parametrize(
    ("object_type", "object_value", "entity_key", "expected_state"),
    [
        (0x4806, 1, KEY_BOTTOM_SUBMERSION, True),
        (0x4806, 0, KEY_BOTTOM_SUBMERSION, False),
    ],
)
def test_zhiee_flood_sj01_water_state(
    object_type: int,
    object_value: int,
    entity_key: DeviceKey,
    expected_state: bool,
) -> None:
    """Test both persistent states and transition events from SJWS02LM."""
    objects = object_type.to_bytes(2, "little") + bytes([1, object_value])
    advertisement = sjws02lm_encrypted_service_info(
        objects, counter=object_value + 1, product_id=0x7712
    )
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")

    device = XiaomiBluetoothDeviceData(bindkey=bindkey)
    assert device.supported(advertisement)
    assert device.bindkey_verified
    update = device.update(advertisement)

    assert device.sleepy_device
    assert update.devices[None].model == "zhiee.flood.sj01"
    assert (
        update.binary_entity_descriptions[entity_key].device_class
        == BinarySensorDeviceClass.MOISTURE
    )
    assert update.binary_entity_values[entity_key].native_value is expected_state


@pytest.mark.parametrize(
    ("object_type", "object_value", "entity_key", "expected_state"),
    [
        (0x4806, 1, KEY_BOTTOM_SUBMERSION, True),
        (0x4806, 0, KEY_BOTTOM_SUBMERSION, False),
        (0x487B, 1, KEY_TOP_SPLASH, True),
        (0x487B, 0, KEY_TOP_SPLASH, False),
        (0x4A68, 0, KEY_BOTTOM_SUBMERSION, True),
        (0x4A68, 1, KEY_BOTTOM_SUBMERSION, False),
        (0x4A68, 2, KEY_TOP_SPLASH, True),
        (0x4A68, 3, KEY_TOP_SPLASH, False),
    ],
)
def test_Xiaomi_SJWS02LM_water_state(
    object_type: int,
    object_value: int,
    entity_key: DeviceKey,
    expected_state: bool,
) -> None:
    """Test both persistent states and transition events from SJWS02LM."""
    objects = object_type.to_bytes(2, "little") + bytes([1, object_value])
    advertisement = sjws02lm_encrypted_service_info(objects, counter=object_value + 1)
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")

    device = XiaomiBluetoothDeviceData(bindkey=bindkey)
    assert device.supported(advertisement)
    assert device.bindkey_verified
    update = device.update(advertisement)

    assert device.sleepy_device
    assert update.devices[None].model == "SJWS02LM"
    assert (
        update.binary_entity_descriptions[entity_key].device_class
        == BinarySensorDeviceClass.MOISTURE
    )
    assert update.binary_entity_values[entity_key].native_value is expected_state


def test_Xiaomi_SJWS02LM_battery_percentage() -> None:
    """Test that object 0x4C03 is the direct battery percentage."""
    objects = (0x4C03).to_bytes(2, "little") + bytes([1, 50])
    advertisement = sjws02lm_encrypted_service_info(objects, counter=9)
    bindkey = bytes.fromhex("00112233445566778899aabbccddeeff")

    device = XiaomiBluetoothDeviceData(bindkey=bindkey)
    assert device.supported(advertisement)
    update = device.update(advertisement)

    assert update.entity_values[KEY_BATTERY].native_value == 50


@pytest.mark.parametrize(
    ("parser", "payload", "device_type"),
    [
        (obj4806, b"", "SJWS02LM"),
        (obj487b, b"", "SJWS02LM"),
        (obj487b, b"\x01", "OTHER_MODEL"),
        (obj4a68, b"", "SJWS02LM"),
        (obj4a68, b"\x00", "OTHER_MODEL"),
        (obj4a68, b"\x04", "SJWS02LM"),
    ],
)
def test_Xiaomi_SJWS02LM_ignores_invalid_or_unrelated_objects(
    parser: Callable[[bytes, XiaomiBluetoothDeviceData, str], dict[str, Any]],
    payload: bytes,
    device_type: str,
) -> None:
    """Do not create states from malformed data or another Xiaomi model."""
    device = Mock()
    assert parser(payload, device, device_type) == {}
    device.update_predefined_binary_sensor.assert_not_called()


def test_Xiaomi_XMWXKG01YL():
    """Test Xiaomi parser for XMWXKG01YL Switch (double button)."""
    data_string = b"XYI\x19Os\x12\x87\x83\xed\xdc\x0b48\n\x02\x00\x00\x8dI\xae("
    advertisement = bytes_to_service_info(data_string, address="DC:ED:83:87:12:73")
    bindkey = "b93eb3787eabda352edd94b667f5d5a9"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (double button) 1273 (XMWXKG01YL)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (double button) 1273",
                manufacturer="Xiaomi",
                model="XMWXKG01YL",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_right", device_id=None): Event(
                device_key=DeviceKey(key="button_right", device_id=None),
                name="Button Right",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_XMZNMS08LM_door():
    """Test Xiaomi parser for XMZNMS08LM."""
    bindkey = "2c3795afa33019a8afdc17ba99e6f217"
    data_string = b"HU9\x0e3\x9cq\xc0$\x1f\xff\xee\x80S\x00\x00\x02\xb4\xc59"
    advertisement = bytes_to_service_info(data_string, address="EE:89:73:44:BE:98")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock BE98 (XMZNMS08LM)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock BE98",
                manufacturer="Xiaomi",
                model="XMZNMS08LM",
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
                hw_version=None,
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_DOOR: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR,
                device_class=BinarySensorDeviceClass.DOOR,
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorDescription(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            ),
            KEY_BINARY_PRY_THE_DOOR: BinarySensorDescription(
                device_key=KEY_BINARY_PRY_THE_DOOR,
                device_class=ExtendedBinarySensorDeviceClass.PRY_THE_DOOR,
            ),
        },
        binary_entity_values={
            KEY_BINARY_DOOR: BinarySensorValue(
                device_key=KEY_BINARY_DOOR, name="Door", native_value=False
            ),
            KEY_BINARY_DOOR_LEFT_OPEN: BinarySensorValue(
                device_key=KEY_BINARY_DOOR_LEFT_OPEN,
                name="Door left open",
                native_value=False,
            ),
            KEY_BINARY_PRY_THE_DOOR: BinarySensorValue(
                device_key=KEY_BINARY_PRY_THE_DOOR,
                name="Pry the door",
                native_value=False,
            ),
        },
    )


def test_Xiaomi_XMZNMS08LM_lock():
    """Test Xiaomi parser for XMZNMS08LM."""
    bindkey = "2c3795afa33019a8afdc17ba99e6f217"
    data_string = (
        b"\x48\x55\x39\x0e\x2f\xdf\x9d\x3f\xdd\x9a\x66\x37"
        b"\x13\x15\x29\xf8\x7b\x53\x00\x00\xbc\xc3\x40\x21"
    )
    advertisement = bytes_to_service_info(data_string, address="EE:89:73:44:BE:98")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock BE98 (XMZNMS08LM)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock BE98",
                manufacturer="Xiaomi",
                model="XMZNMS08LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_LOCK_METHOD: SensorDescription(
                device_key=KEY_LOCK_METHOD,
                device_class=ExtendedSensorDeviceClass.LOCK_METHOD,
            ),
            KEY_KEY_ID: SensorDescription(
                device_key=KEY_KEY_ID,
                device_class=ExtendedSensorDeviceClass.KEY_ID,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_LOCK_METHOD: SensorValue(
                name="Lock method", device_key=KEY_LOCK_METHOD, native_value="manual"
            ),
            KEY_KEY_ID: SensorValue(
                name="Key id", device_key=KEY_KEY_ID, native_value="administrator"
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_LOCK: BinarySensorDescription(
                device_key=KEY_BINARY_LOCK,
                device_class=BinarySensorDeviceClass.LOCK,
            ),
        },
        binary_entity_values={
            KEY_BINARY_LOCK: BinarySensorValue(
                device_key=KEY_BINARY_LOCK, name="Lock", native_value=True
            ),
        },
        events={
            DeviceKey(key="lock", device_id=None): Event(
                device_key=DeviceKey(key="lock", device_id=None),
                name="Lock",
                event_type="unlock_inside_the_door",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_HS1BB_battery():
    """Test Xiaomi parser for HS1BB battery."""
    data_string = b"XY\xeb*\x9e\xe9\x8e\x058\xc1\xa4\xd0z\xd3\xe38\x00\x003c]\x10"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:05:8E:E9")
    bindkey = "7475a4a77584401780ffc3ee62dd353c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8EE9 (HS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8EE9",
                manufacturer="Xiaomi",
                model="HS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement="%",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_BATTERY: SensorValue(
                name="Battery", device_key=KEY_BATTERY, native_value=100
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_HS1BB_no_motion():
    """Test Xiaomi parser for HS1BB."""
    data_string = b"XY\xeb*\xc1\xe9\x8e\x058\xc1\xa4\x07YS\x0f\x8d8\x00\x00\xb7zp\xf8"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:05:8E:E9")
    bindkey = "7475a4a77584401780ffc3ee62dd353c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8EE9 (HS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8EE9",
                manufacturer="Xiaomi",
                model="HS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=False
            ),
        },
    )


def test_Xiaomi_HS1BB_illuminanca_and_motion():
    """Test Xiaomi parser for HS1BB illuminance and motion."""
    data_string = b"HY\xeb*\xc2\xfc\xe0,\xa0\xb4:\xf28\x00\x00\xa2\xd9\xf0_"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:05:8E:E9")
    bindkey = "7475a4a77584401780ffc3ee62dd353c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8EE9 (HS1BB(MI))",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8EE9",
                manufacturer="Xiaomi",
                model="HS1BB(MI)",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement="lx",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=228
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=True
            ),
        },
    )


def test_Xiaomi_DSL_C08():
    """Test Xiaomi parser for DSL-C08 (lift handle outside -> obj0008)."""
    # Unencrypted MiBeacon V4: product_id 0x0380, obj0008 = 0x00.
    # DSL-C08 takes the device-specific branch: armed sensor, lock binary
    # sensor, a lock_outside_the_door event and a "manual" lock-method sensor.
    KEY_BINARY_ARMED = DeviceKey(
        key=ExtendedBinarySensorDeviceClass.ARMED, device_id=None
    )
    KEY_EVENT_LOCK = DeviceKey(key="lock", device_id=None)
    data_string = b"P@\x80\x03\x01\x80\x03\n8\xc1\xa4\x08\x00\x01\x00"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:0A:03:80")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert not device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Door Lock 0380 (DSL-C08)",
        devices={
            None: SensorDeviceInfo(
                name="Door Lock 0380",
                manufacturer="Xiaomi",
                model="DSL-C08",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V4)",
            )
        },
        entity_descriptions={
            KEY_LOCK_METHOD: SensorDescription(
                device_key=KEY_LOCK_METHOD,
                device_class=ExtendedSensorDeviceClass.LOCK_METHOD,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_LOCK_METHOD: SensorValue(
                name="Lock method",
                device_key=KEY_LOCK_METHOD,
                native_value="manual",
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_ARMED: BinarySensorDescription(
                device_key=KEY_BINARY_ARMED,
                device_class=ExtendedBinarySensorDeviceClass.ARMED,
            ),
            KEY_BINARY_LOCK: BinarySensorDescription(
                device_key=KEY_BINARY_LOCK,
                device_class=BinarySensorDeviceClass.LOCK,
            ),
        },
        binary_entity_values={
            KEY_BINARY_ARMED: BinarySensorValue(
                device_key=KEY_BINARY_ARMED, name="Armed", native_value=True
            ),
            KEY_BINARY_LOCK: BinarySensorValue(
                device_key=KEY_BINARY_LOCK, name="Lock", native_value=True
            ),
        },
        events={
            KEY_EVENT_LOCK: Event(
                device_key=KEY_EVENT_LOCK,
                name="Lock",
                event_type="lock_outside_the_door",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_RTCGQ02LM_light_and_motion():
    """Test Xiaomi parser for RTCGQ02LM."""
    data_string = b"XY\x8d\n\x8cw\x8e <\xc2\x18Z'6(\xec2\x06\x00\x00\xc4&@\x15"
    advertisement = bytes_to_service_info(data_string, address="18:C2:3C:20:8E:77")
    bindkey = "4960bb9f8711b4ffd7df1756d11427ae"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8E77 (RTCGQ02LM)",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8E77",
                manufacturer="Xiaomi",
                model="RTCGQ02LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
            KEY_BINARY_LIGHT: BinarySensorDescription(
                device_key=KEY_BINARY_LIGHT,
                device_class=BinarySensorDeviceClass.LIGHT,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=True
            ),
            KEY_BINARY_LIGHT: BinarySensorValue(
                device_key=KEY_BINARY_LIGHT, name="Light", native_value=True
            ),
        },
    )


def test_Xiaomi_RTCGQ02LM_timeout_motion():
    """Test Xiaomi parser for RTCGQ02LM."""
    data_string = b"HY\x8d\n\x92ySu\x0f\xed\x0f\x99\x06\x00\x00\\\xad,)"
    advertisement = bytes_to_service_info(data_string, address="18:C2:3C:20:8E:77")
    bindkey = "4960bb9f8711b4ffd7df1756d11427ae"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor 8E77 (RTCGQ02LM)",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor 8E77",
                manufacturer="Xiaomi",
                model="RTCGQ02LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=False
            ),
        },
    )


def test_Xiaomi_XMPIRO2SXS():
    """Test Xiaomi parser for Xiaomi Human Body Sensor 2S XMPIRO2SXS."""
    data_string = b"HY15\x0bdy\x91\x173\x1e\xf4\x02\x00\x00\xc5\xd2\xf6\xac"
    advertisement = bytes_to_service_info(data_string, address="DC:8E:95:2D:EA:43")
    bindkey = "685d647dc5e7bc9bcfcf5a1357bd2114"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Motion Sensor EA43 (XMPIRO2SXS)",
        devices={
            None: SensorDeviceInfo(
                name="Motion Sensor EA43",
                manufacturer="Xiaomi",
                model="XMPIRO2SXS",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=51
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_MOTION: BinarySensorDescription(
                device_key=KEY_BINARY_MOTION,
                device_class=BinarySensorDeviceClass.MOTION,
            ),
        },
        binary_entity_values={
            KEY_BINARY_MOTION: BinarySensorValue(
                device_key=KEY_BINARY_MOTION, name="Motion", native_value=True
            ),
        },
    )


def test_Xiaomi_XMOSB01XS_ILLUMINANCE():
    """Test Xiaomi parser for Xiaomi Occupancy(Human Presence) Sensor XMOSB01XS."""
    data_string = (
        b"\x48\x59\x83\x46\x0d\xdc\x21\x3c\xe9\x81\xda\x7a\xe2\x02\x00\x44\x41\xf8\x8c"
    )
    advertisement = bytes_to_service_info(data_string, address="0C:43:14:A1:41:1E")
    bindkey = "0a4552cb19a639b72b8ed09bde6d5bfa"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Occupancy Sensor 411E (XMOSB01XS)",
        devices={
            None: SensorDeviceInfo(
                name="Occupancy Sensor 411E",
                manufacturer="Xiaomi",
                model="XMOSB01XS",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=38
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
    )


def test_Xiaomi_XMOSB01XS_OCCUPANCY():
    """Test Xiaomi parser for Xiaomi Occupancy(Human Presence) Sensor XMOSB01XS."""
    data_string = (
        b"\x58\x59\x83\x46\x1f\xbd\xb1\xc4\x67\x48\xd4"
        b"\x9d\x1e\xfd\x8c\x04\x00\x00\xe5\x7e\x87\x3a"
    )
    advertisement = bytes_to_service_info(data_string, address="D4:48:67:C4:B1:BD")
    bindkey = "920ce119b34410d38251ccea54c0f915"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Occupancy Sensor B1BD (XMOSB01XS)",
        devices={
            None: SensorDeviceInfo(
                name="Occupancy Sensor B1BD",
                manufacturer="Xiaomi",
                model="XMOSB01XS",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY, name="Occupancy", native_value=False
            ),
        },
    )


def test_Xiaomi_PTX_press():
    """Test Xiaomi parser for Xiaomi PTX YK1 QMIMB."""
    bindkey = "a74510b40386d35ae6227a7451efc76e"
    data_string = b"XY\xbb8\x04\xad\xb9\xa58\xc1\xa4\xdc\x10\xb5\x04\x00\x00,\x12/\xb6"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A5:B9:AD")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Wireless Switch B9AD (PTX_YK1_QMIMB)",
        devices={
            None: SensorDeviceInfo(
                name="Wireless Switch B9AD",
                manufacturer="Xiaomi",
                model="PTX_YK1_QMIMB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_XMWXKG01LM_press():
    """Test Xiaomi parser for Xiaomi XMWXKG01LM ."""
    bindkey = "7202a2d4201bbf82ea5bb3705657c32a"
    data_string = b"XY\x87#5\x057$<\xc2\x18\xd6w\x94\x02\x00\x00\xcb-\xe3\t"
    advertisement = bytes_to_service_info(data_string, address="18:C2:3C:24:37:05")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Button 3705 (XMWXKG01LM)",
        devices={
            None: SensorDeviceInfo(
                name="Button 3705",
                manufacturer="Xiaomi",
                model="XMWXKG01LM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_Scale_S200_MJTZC02YM():
    """Test Xiaomi parser for Xiaomi Smart Scale S200 MJTZC02YM."""
    data_string = (
        b"HY\x04L\x01\x9a\x80\xa2u\x93\x90\x10\xf0\xab\xc4\xfa\xdc\x06\x00\x00=)\xc0D"
    )
    advertisement = bytes_to_service_info(data_string, address="D0:7B:6F:27:D7:29")
    bindkey = "653b1b10e1cb35e4ac5e60fa45f3bf29"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    #    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Scale S200 D729 (MJTZC02YM)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Scale S200 D729",
                manufacturer="Xiaomi",
                model="MJTZC02YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_MASS: SensorValue(
                name="Mass",
                device_key=KEY_MASS,
                native_value=62.25,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=True
            ),
        },
    )

    # Idle advertisement (no object) sent after the measurement resets stabilized
    idle = bytes_to_service_info(
        b"\x10Y\x04L\x01\x29\xd7\x27\x6f\x7b\xd0", address="D0:7B:6F:27:D7:29"
    )
    update = device.update(idle)
    assert update.binary_entity_values[KEY_STABILIZED].native_value is False


def test_Xiaomi_Scale_S200_MJTZC02YM_ms112():
    """Test Xiaomi parser for Xiaomi Smart Scale S200 MJTZC02YM (ms112, 0x4D36)."""
    data_string = bytes.fromhex("4859364d7c3c4c1c3d12a3618cd4bc739c310000c1e68875")
    advertisement = bytes_to_service_info(data_string, address="D0:7B:6F:39:1F:BC")
    bindkey = "20de8dcdeec1f7f748cd481e196cfb9f"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Scale S200 1FBC (MJTZC02YM)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Scale S200 1FBC",
                manufacturer="Xiaomi",
                model="MJTZC02YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_MASS: SensorValue(
                name="Mass",
                device_key=KEY_MASS,
                native_value=103.4,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=True
            ),
        },
    )

    # Idle advertisement (no object) sent after the measurement resets stabilized
    idle = bytes_to_service_info(
        bytes.fromhex("105b364d7cbc1f396f7bd0"), address="D0:7B:6F:39:1F:BC"
    )
    update = device.update(idle)
    assert update.binary_entity_values[KEY_STABILIZED].native_value is False


def test_Xiaomi_Scale_S400_MJTZC01YM():
    """Test Xiaomi parser for Xiaomi Body Composition Scale S400 MJTZC01YM."""
    data_string = b'HY\xd5;\n\xbc\x07\x8f\xf24\x8c\x84A8\xe90"\x00\x00\x00\x9eS\x85\x99'
    advertisement = bytes_to_service_info(data_string, address="8C:D0:B2:F6:BE:EF")
    bindkey = "0728974d657a4b60964c1b1677f35f7c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale BEEF (MJTZC01YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale BEEF",
                manufacturer="Xiaomi",
                model="MJTZC01YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_IMPEDANCE_LOW: SensorDescription(
                device_key=KEY_IMPEDANCE_LOW,
                device_class=ExtendedSensorDeviceClass.IMPEDANCE_LOW,
                native_unit_of_measurement=Units.OHM,
            ),
            KEY_HEART_RATE: SensorDescription(
                device_key=KEY_HEART_RATE,
                device_class=ExtendedSensorDeviceClass.HEART_RATE,
                native_unit_of_measurement="bpm",
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_MASS: SensorValue(
                name="Mass",
                device_key=KEY_MASS,
                native_value=69.9,
            ),
            KEY_IMPEDANCE_LOW: SensorValue(
                name="Impedance Low",
                device_key=KEY_IMPEDANCE_LOW,
                native_value=543.2,
            ),
            KEY_HEART_RATE: SensorValue(
                name="Heart Rate",
                device_key=KEY_HEART_RATE,
                native_value=92,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized",
                device_key=KEY_STABILIZED,
                native_value=False,
            ),
        },
    )


def test_Xiaomi_Scale_S400_MJTZC01YM_packet_2():
    """Test Xiaomi parser for Xiaomi Body Composition Scale S400 MJTZC01YM
    (second packet with only high frequency impedance).
    """
    data_string = b"HY\xd5;\x0b\xd6\xef\x0b%\xdbrx^~/F\xd6\x00\x00\x00\xd8d-\xf6"
    advertisement = bytes_to_service_info(data_string, address="8C:D0:B2:F6:BE:EF")
    bindkey = "0728974d657a4b60964c1b1677f35f7c"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale BEEF (MJTZC01YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale BEEF",
                manufacturer="Xiaomi",
                model="MJTZC01YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_IMPEDANCE_HIGH: SensorDescription(
                device_key=KEY_IMPEDANCE_HIGH,
                device_class=ExtendedSensorDeviceClass.IMPEDANCE_HIGH,
                native_unit_of_measurement=Units.OHM,
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_IMPEDANCE_HIGH: SensorValue(
                name="Impedance High",
                device_key=KEY_IMPEDANCE_HIGH,
                native_value=497.6,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized",
                device_key=KEY_STABILIZED,
                native_value=True,
            ),
        },
    )


def test_Xiaomi_Scale_S400_Pro_MJTZC03YM_packet_2():
    """Test Xiaomi parser for S400 Pro MJTZC03YM (second packet with only
    high frequency impedance). The Pro sets all mass bits (0x7FF) instead of 0.
    """
    data_string = b"HY\x05K\x12\xa3\xbcm\xb8)\x94\xe1\r\xd1b\xd04\x00\x00\x00^U\xf7\xe5"
    advertisement = bytes_to_service_info(data_string, address="D0:7B:6F:F6:BE:EF")
    bindkey = "5b3c8a1e9d2f47c6b0a4e8d1c7f29a63"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale BEEF (MJTZC03YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale BEEF",
                manufacturer="Xiaomi",
                model="MJTZC03YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_IMPEDANCE_HIGH: SensorDescription(
                device_key=KEY_IMPEDANCE_HIGH,
                device_class=ExtendedSensorDeviceClass.IMPEDANCE_HIGH,
                native_unit_of_measurement=Units.OHM,
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_IMPEDANCE_HIGH: SensorValue(
                name="Impedance High",
                device_key=KEY_IMPEDANCE_HIGH,
                native_value=498.0,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized",
                device_key=KEY_STABILIZED,
                native_value=True,
            ),
        },
    )


def test_Xiaomi_XMWS01XS_press():
    """Test Xiaomi parser for XMWS01XS Switch (double button)."""
    data_string = b"XYhYR\x11n _\xb9\x080&T\x8d\x02\x00\x00\xce1\xcf\xc3"
    advertisement = bytes_to_service_info(data_string, address="08:B9:5F:20:6E:11")
    bindkey = "59ba8eef0f5351bb09d6896762d5afa5"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (double button) 6E11 (XMWS01XS)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (double button) 6E11",
                manufacturer="Xiaomi",
                model="XMWS01XS",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_left", device_id=None): Event(
                device_key=DeviceKey(key="button_left", device_id=None),
                name="Button Left",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_Scale_S400_MJTZC01YM_socks():
    """Test Xiaomi parser for S400 — measurement with socks (no impedance)."""
    data_string = (
        b"HY\xd5;\x71\x53\x04\x38\xb5\x89\x4b"
        b"\x24\x2c\x20\x99\x08\xda\x00\x00\x00\x47\x9e\xcd\xa3"
    )
    advertisement = bytes_to_service_info(data_string, address="04:AE:47:67:C6:7C")
    bindkey = "02d2900363ef629c736a4549677acbee"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale C67C (MJTZC01YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale C67C",
                manufacturer="Xiaomi",
                model="MJTZC01YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_MASS: SensorValue(name="Mass", device_key=KEY_MASS, native_value=74.7),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID", device_key=KEY_PROFILE_ID, native_value=1
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=True
            ),
        },
    )


def test_Xiaomi_Scale_S400_MJTZC01YM_reset():
    """Test Xiaomi parser for S400 — person stepped off scale."""
    data_string = (
        b"HY\xd5;\x72\x03\x6c\x67\x94\x35\x5a"
        b"\x19\xdb\xc8\x64\xbf\xb3\x00\x00\x00\xe4\x15\x1d\xc8"
    )
    advertisement = bytes_to_service_info(data_string, address="04:AE:47:67:C6:7C")
    bindkey = "02d2900363ef629c736a4549677acbee"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale C67C (MJTZC01YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale C67C",
                manufacturer="Xiaomi",
                model="MJTZC01YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID", device_key=KEY_PROFILE_ID, native_value=1
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized", device_key=KEY_STABILIZED, native_value=False
            ),
        },
    )


def test_Xiaomi_Scale_S400_MJTZC01YM_product_id_4fc2():
    """Test Xiaomi parser for an S400 MJTZC01YM unit with product ID 0x4FC2."""
    data_string = b"\x10Y\xc2O\x04V4\x128\xc1\xa4"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:12:34:56")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.device_id == 0x4FC2
    assert device.device_type == "MJTZC01YM"


def test_Xiaomi_Scale_4_Pro_MJTZC05YM():
    """Test Xiaomi parser for Xiaomi Body Composition Scale 4 Pro MJTZC05YM."""
    data_string = b'HY\x98\x8c\n\x07\x9ds[\x08\xbe\x0c^\x97f\xc1\x8b\x00\x00\x00_"[-'
    advertisement = bytes_to_service_info(data_string, address="24:64:77:AA:BB:CC")
    bindkey = "00112233445566778899aabbccddeeff"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale 4 Pro BBCC (MJTZC05YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale 4 Pro BBCC",
                manufacturer="Xiaomi",
                model="MJTZC05YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_MASS: SensorDescription(
                device_key=KEY_MASS,
                device_class=DeviceClass.MASS,
                native_unit_of_measurement=Units.MASS_KILOGRAMS,
            ),
            KEY_IMPEDANCE_LOW: SensorDescription(
                device_key=KEY_IMPEDANCE_LOW,
                device_class=ExtendedSensorDeviceClass.IMPEDANCE_LOW,
                native_unit_of_measurement=Units.OHM,
            ),
            KEY_HEART_RATE: SensorDescription(
                device_key=KEY_HEART_RATE,
                device_class=ExtendedSensorDeviceClass.HEART_RATE,
                native_unit_of_measurement="bpm",
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_MASS: SensorValue(
                name="Mass",
                device_key=KEY_MASS,
                native_value=70.5,
            ),
            KEY_IMPEDANCE_LOW: SensorValue(
                name="Impedance Low",
                device_key=KEY_IMPEDANCE_LOW,
                native_value=512.3,
            ),
            KEY_HEART_RATE: SensorValue(
                name="Heart Rate",
                device_key=KEY_HEART_RATE,
                native_value=78,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized",
                device_key=KEY_STABILIZED,
                native_value=False,
            ),
        },
    )


def test_Xiaomi_Scale_4_Pro_MJTZC05YM_packet_2():
    """Test Xiaomi parser for Xiaomi Body Composition Scale 4 Pro MJTZC05YM
    (second packet with only high frequency impedance).
    """
    data_string = (
        b'HY\x98\x8c\x0b\x98"o^\x11I\x9a\xf5\xd4\xdf\xfd\r\x00\x00\x00\xa7\xd5d\xc2'
    )
    advertisement = bytes_to_service_info(data_string, address="24:64:77:AA:BB:CC")
    bindkey = "00112233445566778899aabbccddeeff"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Body Composition Scale 4 Pro BBCC (MJTZC05YM)",
        devices={
            None: SensorDeviceInfo(
                name="Body Composition Scale 4 Pro BBCC",
                manufacturer="Xiaomi",
                model="MJTZC05YM",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_IMPEDANCE_HIGH: SensorDescription(
                device_key=KEY_IMPEDANCE_HIGH,
                device_class=ExtendedSensorDeviceClass.IMPEDANCE_HIGH,
                native_unit_of_measurement=Units.OHM,
            ),
            KEY_PROFILE_ID: SensorDescription(
                device_key=KEY_PROFILE_ID,
                device_class=ExtendedSensorDeviceClass.PROFILE_ID,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_IMPEDANCE_HIGH: SensorValue(
                name="Impedance High",
                device_key=KEY_IMPEDANCE_HIGH,
                native_value=450.2,
            ),
            KEY_PROFILE_ID: SensorValue(
                name="Profile ID",
                device_key=KEY_PROFILE_ID,
                native_value=1,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_STABILIZED: BinarySensorDescription(
                device_key=KEY_STABILIZED,
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            ),
        },
        binary_entity_values={
            KEY_STABILIZED: BinarySensorValue(
                name="Stabilized",
                device_key=KEY_STABILIZED,
                native_value=True,
            ),
        },
    )


def test_Xiaomi_XMWS01XS_double_press():
    """Test Xiaomi parser for XMWS01XS Switch (double button)."""
    data_string = b"XYhYQ\x11n _\xb9\x08\xd9\x1b\xd5\x85\x02\x00\x00\x07\xcc\xa8I"
    advertisement = bytes_to_service_info(data_string, address="08:B9:5F:20:6E:11")
    bindkey = "59ba8eef0f5351bb09d6896762d5afa5"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (double button) 6E11 (XMWS01XS)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (double button) 6E11",
                manufacturer="Xiaomi",
                model="XMWS01XS",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_right", device_id=None): Event(
                device_key=DeviceKey(key="button_right", device_id=None),
                name="Button Right",
                event_type="double_press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_XMWS01XS_long_press():
    """Test Xiaomi parser for XMWS01XS Switch (double button)."""
    data_string = b"XYhYS\x11n _\xb9\x08\xf3xQ\x81\x02\x00\x00\xea\xc1\x83\xf4"
    advertisement = bytes_to_service_info(data_string, address="08:B9:5F:20:6E:11")
    bindkey = "59ba8eef0f5351bb09d6896762d5afa5"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (double button) 6E11 (XMWS01XS)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (double button) 6E11",
                manufacturer="Xiaomi",
                model="XMWS01XS",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            DeviceKey(key="button_right", device_id=None): Event(
                device_key=DeviceKey(key="button_right", device_id=None),
                name="Button Right",
                event_type="long_press",
                event_properties=None,
            ),
        },
    )


@pytest.mark.parametrize("product_id", [0x5968, 0x6E57])
@pytest.mark.parametrize(
    ("object_id", "event_type"),
    [(0x4A0C, "press"), (0x4A0D, "double_press"), (0x4A0E, "long_press")],
)
@pytest.mark.parametrize(("button", "side"), [(0, "left"), (1, "right")])
def test_Xiaomi_XMWS01XS_product_variants(
    product_id, object_id, event_type, button, side
):
    """Decode synthetic encrypted MiBeacon V5 gestures for both product IDs."""
    address = "02:00:00:00:00:01"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes(range(16))
    counter = (object_id - 0x4A0C) * 2 + button + 1
    header = struct.pack("<HHB", 0x5958, product_id, counter) + mac[::-1]
    extended_counter = bytes([counter, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    objects = struct.pack("<HBB", object_id, 1, button)
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    advertisement = bytes_to_service_info(payload, address=address)

    device = XiaomiBluetoothDeviceData(bindkey=bindkey)
    assert device.supported(advertisement)
    assert device.device_id == product_id
    assert device.device_type == "XMWS01XS"
    assert device.bindkey_verified
    assert device.encryption_scheme == EncryptionScheme.MIBEACON_4_5

    update = device.update(advertisement)
    assert update.devices[None].model == "XMWS01XS"
    assert update.devices[None].manufacturer == "Xiaomi"
    assert update.devices[None].name == "Switch (double button) 0001"
    event_key = DeviceKey(key=f"button_{side}", device_id=None)
    assert update.events == {
        event_key: Event(
            device_key=event_key,
            name=f"Button {side.title()}",
            event_type=event_type,
            event_properties=None,
        ),
    }


def test_can_create():
    XiaomiBluetoothDeviceData()


def test_Xiaomi_ES3_illuminance():
    """Test Xiaomi parser for Linptech ES3 illuminance."""
    data_string = b"HY\xfbP\xd9\x86\xd2~\x8fS\x13\xe9\x00\x00\x000\xadm\xa8"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:C7:C3:76")
    bindkey = "b26295a7a08fbac306c8706ade7f0fe4"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor C376 (ES3)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor C376",
                manufacturer="Linptech",
                model="ES3",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=173
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
    )


def test_Xiaomi_ES3_occupancy_on():
    """Test Xiaomi parser for Linptech ES3 occupancy detected."""
    data_string = b"XY\xfbP\xdav\xc3\xc78\xc1\xa4\xaa\xbcL\x16\x00\x00\x00\xc6\x0c\x16F"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:C7:C3:76")
    bindkey = "b26295a7a08fbac306c8706ade7f0fe4"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor C376 (ES3)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor C376",
                manufacturer="Linptech",
                model="ES3",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY, name="Occupancy", native_value=True
            ),
        },
    )


def test_Xiaomi_ES3_occupancy_off():
    """Test Xiaomi parser for Linptech ES3 occupancy cleared."""
    data_string = b"XY\xfbP2\x8a\x88\xa48\xc1\xa4E\x8a\x85\xb7\x96\x00\x00H\xfe\x13\xba"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A4:88:8A")
    bindkey = "fb352ea2139ab095877a9e2ae600c912"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 888A (ES3)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 888A",
                manufacturer="Linptech",
                model="ES3",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY, name="Occupancy", native_value=False
            ),
        },
    )


def test_Xiaomi_ES3_occupancy_close_range():
    """Test Xiaomi parser for Linptech ES3 Occupancy close range."""
    data_string = bytes.fromhex("5859fb50358a88a438c1a4a81736ed09000002f39e1b")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A4:88:8A")
    bindkey = "fb352ea2139ab095877a9e2ae600c912"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 888A (ES3)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 888A",
                manufacturer="Linptech",
                model="ES3",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY_CLOSE_RANGE: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY_CLOSE_RANGE,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY_CLOSE_RANGE: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY_CLOSE_RANGE,
                name="Occupancy close range",
                native_value=True,
            ),
        },
    )


def test_Xiaomi_ES3_occupancy_close_range_off():
    """Test Xiaomi parser for Linptech ES3 occupancy close range cleared."""
    data_string = bytes.fromhex("5859fb50368a88a438c1a4448e6e420900007d86089d")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A4:88:8A")
    bindkey = "fb352ea2139ab095877a9e2ae600c912"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 888A (ES3)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 888A",
                manufacturer="Linptech",
                model="ES3",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY_CLOSE_RANGE: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY_CLOSE_RANGE,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY_CLOSE_RANGE: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY_CLOSE_RANGE,
                name="Occupancy close range",
                native_value=False,
            ),
        },
    )


def test_Xiaomi_KS1_double_press():
    """Test Xiaomi parser for KS1 quadruple-button double press (left button)."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = bytes.fromhex("5859613ab4e6fea138c1a45905b5b90900006b8211cd")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (quadruple button) FEE6 (KS1)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (quadruple button) FEE6",
                manufacturer="Xiaomi",
                model="KS1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON_LEFT: Event(
                device_key=KEY_EVENT_BUTTON_LEFT,
                name="Button Left",
                event_type="double_press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_KS1_long_press():
    """Test Xiaomi parser for KS1 quadruple-button long press (left button)."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = bytes.fromhex("5859613ab4e6fea138c1a45a05b5b9090000b43ff116")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (quadruple button) FEE6 (KS1)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (quadruple button) FEE6",
                manufacturer="Xiaomi",
                model="KS1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON_LEFT: Event(
                device_key=KEY_EVENT_BUTTON_LEFT,
                name="Button Left",
                event_type="long_press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_button_object_ignored_for_non_button_device():
    """A non-button device carrying a stray button object fires no event.

    Exercises the device-type guard in obj560d/obj560e: devices outside the
    supported button models must ignore a 0x560d/0x560e object rather than emit
    a button event. Here a LYWSDCGQ advert carries both objects; no event results.
    """
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = bytes.fromhex("5859aa01b4e6fea138c1a4ff47a4daba202c2f090000e761ffec")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    update = device.update(advertisement)
    assert update.events == {}


@pytest.mark.parametrize(
    ("objects", "counter", "event_type"),
    [
        (bytes.fromhex("0c560101"), 1, "press"),
        (bytes.fromhex("0d560101"), 2, "double_press"),
        (bytes.fromhex("0e560101"), 3, "long_press"),
    ],
)
def test_Xiaomi_AFWXKG220000_button_events(
    objects: bytes, counter: int, event_type: str
) -> None:
    """Test Xiaomi parser for LineHope AFWXKG220000 button events."""
    bindkey = "00112233445566778899aabbccddeeff"
    advertisement = fwkge2_encrypted_service_info(objects, counter=counter)

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Wireless Switch 9ABC (AFWXKG220000)",
        devices={
            None: SensorDeviceInfo(
                name="Wireless Switch 9ABC",
                manufacturer="LineHope",
                model="AFWXKG220000",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type=event_type,
                event_properties=None,
            ),
        },
    )


@pytest.mark.parametrize(
    ("objects", "counter", "event_type"),
    [
        (bytes.fromhex("0c560101"), 1, "press"),
        (bytes.fromhex("0d560101"), 2, "double_press"),
        (bytes.fromhex("0e560101"), 3, "long_press"),
    ],
)
def test_Xiaomi_lemesh_remote_ts00_button_events(
    objects: bytes, counter: int, event_type: str
) -> None:
    """Test Xiaomi parser for LeMesh lemesh.remote.ts00 button events."""
    bindkey = "00112233445566778899aabbccddeeff"
    advertisement = lemesh_remote_ts00_encrypted_service_info(objects, counter=counter)

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Wireless Switch 9ABD (lemesh.remote.ts00)",
        devices={
            None: SensorDeviceInfo(
                name="Wireless Switch 9ABD",
                manufacturer="LeMesh",
                model="lemesh.remote.ts00",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type=event_type,
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_lemesh_remote_ts00_battery() -> None:
    """Test Xiaomi parser for LeMesh lemesh.remote.ts00 battery report."""
    bindkey = "00112233445566778899aabbccddeeff"
    advertisement = lemesh_remote_ts00_encrypted_service_info(
        bytes.fromhex("03500149"), counter=4
    )

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Wireless Switch 9ABD (lemesh.remote.ts00)",
        devices={
            None: SensorDeviceInfo(
                name="Wireless Switch 9ABD",
                manufacturer="LeMesh",
                model="lemesh.remote.ts00",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_BATTERY: SensorValue(
                name="Battery", device_key=KEY_BATTERY, native_value=73
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={},
    )


def test_Xiaomi_KS2_button_press():
    """Test Xiaomi parser for Linptech KS2 button press."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = (
        b"XY\x0bR\xb4\xe6\xfe\xa1\x38\xc1\xa40\x8f\xa8\t\x00\x00\r\xe1\xeb\xdb"
    )
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor with Button FEE6 (KS2BB)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor with Button FEE6",
                manufacturer="Linptech",
                model="KS2BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_KS2_double_press():
    """Test Xiaomi parser for Linptech KS2 double button press."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = bytes.fromhex("58590b52b4e6fea138c1a4318fa8090000ff75594b")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor with Button FEE6 (KS2BB)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor with Button FEE6",
                manufacturer="Linptech",
                model="KS2BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="double_press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_KS2_long_press():
    """Test Xiaomi parser for Linptech KS2 long button press."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = bytes.fromhex("58590b52b4e6fea138c1a4328fa8090000856f02bf")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor with Button FEE6 (KS2BB)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor with Button FEE6",
                manufacturer="Linptech",
                model="KS2BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type="long_press",
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_KS2_temperature():
    """Test Xiaomi parser for Linptech KS2 with temperature reading."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = b"HY\x0bR\xb3\xc1\xb8\\P\xf3\\W\t\x00\x00J\x9e\xd6\xb8"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor with Button FEE6 (KS2BB)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor with Button FEE6",
                manufacturer="Linptech",
                model="KS2BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_TEMPERATURE: SensorDescription(
                device_key=KEY_TEMPERATURE,
                device_class=DeviceClass.TEMPERATURE,
                native_unit_of_measurement=Units.TEMP_CELSIUS,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_TEMPERATURE: SensorValue(
                name="Temperature", device_key=KEY_TEMPERATURE, native_value=26.2
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={},
    )
    assert device.sleepy_device


def test_Xiaomi_KS2_humidity():
    """Test Xiaomi parser for Linptech KS2 with humidity reading."""
    bindkey = "8bdff7d0f70fa7f5c68f42157b5fd65b"
    data_string = b"XY\x0bRl\xe6\xfe\xa1\x38\xc1\xa4C\x05@g\x0b\x00\x00LDE\xf1"
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:A1:FE:E6")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Temperature/Humidity Sensor with Button FEE6 (KS2BB)",
        devices={
            None: SensorDeviceInfo(
                name="Temperature/Humidity Sensor with Button FEE6",
                manufacturer="Linptech",
                model="KS2BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_HUMIDITY: SensorDescription(
                device_key=KEY_HUMIDITY,
                device_class=DeviceClass.HUMIDITY,
                native_unit_of_measurement=Units.PERCENTAGE,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            KEY_HUMIDITY: SensorValue(
                name="Humidity", device_key=KEY_HUMIDITY, native_value=71
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={},
    )


def test_Xiaomi_M1S_T500_score_and_counter():
    """Test Xiaomi parser for M1S-T500 toothbrush."""
    # Battery - e1 09 0a 10 01 3e is the data. Mibeacon header is needed.
    # 50 20 means V2, NO MAC, YES OBJECT (0x2050 -> 0010 0000 0101 0000).
    # wait: let's use a standard V2 header that works.
    # "P \xaa\x01\xda!" -> 50 20 aa 01 da 21
    # 50 20 aa 01 da 21 (MAC) -> wait, if no MAC include, just 50 20
    # Let's use 50 20 89 04 + Payload
    # Actually, 0x0489 is Device ID for T500!
    data_string_battery = bytes.fromhex("5020890401ffeeddccbbaa0a10013e")
    advertisement_battery = bytes_to_service_info(
        data_string_battery, address="AA:BB:CC:DD:EE:FF"
    )

    device1 = XiaomiBluetoothDeviceData()
    assert device1.supported(advertisement_battery)
    assert not device1.bindkey_verified
    assert device1.update(advertisement_battery) == SensorUpdate(
        title="Smart Toothbrush EEFF (M1S-T500)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush EEFF",
                manufacturer="Xiaomi",
                model="M1S-T500",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement="%",
            ),
            DeviceKey(key="voltage", device_id=None): SensorDescription(
                device_key=DeviceKey(key="voltage", device_id=None),
                device_class=DeviceClass.VOLTAGE,
                native_unit_of_measurement="V",
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_BATTERY: SensorValue(
                name="Battery", device_key=KEY_BATTERY, native_value=62
            ),
            DeviceKey(key="voltage", device_id=None): SensorValue(
                name="Voltage",
                device_key=DeviceKey(key="voltage", device_id=None),
                native_value=2.758,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={},
    )

    data_string_score = bytes.fromhex("5020890401ffeeddccbbaa1000020146")
    advertisement_score = bytes_to_service_info(
        data_string_score, address="AA:BB:CC:DD:EE:FF"
    )

    device2 = XiaomiBluetoothDeviceData()
    assert device2.supported(advertisement_score)
    assert not device2.bindkey_verified
    assert device2.update(advertisement_score) == SensorUpdate(
        title="Smart Toothbrush EEFF (M1S-T500)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush EEFF",
                manufacturer="Xiaomi",
                model="M1S-T500",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_SCORE: SensorDescription(
                device_key=KEY_SCORE,
                device_class=ExtendedSensorDeviceClass.SCORE,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SCORE: SensorValue(name="Score", device_key=KEY_SCORE, native_value=70),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_TOOTHBRUSH: BinarySensorDescription(
                device_key=KEY_BINARY_TOOTHBRUSH,
                device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            ),
        },
        binary_entity_values={
            KEY_BINARY_TOOTHBRUSH: BinarySensorValue(
                name="Toothbrush", device_key=KEY_BINARY_TOOTHBRUSH, native_value=False
            ),
        },
        events={},
    )

    data_string_counter = bytes.fromhex("5020890401ffeeddccbbaa1000020059")
    advertisement_counter = bytes_to_service_info(
        data_string_counter, address="AA:BB:CC:DD:EE:FF"
    )

    device3 = XiaomiBluetoothDeviceData()
    assert device3.supported(advertisement_counter)
    assert not device3.bindkey_verified
    assert device3.update(advertisement_counter) == SensorUpdate(
        title="Smart Toothbrush EEFF (M1S-T500)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush EEFF",
                manufacturer="Xiaomi",
                model="M1S-T500",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_COUNTER: SensorDescription(
                device_key=KEY_COUNTER,
                device_class=ExtendedSensorDeviceClass.COUNTER,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_COUNTER: SensorValue(
                name="Counter", device_key=KEY_COUNTER, native_value=89
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_TOOTHBRUSH: BinarySensorDescription(
                device_key=KEY_BINARY_TOOTHBRUSH,
                device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            ),
        },
        binary_entity_values={
            KEY_BINARY_TOOTHBRUSH: BinarySensorValue(
                name="Toothbrush", device_key=KEY_BINARY_TOOTHBRUSH, native_value=True
            ),
        },
        events={},
    )


def test_Xiaomi_M1S_T500_state_only():
    """Test Xiaomi parser for M1S-T500 toothbrush state only (no score/counter)."""

    # Toothbrush off (no score)
    data_string_off = bytes.fromhex("5020890401ffeeddccbbaa10000101")
    advertisement_off = bytes_to_service_info(
        data_string_off, address="AA:BB:CC:DD:EE:FF"
    )

    device1 = XiaomiBluetoothDeviceData()
    assert device1.supported(advertisement_off)
    assert not device1.bindkey_verified
    assert device1.update(advertisement_off) == SensorUpdate(
        title="Smart Toothbrush EEFF (M1S-T500)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush EEFF",
                manufacturer="Xiaomi",
                model="M1S-T500",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_TOOTHBRUSH: BinarySensorDescription(
                device_key=KEY_BINARY_TOOTHBRUSH,
                device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            ),
        },
        binary_entity_values={
            KEY_BINARY_TOOTHBRUSH: BinarySensorValue(
                name="Toothbrush", device_key=KEY_BINARY_TOOTHBRUSH, native_value=False
            ),
        },
        events={},
    )

    # Toothbrush on (no counter)
    data_string_on = bytes.fromhex("5020890401ffeeddccbbaa10000100")
    advertisement_on = bytes_to_service_info(
        data_string_on, address="AA:BB:CC:DD:EE:FF"
    )

    device2 = XiaomiBluetoothDeviceData()
    assert device2.supported(advertisement_on)
    assert not device2.bindkey_verified
    assert device2.update(advertisement_on) == SensorUpdate(
        title="Smart Toothbrush EEFF (M1S-T500)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Toothbrush EEFF",
                manufacturer="Xiaomi",
                model="M1S-T500",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V2)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_TOOTHBRUSH: BinarySensorDescription(
                device_key=KEY_BINARY_TOOTHBRUSH,
                device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            ),
        },
        binary_entity_values={
            KEY_BINARY_TOOTHBRUSH: BinarySensorValue(
                name="Toothbrush", device_key=KEY_BINARY_TOOTHBRUSH, native_value=True
            ),
        },
        events={},
    )


def test_Xiaomi_M2456B1_charging_state():
    """Test Xiaomi parser for M2456B1 Charging State."""
    data_string = bytes.fromhex("4859fc59c32705ff45020000d6d291b3")
    bindkey = "05eecf799ee981b3b73664e114b9373b"
    advertisement = bytes_to_service_info(data_string, address="04:34:C3:75:6F:6D")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Band 10 Ceramic Edition 6F6D (M2456B1)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Band 10 Ceramic Edition 6F6D",
                manufacturer="Xiaomi",
                model="M2456B1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            ),
        },
        entity_descriptions={
            KEY_CHARGING_STATE: SensorDescription(
                device_key=KEY_CHARGING_STATE,
                device_class=ExtendedSensorDeviceClass.CHARGING_STATE,
                native_unit_of_measurement=None,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_CHARGING_STATE: SensorValue(
                device_key=KEY_CHARGING_STATE,
                name="Charging State",
                native_value="Full",
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                device_key=KEY_SIGNAL_STRENGTH,
                name="Signal Strength",
                native_value=-60,
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
        events={},
    )


def test_Xiaomi_M2456B1_sleep_state():
    """Test Xiaomi parser for M2456B1 Sleep State."""
    data_string = bytes.fromhex("4859fc59da28bc61b4020000d935d001")
    bindkey = "05eecf799ee981b3b73664e114b9373b"
    advertisement = bytes_to_service_info(data_string, address="04:34:C3:75:6F:6D")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Band 10 Ceramic Edition 6F6D (M2456B1)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Band 10 Ceramic Edition 6F6D",
                manufacturer="Xiaomi",
                model="M2456B1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            ),
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                device_key=KEY_SIGNAL_STRENGTH,
                name="Signal Strength",
                native_value=-60,
            ),
        },
        binary_entity_descriptions={
            KEY_ASLEEP: BinarySensorDescription(
                device_key=KEY_ASLEEP,
                device_class=ExtendedBinarySensorDeviceClass.ASLEEP,
            ),
        },
        binary_entity_values={
            KEY_ASLEEP: BinarySensorValue(
                device_key=KEY_ASLEEP,
                name="Asleep",
                native_value=False,
            ),
        },
        events={},
    )


def test_Xiaomi_M2456B1_device_wearing_status():
    """Test Xiaomi parser for M2456B1 Device Wearing Status."""
    data_string = bytes.fromhex("4859fc59bf1c9fd59b020000084a4740")
    bindkey = "05eecf799ee981b3b73664e114b9373b"
    advertisement = bytes_to_service_info(data_string, address="04:34:C3:75:6F:6D")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Smart Band 10 Ceramic Edition 6F6D (M2456B1)",
        devices={
            None: SensorDeviceInfo(
                name="Smart Band 10 Ceramic Edition 6F6D",
                manufacturer="Xiaomi",
                model="M2456B1",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            ),
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                device_key=KEY_SIGNAL_STRENGTH,
                name="Signal Strength",
                native_value=-60,
            ),
        },
        binary_entity_descriptions={
            KEY_WEARING: BinarySensorDescription(
                device_key=KEY_WEARING,
                device_class=ExtendedBinarySensorDeviceClass.WEARING,
            ),
        },
        binary_entity_values={
            KEY_WEARING: BinarySensorValue(
                device_key=KEY_WEARING,
                name="Wearing",
                native_value=False,
            ),
        },
        events={},
    )


def test_Xiaomi_ES5BB_illuminance():
    """Test Xiaomi parser for Linptech ES5 Illuminance."""
    data_string = bytes.fromhex("48590f6abc7a1f20cfb0b0971c00009dad6cca")
    advertisement = bytes_to_service_info(data_string, address="E8:B5:27:74:91:EE")
    bindkey = "068a081b4e5aa7295ebf263585adf4f1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 91EE (ES5BB)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 91EE",
                manufacturer="Linptech",
                model="ES5BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_ILLUMINANCE: SensorDescription(
                device_key=KEY_ILLUMINANCE,
                device_class=DeviceClass.ILLUMINANCE,
                native_unit_of_measurement=Units.LIGHT_LUX,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_ILLUMINANCE: SensorValue(
                name="Illuminance", device_key=KEY_ILLUMINANCE, native_value=8.0
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={},
        binary_entity_values={},
    )


def test_Xiaomi_ES5BB_occupancy():
    """Test Xiaomi parser for Linptech ES5 Occupancy."""
    data_string = bytes.fromhex("58590f6a11ee917427b5e83567ac0e1c0000f681b610")
    advertisement = bytes_to_service_info(data_string, address="E8:B5:27:74:91:EE")
    bindkey = "068a081b4e5aa7295ebf263585adf4f1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 91EE (ES5BB)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 91EE",
                manufacturer="Linptech",
                model="ES5BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY, name="Occupancy", native_value=True
            ),
        },
    )


def test_Xiaomi_ES5BB_occupancy_close_range():
    """Test Xiaomi parser for Linptech ES5 Occupancy close range."""
    data_string = bytes.fromhex("58590f6a14ee917427b5e8f139cdae1c00001bd88863")
    advertisement = bytes_to_service_info(data_string, address="E8:B5:27:74:91:EE")
    bindkey = "068a081b4e5aa7295ebf263585adf4f1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 91EE (ES5BB)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 91EE",
                manufacturer="Linptech",
                model="ES5BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY_CLOSE_RANGE: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY_CLOSE_RANGE,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY_CLOSE_RANGE: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY_CLOSE_RANGE,
                name="Occupancy close range",
                native_value=True,
            ),
        },
    )


def test_Xiaomi_ES5BB_duration_detected():
    """Test Xiaomi parser for Linptech ES5 Duration detected."""
    data_string = bytes.fromhex("58590f6abdee917427b5e885884d061c0000c263fbd0")
    advertisement = bytes_to_service_info(data_string, address="E8:B5:27:74:91:EE")
    bindkey = "068a081b4e5aa7295ebf263585adf4f1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 91EE (ES5BB)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 91EE",
                manufacturer="Linptech",
                model="ES5BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_DURATION_DETECTED: SensorDescription(
                device_key=KEY_DURATION_DETECTED,
                device_class=ExtendedSensorDeviceClass.DURATION_DETECTED,
                native_unit_of_measurement="min",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_DURATION_DETECTED: SensorValue(
                device_key=KEY_DURATION_DETECTED,
                name="Duration detected",
                native_value=1,
            ),
        },
    )


def test_Xiaomi_ES5BB_duration_cleared():
    """Test Xiaomi parser for Linptech ES5 duration cleared."""
    data_string = bytes.fromhex("58590f6ac1ee917427b5e8bb7b2c201c0000f252a862")
    advertisement = bytes_to_service_info(data_string, address="E8:B5:27:74:91:EE")
    bindkey = "068a081b4e5aa7295ebf263585adf4f1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Human Presence Sensor 91EE (ES5BB)",
        devices={
            None: SensorDeviceInfo(
                name="Human Presence Sensor 91EE",
                manufacturer="Linptech",
                model="ES5BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_DURATION_CLEARED: SensorDescription(
                device_key=KEY_DURATION_CLEARED,
                device_class=ExtendedSensorDeviceClass.DURATION_CLEARED,
                native_unit_of_measurement="min",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
            KEY_DURATION_CLEARED: SensorValue(
                device_key=KEY_DURATION_CLEARED,
                name="Duration cleared",
                native_value=1,
            ),
        },
    )


def test_Xiaomi_PS1BB_pressure_present_duration():
    """Test Xiaomi parser for Linptech PS1BB Pressure Present Duration."""
    data_string = bytes.fromhex("59584c3f2012efbe38c1a4bbacc927535b030000004cdc48fd")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:BE:EF:12")
    bindkey = "8b72476b60fe2a0b63bf58d588fe4ea1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Seat Pressure Sensor EF12 (PS1BB)",
        devices={
            None: SensorDeviceInfo(
                name="Seat Pressure Sensor EF12",
                manufacturer="Linptech",
                model="PS1BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_PRESSURE_PRESENT_DURATION: SensorDescription(
                device_key=KEY_PRESSURE_PRESENT_DURATION,
                device_class=ExtendedSensorDeviceClass.PRESSURE_PRESENT_DURATION,
                native_unit_of_measurement="s",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength",
                device_key=KEY_SIGNAL_STRENGTH,
                native_value=-60,
            ),
            KEY_PRESSURE_PRESENT_DURATION: SensorValue(
                device_key=KEY_PRESSURE_PRESENT_DURATION,
                name="Pressure present duration",
                native_value=7800,
            ),
        },
    )


def test_Xiaomi_PS1BB_pressure_state_occupied():
    """Test Xiaomi parser for Linptech PS1BB pressure state occupied."""
    data_string = bytes.fromhex("58594c3f1012efbe38c1a47f7b3e9500000035019b75")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:BE:EF:12")
    bindkey = "8b72476b60fe2a0b63bf58d588fe4ea1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Seat Pressure Sensor EF12 (PS1BB)",
        devices={
            None: SensorDeviceInfo(
                name="Seat Pressure Sensor EF12",
                manufacturer="Linptech",
                model="PS1BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength",
                device_key=KEY_SIGNAL_STRENGTH,
                native_value=-60,
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY,
                name="Occupancy",
                native_value=True,
            ),
        },
    )


def test_Xiaomi_PS1BB_pressure_state_clear():
    """Test Xiaomi parser for Linptech PS1BB pressure state clear."""
    data_string = bytes.fromhex("58594c3f1312efbe38c1a418e36bcb000000e6fab951")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:BE:EF:12")
    bindkey = "8b72476b60fe2a0b63bf58d588fe4ea1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Seat Pressure Sensor EF12 (PS1BB)",
        devices={
            None: SensorDeviceInfo(
                name="Seat Pressure Sensor EF12",
                manufacturer="Linptech",
                model="PS1BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength",
                device_key=KEY_SIGNAL_STRENGTH,
                native_value=-60,
            ),
        },
        binary_entity_descriptions={
            KEY_BINARY_OCCUPANCY: BinarySensorDescription(
                device_key=KEY_BINARY_OCCUPANCY,
                device_class=BinarySensorDeviceClass.OCCUPANCY,
            ),
        },
        binary_entity_values={
            KEY_BINARY_OCCUPANCY: BinarySensorValue(
                device_key=KEY_BINARY_OCCUPANCY,
                name="Occupancy",
                native_value=False,
            ),
        },
    )


def test_Xiaomi_PS1BB_pressure_not_present_duration():
    """Test Xiaomi parser for Linptech PS1BB pressure not present duration."""
    data_string = bytes.fromhex("59584c3f2112efbe38c1a4558db5277810330000001906bc63")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:BE:EF:12")
    bindkey = "8b72476b60fe2a0b63bf58d588fe4ea1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Seat Pressure Sensor EF12 (PS1BB)",
        devices={
            None: SensorDeviceInfo(
                name="Seat Pressure Sensor EF12",
                manufacturer="Linptech",
                model="PS1BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_PRESSURE_NOT_PRESENT_DURATION: SensorDescription(
                device_key=KEY_PRESSURE_NOT_PRESENT_DURATION,
                device_class=ExtendedSensorDeviceClass.PRESSURE_NOT_PRESENT_DURATION,
                native_unit_of_measurement="s",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength",
                device_key=KEY_SIGNAL_STRENGTH,
                native_value=-60,
            ),
            KEY_PRESSURE_NOT_PRESENT_DURATION: SensorValue(
                device_key=KEY_PRESSURE_NOT_PRESENT_DURATION,
                name="Pressure not present duration",
                native_value=120,
            ),
        },
    )


def test_Xiaomi_PS1BB_battery():
    """Test Xiaomi parser for Linptech PS1BB battery."""
    data_string = bytes.fromhex("59584c3f2212efbe38c1a4da2cec2100000029c7c0c7")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:BE:EF:12")
    bindkey = "8b72476b60fe2a0b63bf58d588fe4ea1"

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="Seat Pressure Sensor EF12 (PS1BB)",
        devices={
            None: SensorDeviceInfo(
                name="Seat Pressure Sensor EF12",
                manufacturer="Linptech",
                model="PS1BB",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
            KEY_BATTERY: SensorDescription(
                device_key=KEY_BATTERY,
                device_class=DeviceClass.BATTERY,
                native_unit_of_measurement="%",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength",
                device_key=KEY_SIGNAL_STRENGTH,
                native_value=-60,
            ),
            KEY_BATTERY: SensorValue(
                device_key=KEY_BATTERY,
                name="Battery",
                native_value=100,
            ),
        },
    )


def test_obj4a08_illuminance_is_little_endian():
    """obj4a08 must decode the lux float as little-endian, host-independent.

    The advert encodes illuminance as a little-endian IEEE-754 float. A native
    `struct.unpack("f", ...)` byte-reverses the value on big-endian hosts,
    yielding garbage lux readings. This locks in little-endian decoding so the
    regression cannot reappear regardless of the host's byte order.
    """
    device = Mock()
    # 228.0 lux packed little-endian (distinct from its big-endian layout).
    obj4a08(struct.pack("<f", 228.0), device, "HS1BB(MI)")
    (_, value), _ = device.update_predefined_sensor.call_args
    assert value == 228.0


def _assert_k9bb_1btn_event(data_string: bytes, event_type: str) -> None:
    """Assert a K9BB-1BTN advert decodes to a single button event of the given type.

    K9BB-1BTN (0x1C10) packs press/long_press/double_press into obj4e0c via the
    press byte (1/8/15), unlike the two-button XMWXKG01YL which uses obj4e0c/d/e.
    """
    bindkey = "7202a2d4201bbf82ea5bb3705657c32a"
    advertisement = bytes_to_service_info(data_string, address="18:C2:3C:24:37:05")

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.update(advertisement) == SensorUpdate(
        title="Switch (single button) 3705 (K9BB-1BTN)",
        devices={
            None: SensorDeviceInfo(
                name="Switch (single button) 3705",
                manufacturer="Xiaomi",
                model="K9BB-1BTN",
                hw_version=None,
                sw_version="Xiaomi (MiBeacon V5 encrypted)",
            )
        },
        entity_descriptions={
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement="dBm",
            ),
        },
        entity_values={
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
        events={
            KEY_EVENT_BUTTON: Event(
                device_key=KEY_EVENT_BUTTON,
                name="Button",
                event_type=event_type,
                event_properties=None,
            ),
        },
    )


def test_Xiaomi_K9BB_1BTN_press():
    """Test Xiaomi parser for K9BB-1BTN single press (obj4e0c press byte 1)."""
    _assert_k9bb_1btn_event(
        bytes.fromhex("5859101c350537243cc218307188e7020000e451dce9"), "press"
    )


def test_Xiaomi_K9BB_1BTN_long_press():
    """Test Xiaomi parser for K9BB-1BTN long press (obj4e0c press byte 8)."""
    _assert_k9bb_1btn_event(
        bytes.fromhex("5859101c350537243cc2183aaf340e030000ad839b0b"), "long_press"
    )


def test_Xiaomi_K9BB_1BTN_double_press():
    """Test Xiaomi parser for K9BB-1BTN double press (obj4e0c press byte 15)."""
    _assert_k9bb_1btn_event(
        bytes.fromhex("5859101c350537243cc218747156700400004f1a7bda"), "double_press"
    )


def qjiang_sensor_ht_002_encrypted_service_info(
    objects: bytes,
    *,
    counter: int,
) -> BluetoothServiceInfo:
    """Build a synthetic encrypted sensor_ht.002 MiBeacon v5 advertisement."""
    address = "12:34:56:78:9A:BC"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes.fromhex(SAFE_BOX_BINDKEY)
    frame_control = 0x5948  # MiBeacon v5, encrypted, MAC not included in the frame
    header = (
        frame_control.to_bytes(2, "little")
        + (0x613D).to_bytes(2, "little")
        + bytes([counter])
    )
    extended_counter = bytes([counter, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    return bytes_to_service_info(payload, address=address)


def test_qjiang_sensor_ht_002_temperature():
    """Test the RSH/qjiang sensor_ht.002 (0x613D) temperature object."""
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    # obj4801: float32 temperature in degrees Celsius
    advertisement = qjiang_sensor_ht_002_encrypted_service_info(
        bytes.fromhex("014804") + struct.pack("<f", 27.4), counter=0x20
    )
    update = device.update(advertisement)
    assert update.title == "Temperature/Humidity Sensor 9ABC (qjiang.sensor_ht.002)"
    assert update.entity_values[KEY_TEMPERATURE].native_value == 27.4


def test_qjiang_sensor_ht_002_humidity():
    """Test the RSH/qjiang sensor_ht.002 (0x613D) humidity object."""
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    # obj4802: uint8 relative humidity in percent
    advertisement = qjiang_sensor_ht_002_encrypted_service_info(
        bytes.fromhex("0248010f"), counter=0x21
    )
    update = device.update(advertisement)
    assert update.title == "Temperature/Humidity Sensor 9ABC (qjiang.sensor_ht.002)"
    assert update.entity_values[KEY_HUMIDITY].native_value == 15


def protap_t1_encrypted_service_info(
    objects: bytes,
    *,
    counter: int,
) -> BluetoothServiceInfo:
    """Build a synthetic encrypted ProTap T1 MiBeacon v5 advertisement."""
    address = "12:34:56:78:9A:BD"
    mac = bytes.fromhex(address.replace(":", ""))
    bindkey = bytes.fromhex(SAFE_BOX_BINDKEY)
    frame_control = 0x5948  # MiBeacon v5, encrypted, MAC not included in the frame
    header = (
        frame_control.to_bytes(2, "little")
        + (0x6C4F).to_bytes(2, "little")
        + bytes([counter])
    )
    extended_counter = bytes([counter, 0, 0])
    nonce = mac[::-1] + header[2:5] + extended_counter
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + extended_counter + encrypted[-4:]
    return bytes_to_service_info(payload, address=address)


def test_protap_t1_temperature():
    """Test the ProTap T1 (0x6C4F) temperature object."""
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    # obj4801: float32 temperature in degrees Celsius
    advertisement = protap_t1_encrypted_service_info(
        bytes.fromhex("014804") + struct.pack("<f", 27.4), counter=0x20
    )
    update = device.update(advertisement)
    assert update.title == "Temperature/Humidity Sensor 9ABD (ptkj.sensor_ht.t1)"
    assert update.devices[None].manufacturer == "ProTap"
    assert update.entity_values[KEY_TEMPERATURE].native_value == 27.4


def test_protap_t1_humidity():
    """Test the ProTap T1 (0x6C4F) humidity object."""
    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(SAFE_BOX_BINDKEY))
    # obj4802: uint8 relative humidity in percent
    advertisement = protap_t1_encrypted_service_info(
        bytes.fromhex("02480137"), counter=0x21
    )
    update = device.update(advertisement)
    assert update.title == "Temperature/Humidity Sensor 9ABD (ptkj.sensor_ht.t1)"
    assert update.devices[None].manufacturer == "ProTap"
    assert update.entity_values[KEY_HUMIDITY].native_value == 55


MHO_H413_DEVICE = SensorDeviceInfo(
    name="CO2 Monitor Lite 3456",
    manufacturer="ZenMeasure",
    model="MHO-H413",
    hw_version=None,
    sw_version="Xiaomi (MiBeacon V5 encrypted)",
)


@pytest.mark.parametrize(
    ("objects", "key", "device_class", "unit", "name", "value"),
    [
        (
            b"\x01\x4c\x04" + struct.pack("<f", 22.8),
            "temperature",
            DeviceClass.TEMPERATURE,
            Units.TEMP_CELSIUS,
            "Temperature",
            22.8,
        ),
        (
            b"\x08\x4c\x04" + struct.pack("<f", 54.0),
            "humidity",
            DeviceClass.HUMIDITY,
            Units.PERCENTAGE,
            "Humidity",
            54.0,
        ),
        (
            b"\x1d\x4c\x02" + struct.pack("<H", 951),
            "carbon_dioxide",
            DeviceClass.CO2,
            Units.CONCENTRATION_PARTS_PER_MILLION,
            "Carbon Dioxide",
            951,
        ),
    ],
)
def test_Xiaomi_MHO_H413(
    objects: bytes,
    key: str,
    device_class: DeviceClass,
    unit: Units,
    name: str,
    value: float,
) -> None:
    """Test Xiaomi parser for MHO-H413 (ZenMeasure CO2 Monitor Lite)."""
    bindkey = "00112233445566778899aabbccddeeff"
    advertisement = mho_h413_encrypted_service_info(objects, counter=0x1D)

    device = XiaomiBluetoothDeviceData(bindkey=bytes.fromhex(bindkey))
    assert device.supported(advertisement)
    assert device.bindkey_verified
    assert device.sleepy_device
    assert device.update(advertisement) == SensorUpdate(
        title="CO2 Monitor Lite 3456 (MHO-H413)",
        devices={None: MHO_H413_DEVICE},
        entity_descriptions={
            DeviceKey(key=key, device_id=None): SensorDescription(
                device_key=DeviceKey(key=key, device_id=None),
                device_class=device_class,
                native_unit_of_measurement=unit,
            ),
            KEY_SIGNAL_STRENGTH: SensorDescription(
                device_key=KEY_SIGNAL_STRENGTH,
                device_class=DeviceClass.SIGNAL_STRENGTH,
                native_unit_of_measurement=Units.SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
            ),
        },
        entity_values={
            DeviceKey(key=key, device_id=None): SensorValue(
                name=name,
                device_key=DeviceKey(key=key, device_id=None),
                native_value=value,
            ),
            KEY_SIGNAL_STRENGTH: SensorValue(
                name="Signal Strength", device_key=KEY_SIGNAL_STRENGTH, native_value=-60
            ),
        },
    )


def test_Xiaomi_MHO_H413_co2_wrong_length_ignored() -> None:
    """A CO2 object that is not 2 bytes long is ignored."""
    advertisement = mho_h413_encrypted_service_info(
        b"\x1d\x4c\x03" + b"\xb7\x03\x00", counter=0x1E
    )

    device = XiaomiBluetoothDeviceData(
        bindkey=bytes.fromhex("00112233445566778899aabbccddeeff")
    )
    assert device.supported(advertisement)
    assert device.bindkey_verified
    update = device.update(advertisement)
    assert DeviceKey(key="carbon_dioxide", device_id=None) not in update.entity_values


def test_Xiaomi_MHO_H413_unencrypted_beacon() -> None:
    """The MHO-H413 also sends header-only beacons (MAC + capability)."""
    data_string = bytes.fromhex("3058df6b00563412" + "38c1a408")
    advertisement = bytes_to_service_info(data_string, address="A4:C1:38:12:34:56")

    device = XiaomiBluetoothDeviceData()
    assert device.supported(advertisement)
    assert device.device_type == "MHO-H413"


def test_Xiaomi_Scale2_diagnostics():
    device = XiaomiBluetoothDeviceData()
    assert device.scale_v2_diagnostics()["clock"] is None

    device.update(_scale2_service_info(SCALE2_WEIGHING_2026))
    diagnostics = device.scale_v2_diagnostics()
    assert diagnostics["loaded"]
    assert diagnostics["measurement_status"] == "weighing"
    assert diagnostics["clock"] == "2026-12-31T19:43:31"
    # The first frame may come from a cache, so no drift from it
    assert diagnostics["clock_drift_seconds"] is None
    assert diagnostics["last_poll"] is None
    assert "mass" not in str(diagnostics)

    device.update(_scale2_service_info(SCALE2_STEP_OFF_2026_LIVE))
    diagnostics = device.scale_v2_diagnostics()
    assert not diagnostics["loaded"]
    assert isinstance(diagnostics["clock_drift_seconds"], int)

    _scale2_poll(device, _scale2_client())
    diagnostics = device.scale_v2_diagnostics()
    assert diagnostics["versions_read"]
    assert diagnostics["last_poll"] is not None
    assert diagnostics["last_poll_error"] is None


@pytest.mark.parametrize(
    ("frame", "clock"),
    [
        # Clock never set: shown as is, no drift
        ("02a6b2070a1b020d2fcb014042", "1970-10-27T02:13:47"),
        # Weight locked: the clock field is frozen, so no drift either
        ("0224ea070c1f132b1f00004042", "2026-12-31T19:43:31"),
    ],
)
def test_Xiaomi_Scale2_diagnostics_no_clock_drift(frame, clock):
    device = XiaomiBluetoothDeviceData()
    device.update(_scale2_service_info(SCALE2_WEIGHING_2026))
    device.update(_scale2_service_info(bytes.fromhex(frame)))
    diagnostics = device.scale_v2_diagnostics()
    assert diagnostics["clock"] == clock
    assert diagnostics["clock_drift_seconds"] is None


def test_Xiaomi_Scale2_poll_survives_unreadable_versions():
    device = XiaomiBluetoothDeviceData()
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    client = _scale2_client()
    client.read_gatt_char = AsyncMock(side_effect=BleakError("read failed"))
    _scale2_poll(device, client)
    diagnostics = device.scale_v2_diagnostics()
    assert not diagnostics["versions_read"]
    assert diagnostics["last_poll_error"] == (
        "read 2a28: BleakError: read failed; read 2a27: BleakError: read failed"
    )


def test_Xiaomi_Scale2_versions_retried_until_both_read():
    device = XiaomiBluetoothDeviceData()
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    client = _scale2_client()
    client.read_gatt_char = AsyncMock(
        side_effect=lambda uuid: (
            b"V1.0.0.12" if uuid.startswith("00002a28") else _raise(BleakError("x"))
        )
    )
    update = _scale2_poll(device, client)
    assert update.devices[None].sw_version == "V1.0.0.12"
    assert not device.scale_v2_diagnostics()["versions_read"]
    assert (
        device.scale_v2_diagnostics()["last_poll_error"] == "read 2a27: BleakError: x"
    )
    # Still due on the next weighing an hour later
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)


def _raise(err: Exception) -> Any:
    raise err


def test_Xiaomi_Scale2_wake_up_after_step_off_does_not_poll():
    """A lone step-off then a wake-up frame: the weighing starts, no connection."""
    device = XiaomiBluetoothDeviceData()
    device.update(_scale2_service_info(SCALE2_WEIGHING_2026))
    device.update(_scale2_service_info(SCALE2_STEP_OFF_2026_LIVE))
    device.request_scale_v2_unit("lb")
    # Same junk weight as the step-off, removed flag cleared
    wake_up = _scale2_service_info(bytes.fromhex("0204ea070c1f132b2a00005212"))
    device.update(wake_up)
    assert not device.poll_needed(wake_up, None)


@pytest.mark.parametrize("first", ["sync", "reset"])
def test_Xiaomi_Scale2_clock_request_during_poll_kept(first):
    """A clock request made while the other one is written stays pending."""
    device = XiaomiBluetoothDeviceData()
    if first == "sync":
        device.request_scale_v2_clock_sync()
        later = device.request_scale_v2_clock_reset
    else:
        device.request_scale_v2_clock_reset()
        later = device.request_scale_v2_clock_sync
    assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
    client = _scale2_client()
    client.write_gatt_char = AsyncMock(side_effect=lambda *args, **kwargs: later())
    _scale2_poll(device, client)
    client.write_gatt_char.assert_awaited_once()
    assert device.scale_v2_change_pending
    assert device.scale_v2_clock_reset_requested is (first == "sync")
    assert device.scale_v2_clock_sync_requested is (first == "reset")


def test_Xiaomi_Scale2_clock_chosen_once_connected():
    """The time written is the time after the connection, not before."""
    device = _scale2_step_off_with_unset_clock()
    client = _scale2_client()
    current = [datetime.datetime(2026, 12, 31, 19, 10, 0)]

    class FakeDatetime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return current[0]

    async def connect(*args):
        current[0] += datetime.timedelta(seconds=41)  # retries
        return client

    with (
        patch("xiaomi_ble.parser.datetime.datetime", FakeDatetime),
        patch("xiaomi_ble.parser.establish_connection", connect),
    ):
        asyncio.run(device.async_poll(Mock(address="50:FB:19:1B:B5:DC")))
    assert client.write_gatt_char.await_args.args[1] == bytes.fromhex(
        "ea070c1f130a29000001"
    )


def test_Xiaomi_Scale2_unit_write_failure_does_not_fail_poll():
    """An unanswered unit write is recorded, retried, then dropped."""
    device = XiaomiBluetoothDeviceData()
    device.request_scale_v2_unit("lb")
    for attempt in range(3):
        assert _scale2_weigh(device, SCALE2_CLOCK_RIGHT)
        client = _scale2_client()
        client.write_gatt_char = AsyncMock(side_effect=asyncio.TimeoutError)
        update = _scale2_poll(device, client)
        assert update.devices[None].hw_version == "V0.24.131.09"
        assert device.scale_v2_diagnostics()["last_poll_error"] == (
            "unit write: TimeoutError: "
        )
        assert device.scale_v2_change_pending is (attempt < 2)


def test_Xiaomi_Scale2_disconnect_failure_keeps_poll_result():
    device = _scale2_step_off_with_unset_clock()
    client = _scale2_client()
    client.disconnect = AsyncMock(side_effect=BleakError("disconnect failed"))
    _scale2_poll(device, client)
    assert device.scale_v2_diagnostics()["last_poll_error"] is None

    device = _scale2_step_off_with_unset_clock()
    client.write_gatt_char = AsyncMock(side_effect=BleakError("write failed"))
    with pytest.raises(BleakError, match="write failed"):
        _scale2_poll(device, client)
    assert device.scale_v2_diagnostics()["last_poll_error"] == (
        "BleakError: write failed"
    )


def test_Xiaomi_Scale2_timestamp_not_carried_to_next_weighing(zurich_local_time):
    device = XiaomiBluetoothDeviceData()
    # Locked frame of a dated weighing, 84.80 kg, then its own step-off
    update = device.update(
        _scale2_service_info(bytes.fromhex("0226ea070c1f130b08cb014042"))
    )
    locked = update.entity_values[KEY_TIMESTAMP].native_value
    update = device.update(
        _scale2_service_info(bytes.fromhex("02a6ea070c1f130b0acb014042"))
    )
    assert update.entity_values[KEY_TIMESTAMP].native_value == locked

    # Next weighing seen only from its step-off frame, 94.35 kg
    update = device.update(
        _scale2_service_info(bytes.fromhex("02a6eb0701010b28344902b649"))
    )
    assert update.entity_values[KEY_MASS].native_value == 94.35
    assert update.entity_values[KEY_TIMESTAMP].native_value is None

    # A dated weighing, then one locked with the clock back at 1970
    device.update(_scale2_service_info(bytes.fromhex("0226ea070c1f130b08cb014042")))
    update = device.update(
        _scale2_service_info(bytes.fromhex("0226b2070a1b020d1ccb014042"))
    )
    assert update.entity_values[KEY_TIMESTAMP].native_value is None


def test_Xiaomi_Scale2_timezone(zurich_local_time):
    """The scale clock follows the time zone given, not the process one."""
    device = XiaomiBluetoothDeviceData()
    device.scale_v2_timezone = ZoneInfo("America/New_York")
    update = device.update(
        _scale2_service_info(bytes.fromhex("0226ea070c1f130b08cb014042"))
    )
    assert update.entity_values[KEY_TIMESTAMP].native_value == datetime.datetime(
        2027, 1, 1, 0, 11, 8, tzinfo=datetime.timezone.utc
    )

    class FakeDatetime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            utc = datetime.datetime(2027, 1, 1, 0, 10, 41, tzinfo=datetime.timezone.utc)
            return utc.astimezone(tz) if tz else utc.astimezone().replace(tzinfo=None)

    device = _scale2_step_off_with_unset_clock()
    device.scale_v2_timezone = ZoneInfo("America/New_York")
    client = _scale2_client()
    with patch("xiaomi_ble.parser.datetime.datetime", FakeDatetime):
        _scale2_poll(device, client)
    assert client.write_gatt_char.await_args.args[1] == bytes.fromhex(
        "ea070c1f130a29000001"
    )


def test_Xiaomi_Scale2_impedance_status_code_not_published():
    """A status code is never published as an impedance, whatever the flags."""
    update = _scale2_update("0226ea070c1f130b08fdff4042")
    assert update.entity_values[KEY_MASS].native_value == 84.8
    assert KEY_IMPEDANCE not in update.entity_values


def test_poll_unchanged_for_other_devices():
    """Scale support leaves the daily battery poll of other devices alone."""
    advertisement = bytes_to_service_info(
        b"q \x98\x00\x12\xf3Ok\x8d|\xc4\r\x04\x10\x02\xc4\x00",
        address="C4:7C:8D:6B:4F:F3",
    )
    device = XiaomiBluetoothDeviceData()
    device.update(advertisement)
    assert device.poll_needed(advertisement, None)
    assert not device.poll_needed(advertisement, 3600)

    # A thermometer is never polled
    other = XiaomiBluetoothDeviceData()
    other.update(
        bytes_to_service_info(
            b"P \xaa\x01\xa3\xbf.;4-X\r\x10\x04\xb4\x00\x95\x02\n\x10\x01;",
            address="58:2D:34:3B:2E:BF",
        )
    )
    connect = AsyncMock()
    with patch("xiaomi_ble.parser.establish_connection", connect):
        asyncio.run(other.async_poll(Mock(address="58:2D:34:3B:2E:BF")))
    connect.assert_not_awaited()
