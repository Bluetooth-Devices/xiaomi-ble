"""Tests for MiBeacon duplicate and out-of-order advertisement filtering."""

from __future__ import annotations

from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from Cryptodome.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from home_assistant_bluetooth import BluetoothServiceInfo, BluetoothServiceInfoBleak
from sensor_state_data import DeviceKey

from xiaomi_ble.const import SERVICE_MIBEACON
from xiaomi_ble.parser import XiaomiBluetoothDeviceData, _has_valid_payload_framing

KEY_BINARY_OCCUPANCY = DeviceKey(key="occupancy", device_id=None)
KEY_EVENT_BUTTON = DeviceKey(key="button", device_id=None)
KEY_EVENT_DIMMER = DeviceKey(key="dimmer", device_id=None)
KEY_TEMPERATURE = DeviceKey(key="temperature", device_id=None)

ES3_ADDRESS = "A4:C1:38:C7:C3:76"
ES3_PRODUCT_ID = 0x50FB
ES3_BINDKEY = bytes.fromhex("b26295a7a08fbac306c8706ade7f0fe4")
ES3_OCCUPIED = bytes.fromhex("4e48011f")
ES3_CLEAR = bytes.fromhex("4e480100")

BUTTON_V5_PRODUCT_ID = 0x2387
BUTTON_PRESS_OBJ = bytes.fromhex("0c4e00")

LEGACY_ADDRESS = "F8:24:41:C5:98:8B"
LEGACY_PRODUCT_ID = 0x03B6
LEGACY_BINDKEY_12 = bytes.fromhex("b853075158487ca39a5b5ea9")
LEGACY_BINDKEY_16 = b"".join(
    [LEGACY_BINDKEY_12[0:6], bytes.fromhex("8d3d3c97"), LEGACY_BINDKEY_12[6:]]
)
LEGACY_PRESS_OBJ = bytes.fromhex("011003000000")

K9B_ADDRESS = "A4:C1:38:15:68:01"
HHCC_ADDRESS = "C4:7C:8D:6A:3E:7A"


def _make_service_info(
    payload: bytes,
    *,
    address: str,
    adv_time: float | None = None,
    rssi: int = -60,
    source: str = "local",
) -> BluetoothServiceInfo:
    if adv_time is None:
        return BluetoothServiceInfo(
            name="Test",
            address=address,
            rssi=rssi,
            manufacturer_data={},
            service_data={SERVICE_MIBEACON: payload},
            service_uuids=[],
            source=source,
        )
    device = BLEDevice(address, "Test", None)
    adv = AdvertisementData(
        local_name="Test",
        manufacturer_data={},
        service_data={SERVICE_MIBEACON: payload},
        service_uuids=[],
        rssi=rssi,
        tx_power=-127,
        platform_data=(),
    )
    return BluetoothServiceInfoBleak(
        name="Test",
        address=address,
        rssi=rssi,
        manufacturer_data={},
        service_data={SERVICE_MIBEACON: payload},
        service_uuids=[],
        source=source,
        device=device,
        advertisement=adv,
        connectable=False,
        time=adv_time,
        tx_power=-127,
    )


def _make_v5_encrypted(
    objects: bytes,
    *,
    counter: int,
    address: str = ES3_ADDRESS,
    product_id: int = ES3_PRODUCT_ID,
    bindkey: bytes = ES3_BINDKEY,
    adv_time: float | None = None,
    source: str = "proxy-a",
) -> BluetoothServiceInfo:
    mac = bytes.fromhex(address.replace(":", ""))
    frame_control = 0x5958  # MiBeacon v5, object + MAC + encrypted
    packet_id = counter & 0xFF
    ext_cnt = ((counter >> 8) & 0xFFFFFF).to_bytes(3, "little")
    header = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([packet_id])
        + mac[::-1]
    )
    nonce = mac[::-1] + header[2:5] + ext_cnt
    encrypted = AESCCM(bindkey, tag_length=4).encrypt(nonce, objects, b"\x11")
    payload = header + encrypted[:-4] + ext_cnt + encrypted[-4:]
    return _make_service_info(
        payload, address=address, adv_time=adv_time, source=source
    )


def _make_legacy_encrypted(
    objects: bytes,
    *,
    counter: int,
    address: str = LEGACY_ADDRESS,
    product_id: int = LEGACY_PRODUCT_ID,
    bindkey_16: bytes = LEGACY_BINDKEY_16,
    adv_time: float | None = None,
    source: str = "proxy-a",
) -> BluetoothServiceInfo:
    mac = bytes.fromhex(address.replace(":", ""))
    frame_control = 0x3058  # MiBeacon v3, object + MAC + encrypted
    packet_id = counter & 0xFF
    ext_cnt = ((counter >> 8) & 0xFFFFFF).to_bytes(3, "little")
    header = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([packet_id])
        + mac[::-1]
    )
    nonce = header[0:5] + ext_cnt + mac[::-1][:-1]
    cipher = AES.new(bindkey_16, AES.MODE_CCM, nonce=nonce, mac_len=4)
    cipher.update(b"\x11")
    encrypted = cipher.encrypt(objects)
    payload = header + encrypted + ext_cnt + b"\x00"
    return _make_service_info(
        payload, address=address, adv_time=adv_time, source=source
    )


def _make_unencrypted_k9b(
    *,
    packet_id: int,
    press_type: int = 0,
    adv_time: float | None = None,
    source: str = "proxy-a",
) -> BluetoothServiceInfo:
    mac = bytes.fromhex(K9B_ADDRESS.replace(":", ""))
    frame_control = 0x4050  # MiBeacon v4, object + MAC, unencrypted
    product_id = 0x1568  # K9B-1BTN
    obj = bytes([0x01, 0x10, 0x03, 0x00, 0x00, press_type])
    payload = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([packet_id & 0xFF])
        + mac[::-1]
        + obj
    )
    return _make_service_info(
        payload, address=K9B_ADDRESS, adv_time=adv_time, source=source
    )


def _make_unencrypted_temp(
    *,
    packet_id: int,
    temp_tenths: int,
    adv_time: float | None = None,
    source: str = "proxy-a",
) -> BluetoothServiceInfo:
    mac = bytes.fromhex(HHCC_ADDRESS.replace(":", ""))
    frame_control = 0x2050  # MiBeacon v2, object + MAC, unencrypted
    product_id = 0x0098  # HHCCJCY01
    obj = b"\x04\x10\x02" + temp_tenths.to_bytes(2, "little", signed=True)
    payload = (
        frame_control.to_bytes(2, "little")
        + product_id.to_bytes(2, "little")
        + bytes([packet_id & 0xFF])
        + mac[::-1]
        + obj
    )
    return _make_service_info(
        payload, address=HHCC_ADDRESS, adv_time=adv_time, source=source
    )


def test_encrypted_v5_drops_duplicate_and_out_of_order() -> None:
    """Late older encrypted packets from a slower proxy cannot roll back state."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)

    adv_occupied = _make_v5_encrypted(
        ES3_OCCUPIED, counter=10, adv_time=100.0, source="proxy-strong"
    )
    adv_clear = _make_v5_encrypted(
        ES3_CLEAR, counter=11, adv_time=100.5, source="proxy-weak"
    )
    adv_clear_dup = _make_v5_encrypted(
        ES3_CLEAR, counter=11, adv_time=101.0, source="proxy-strong"
    )
    adv_late_occupied = _make_v5_encrypted(
        ES3_OCCUPIED, counter=10, adv_time=101.2, source="proxy-slow"
    )

    assert (
        device.update(adv_occupied)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is True
    )
    assert (
        device.update(adv_clear).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert device.last_service_info is adv_clear

    # Duplicate and older frames do not roll back state or last_service_info.
    assert (
        device.update(adv_clear_dup)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device.last_service_info is adv_clear

    assert (
        device.update(adv_late_occupied)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device.last_service_info is adv_clear


def test_encrypted_v5_drops_unseen_older_and_low_counter_late_burst() -> None:
    """Unseen older frames and low counters (< 64) are rejected when out of order."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)

    # Weak proxy delivers clear (counter=2) first; unseen counter=1 arrives late.
    adv_clear = _make_v5_encrypted(ES3_CLEAR, counter=2, adv_time=100.0)
    adv_unseen_old = _make_v5_encrypted(ES3_OCCUPIED, counter=1, adv_time=101.0)

    assert (
        device.update(adv_clear).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert (
        device.update(adv_unseen_old)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device.last_service_info is adv_clear

    # Buffered late burst (48, 49) after 50 must not trigger a false resync.
    adv_50 = _make_v5_encrypted(ES3_CLEAR, counter=50, adv_time=105.0)
    adv_48 = _make_v5_encrypted(ES3_OCCUPIED, counter=48, adv_time=105.5)
    adv_49 = _make_v5_encrypted(ES3_OCCUPIED, counter=49, adv_time=105.6)

    assert (
        device.update(adv_50).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert (
        device.update(adv_48).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert (
        device.update(adv_49).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert device.last_service_info is adv_50


def test_encrypted_v5_supported_does_not_suppress_first_update_event() -> None:
    """Calling supported() before update() keeps the first event, then deduplicates."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)
    adv_press = _make_v5_encrypted(
        BUTTON_PRESS_OBJ, counter=0, product_id=BUTTON_V5_PRODUCT_ID, adv_time=100.0
    )

    assert device.supported(adv_press)
    assert device.bindkey_verified

    first = device.update(adv_press)
    assert KEY_EVENT_BUTTON in first.events

    # Second delivery of counter=0 is deduplicated and does not re-fire the event.
    duplicate = device.update(adv_press)
    assert duplicate.events == {}

    # Counter=1 fires a new button event.
    adv_next = _make_v5_encrypted(
        BUTTON_PRESS_OBJ, counter=1, product_id=BUTTON_V5_PRODUCT_ID, adv_time=100.5
    )
    second = device.update(adv_next)
    assert KEY_EVENT_BUTTON in second.events


def test_encrypted_v5_32bit_wraparound_and_late_pre_wrap_rejection() -> None:
    """32-bit rollover 0xFFFFFFFF -> 0 passes; late pre-wrap frames are rejected."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)

    adv_max = _make_v5_encrypted(ES3_OCCUPIED, counter=0xFFFFFFFF, adv_time=100.0)
    adv_zero = _make_v5_encrypted(ES3_CLEAR, counter=0, adv_time=101.0)
    adv_two = _make_v5_encrypted(ES3_CLEAR, counter=2, adv_time=102.0)
    adv_late_max = _make_v5_encrypted(ES3_OCCUPIED, counter=0xFFFFFFFF, adv_time=102.5)

    assert (
        device.update(adv_max).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )
    assert (
        device.update(adv_zero).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert (
        device.update(adv_two).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )
    assert (
        device.update(adv_late_max)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device.last_service_info is adv_two


def test_encrypted_v5_battery_reset_to_zero_and_corrupted_reset_rejected() -> None:
    """Battery swaps resetting counter near 0 recover after AES-CCM verification."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)

    adv_high = _make_v5_encrypted(ES3_OCCUPIED, counter=500, adv_time=100.0)
    assert (
        device.update(adv_high).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )

    # A forged/corrupted frame claiming counter=1 fails MIC and must not reset tracking.
    bad_reset = _make_v5_encrypted(
        ES3_CLEAR,
        counter=1,
        bindkey=bytes.fromhex("00112233445566778899aabbccddeeff"),
        adv_time=101.0,
    )
    assert (
        device.update(bad_reset).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )
    assert device._last_encryption_counter == 500

    # A genuine AES-CCM packet at counter=1 (large drop >= 64) resets and updates state.
    good_reset = _make_v5_encrypted(ES3_CLEAR, counter=1, adv_time=102.0)
    assert (
        device.update(good_reset)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device._last_encryption_counter == 1

    # Low-counter device rebooting after > 60s quiet gap also recovers at counter=0.
    adv_low = _make_v5_encrypted(ES3_OCCUPIED, counter=10, adv_time=103.0)
    assert (
        device.update(adv_low).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )

    adv_reboot_after_gap = _make_v5_encrypted(ES3_CLEAR, counter=0, adv_time=170.0)
    assert (
        device.update(adv_reboot_after_gap)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device._last_encryption_counter == 0


def test_encrypted_v5_random_seed_resync_requires_two_valid_packets() -> None:
    """Large backward jump to a non-zero counter needs two consecutive valid frames."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)

    adv_initial = _make_v5_encrypted(ES3_OCCUPIED, counter=500_000, adv_time=100.0)
    assert (
        device.update(adv_initial)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is True
    )

    # Invalid-MIC packet far behind must not arm candidate resync.
    bad_candidate = _make_v5_encrypted(
        ES3_CLEAR,
        counter=10_000,
        bindkey=bytes.fromhex("00112233445566778899aabbccddeeff"),
        adv_time=101.0,
    )
    device.update(bad_candidate)
    assert getattr(device, "_pending_resync_counter") is None
    assert device._last_encryption_counter == 500_000

    # First valid packet at 10_000 arms resync candidate but does not yet mutate state.
    cand_1 = _make_v5_encrypted(ES3_CLEAR, counter=10_000, adv_time=102.0)
    assert (
        device.update(cand_1).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )
    assert getattr(device, "_pending_resync_counter") == 10_000

    # Duplicate copy of candidate 10_000 is skipped without confirming.
    cand_1_dup = _make_v5_encrypted(ES3_CLEAR, counter=10_000, adv_time=102.2)
    assert (
        device.update(cand_1_dup)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is True
    )
    assert device._last_encryption_counter == 500_000

    # Non-consecutive jump updates candidate instead of confirming.
    cand_other = _make_v5_encrypted(ES3_CLEAR, counter=20_000, adv_time=102.5)
    assert (
        device.update(cand_other)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is True
    )
    assert device._pending_resync_counter == 20_000

    # Next consecutive valid packet (20_001) confirms resync and updates state.
    cand_confirm = _make_v5_encrypted(ES3_CLEAR, counter=20_001, adv_time=103.0)
    assert (
        device.update(cand_confirm)
        .binary_entity_values[KEY_BINARY_OCCUPANCY]
        .native_value
        is False
    )
    assert device._last_encryption_counter == 20_001
    assert device._pending_resync_counter is None


def test_reset_encryption_counter_and_set_bindkey_reset_tracking() -> None:
    """Explicit reset_encryption_counter() and set_bindkey() clear counter tracking."""
    device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)

    adv_50 = _make_v5_encrypted(ES3_OCCUPIED, counter=50, adv_time=100.0)
    adv_45 = _make_v5_encrypted(ES3_CLEAR, counter=45, adv_time=100.5)

    assert (
        device.update(adv_50).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )
    assert (
        device.update(adv_45).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )

    device.reset_encryption_counter()
    assert (
        device.update(adv_45).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is False
    )

    # set_bindkey() also resets tracking so reauth flows can immediately accept frames.
    device.set_bindkey(ES3_BINDKEY)
    adv_40 = _make_v5_encrypted(ES3_OCCUPIED, counter=40, adv_time=101.0)
    assert (
        device.update(adv_40).binary_entity_values[KEY_BINARY_OCCUPANCY].native_value
        is True
    )


def test_encrypted_legacy_v3_filters_duplicates_and_resyncs() -> None:
    """Legacy v2/v3 encryption filters duplicates/out-of-order and checks framing."""
    device = XiaomiBluetoothDeviceData(bindkey=LEGACY_BINDKEY_12)

    adv_20 = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=20, adv_time=100.0)
    adv_20_dup = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=20, adv_time=100.2)
    adv_19 = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=19, adv_time=100.4)
    adv_21 = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=21, adv_time=100.6)

    assert KEY_EVENT_DIMMER in device.update(adv_20).events
    assert device.update(adv_20_dup).events == {}
    assert device.update(adv_19).events == {}
    assert KEY_EVENT_DIMMER in device.update(adv_21).events

    # Advance to high counter, then test malformed vs valid legacy resync candidate.
    adv_high = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=500_000, adv_time=101.0)
    assert KEY_EVENT_DIMMER in device.update(adv_high).events

    # Wrong-key legacy candidate fails TLV framing and does not arm resync.
    wrong_key_16 = bytes.fromhex("0011223344558d3d3c9766778899aabb")
    bad_legacy_1 = _make_legacy_encrypted(
        LEGACY_PRESS_OBJ, counter=10_000, bindkey_16=wrong_key_16, adv_time=102.0
    )
    device.decryption_failed = False
    device.update(bad_legacy_1)
    assert getattr(device, "_pending_resync_counter") is None
    assert getattr(device, "decryption_failed") is True
    assert getattr(device, "bindkey_verified") is True

    # Second malformed legacy candidate unsets bindkey_verified for reauth.
    bad_legacy_2 = _make_legacy_encrypted(
        LEGACY_PRESS_OBJ, counter=10_005, bindkey_16=wrong_key_16, adv_time=102.5
    )
    device.update(bad_legacy_2)
    assert getattr(device, "bindkey_verified") is False

    # Restore verified state and confirm valid 2-packet legacy resync.
    device.bindkey_verified = True
    device.decryption_failed = False
    cand_1 = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=10_000, adv_time=103.0)
    assert device.update(cand_1).events == {}
    assert getattr(device, "_pending_resync_counter") == 10_000

    cand_2 = _make_legacy_encrypted(LEGACY_PRESS_OBJ, counter=10_001, adv_time=103.5)
    assert KEY_EVENT_DIMMER in device.update(cand_2).events
    assert device._last_encryption_counter == 10_001


def test_unencrypted_packet_id_filtering_with_timestamps() -> None:
    """Unencrypted 8-bit packet_id filters within 10s and handles rollover."""
    device = XiaomiBluetoothDeviceData()

    adv_20 = _make_unencrypted_k9b(packet_id=20, adv_time=100.0)
    assert device.supported(adv_20)
    assert KEY_EVENT_BUTTON in device.update(adv_20).events

    # Same packet_id within 10s is skipped.
    assert (
        device.update(_make_unencrypted_k9b(packet_id=20, adv_time=101.0)).events == {}
    )

    # Older packet_id within 10s is skipped.
    assert (
        device.update(_make_unencrypted_k9b(packet_id=19, adv_time=101.5)).events == {}
    )

    # Newer packet_id within forward window is accepted.
    assert (
        KEY_EVENT_BUTTON
        in device.update(_make_unencrypted_k9b(packet_id=255, adv_time=112.0)).events
    )

    # Rollover 255 -> 0 within 10s is accepted.
    assert (
        KEY_EVENT_BUTTON
        in device.update(_make_unencrypted_k9b(packet_id=0, adv_time=113.0)).events
    )

    # Late pre-wrap 255 after 0 within 10s is skipped.
    assert (
        device.update(_make_unencrypted_k9b(packet_id=255, adv_time=114.0)).events == {}
    )

    # After > 10s window, same packet_id is accepted again.
    assert (
        KEY_EVENT_BUTTON
        in device.update(_make_unencrypted_k9b(packet_id=0, adv_time=125.0)).events
    )


def test_unencrypted_packet_id_without_timestamps() -> None:
    """Without timestamps, exact duplicates are skipped while distinct IDs pass."""
    device = XiaomiBluetoothDeviceData()

    adv_1 = _make_unencrypted_temp(packet_id=50, temp_tenths=210)
    adv_1_dup = _make_unencrypted_temp(packet_id=50, temp_tenths=250)
    adv_2 = _make_unencrypted_temp(packet_id=20, temp_tenths=225)

    assert device.update(adv_1).entity_values[KEY_TEMPERATURE].native_value == 21.0
    # Exact duplicate packet_id is skipped.
    assert device.update(adv_1_dup).entity_values[KEY_TEMPERATURE].native_value == 21.0
    # Distinct packet_id without timestamp passes (wrap over time is unknown).
    assert device.update(adv_2).entity_values[KEY_TEMPERATURE].native_value == 22.5


def test_has_valid_payload_framing_helper() -> None:
    """TLV framing helper accepts intact payloads and rejects truncated/empty ones."""
    assert _has_valid_payload_framing(b"\x01\x10\x03\x00\x00\x00") is True
    assert _has_valid_payload_framing(b"") is False
    assert _has_valid_payload_framing(b"\x01\x10") is False
    assert _has_valid_payload_framing(b"\x01\x10\x05\x00\x00") is False
    assert _has_valid_payload_framing(b"\x01\x10\x01\x00\xff") is False


def test_truncated_and_malformed_payloads_do_not_advance_counters() -> None:
    """Truncated encrypted frames and malformed payloads do not advance counters."""
    # Truncated MiBeacon v5 encrypted frame (< i + 9)
    v5_device = XiaomiBluetoothDeviceData(bindkey=ES3_BINDKEY)
    mac_es3 = bytes.fromhex(ES3_ADDRESS.replace(":", ""))
    trunc_v5 = _make_service_info(
        (0x5958).to_bytes(2, "little")
        + ES3_PRODUCT_ID.to_bytes(2, "little")
        + b"\x05"
        + mac_es3[::-1]
        + b"\x01\x02",
        address=ES3_ADDRESS,
        adv_time=100.0,
    )
    v5_device.update(trunc_v5)
    assert v5_device._last_encryption_counter is None

    # Truncated MiBeacon v3 legacy encrypted frame (< i + 7)
    legacy_device = XiaomiBluetoothDeviceData(bindkey=LEGACY_BINDKEY_12)
    mac_leg = bytes.fromhex(LEGACY_ADDRESS.replace(":", ""))
    trunc_v3 = _make_service_info(
        (0x3058).to_bytes(2, "little")
        + LEGACY_PRODUCT_ID.to_bytes(2, "little")
        + b"\x05"
        + mac_leg[::-1]
        + b"\x01\x02",
        address=LEGACY_ADDRESS,
        adv_time=100.0,
    )
    legacy_device.update(trunc_v3)
    assert legacy_device._last_encryption_counter is None

    # Malformed unencrypted TLV payload (declared length exceeds available bytes)
    unenc_device = XiaomiBluetoothDeviceData()
    mac_hhcc = bytes.fromhex(HHCC_ADDRESS.replace(":", ""))
    malformed_unenc = _make_service_info(
        (0x2050).to_bytes(2, "little")
        + (0x0098).to_bytes(2, "little")
        + b"\x07"
        + mac_hhcc[::-1]
        + b"\x04\x10\x09\x00",
        address=HHCC_ADDRESS,
        adv_time=100.0,
    )
    unenc_device.update(malformed_unenc)
    assert unenc_device._last_packet_id is None

    # Malformed legacy encrypted payload (wrong key) in update() does not record counter
    wrong_key_16 = bytes.fromhex("0011223344558d3d3c9766778899aabb")
    bad_legacy = _make_legacy_encrypted(
        LEGACY_PRESS_OBJ, counter=7, bindkey_16=wrong_key_16, adv_time=100.0
    )
    legacy_device.update(bad_legacy)
    assert legacy_device._last_encryption_counter is None
