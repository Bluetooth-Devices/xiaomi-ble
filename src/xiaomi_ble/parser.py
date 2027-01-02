"""Parser for Xiaomi BLE advertisements.
This file is shamlessly copied from the following repository:
https://github.com/Ernst79/bleparser/blob/c42ae922e1abed2720c7fac993777e1bd59c0c93/package/bleparser/xiaomi.py
MIT License applies.
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import struct
from typing import Any

from bleak import BleakClient
from bleak.backends.device import BLEDevice
from bleak.exc import BleakError
from bleak_retry_connector import establish_connection
from bluetooth_data_tools import short_address
from bluetooth_sensor_state_data import BluetoothData
from Cryptodome.Cipher import AES
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from home_assistant_bluetooth import BluetoothServiceInfo
from sensor_state_data import (
    BinarySensorDeviceClass,
    SensorLibrary,
    SensorUpdate,
    Units,
)

from .clock import async_set_lywsd02_time
from .const import (
    CHARACTERISTIC_BATTERY,
    CHARACTERISTIC_CURRENT_TIME,
    CHARACTERISTIC_HARDWARE_REVISION,
    CHARACTERISTIC_SCALE2_CONFIG,
    CHARACTERISTIC_SOFTWARE_REVISION,
    SERVICE_HHCCJCY10,
    SERVICE_MIBEACON,
    SERVICE_SCALE1,
    SERVICE_SCALE2,
    TIMEOUT_1DAY,
    TIMEOUT_1HOUR,
    EncryptionScheme,
    ExtendedBinarySensorDeviceClass,
    ExtendedSensorDeviceClass,
)
from .devices import (
    DEVICE_TYPES,
    SCALE_MODELS_WITH_STABILIZED,
    SET_TIME_DEVICE_MODELS,
    SLEEPY_DEVICE_MODELS,
)
from .events import EventDeviceKeys
from .locks import BLE_LOCK_ACTION, BLE_LOCK_ERROR, BLE_LOCK_METHOD

_LOGGER = logging.getLogger(__name__)


def to_mac(addr: bytes) -> str:
    """Return formatted MAC address"""
    return ":".join(f"{i:02X}" for i in addr)


def to_unformatted_mac(addr: str) -> str:
    """Return unformatted MAC address"""
    return "".join(f"{i:02X}" for i in addr[:])


def parse_event_properties(
    event_property: str | None, value: int
) -> dict[str, int | None] | None:
    """Convert event property and data to event properties."""
    if event_property:
        return {event_property: value}
    return None


# Structured objects for data conversions
TH_STRUCT = struct.Struct("<hH").unpack
H_STRUCT = struct.Struct("<H").unpack
T_STRUCT = struct.Struct("<h").unpack
TTB_STRUCT = struct.Struct("<hhB").unpack
CND_STRUCT = struct.Struct("<H").unpack
ILL_STRUCT = struct.Struct("<I").unpack
LIGHT_STRUCT = struct.Struct("<I").unpack
FMDH_STRUCT = struct.Struct("<H").unpack
M_STRUCT = struct.Struct("<L").unpack
P_STRUCT = struct.Struct("<H").unpack
BUTTON_STRUCT = struct.Struct("<BBB").unpack
FLOAT_STRUCT = struct.Struct("<f").unpack

QUAD_BUTTON_TO_NAME = {
    1: "left",
    2: "mid_left",
    3: "mid_right",
    4: "right",
}

OBJECTS_DEVICE_TYPE = {
    "0x4a0c",
    "0x4a0d",
    "0x4a0e",
    "0x4e0c",
    "0x4e0d",
    "0x4e0e",
    "0x560c",
    "0x560d",
    "0x560e",
}


# Advertisement conversion of measurement data
# https://iot.mi.com/new/doc/accesses/direct-access/embedded-development/ble/object-definition
def obj0003(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Motion"""
    # 0x0003 is only used by MUE4094RT, which does not send motion clear.
    # This object is therefore added as event (motion detected).
    device.fire_event(
        key=EventDeviceKeys.MOTION,
        event_type="motion_detected",
        event_properties=None,
    )
    return {}


def obj0006(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Fingerprint"""
    if len(xobj) == 5:
        key_id_bytes = xobj[0:4]
        match_byte = xobj[4]
        if key_id_bytes == b"\x00\x00\x00\x00":
            key_type = "administrator"
        elif key_id_bytes == b"\xff\xff\xff\xff":
            key_type = "unknown operator"
        elif key_id_bytes == b"\xde\xad\xbe\xef":
            key_type = "invalid operator"
        else:
            key_type = str(int.from_bytes(key_id_bytes, "little"))
        if match_byte == 0x00:
            result = "match_successful"
        elif match_byte == 0x01:
            result = "match_failed"
        elif match_byte == 0x02:
            result = "timeout"
        elif match_byte == 0x03:
            result = "low_quality_too_light_fuzzy"
        elif match_byte == 0x04:
            result = "insufficient_area"
        elif match_byte == 0x05:
            result = "skin_is_too_dry"
        elif match_byte == 0x06:
            result = "skin_is_too_wet"
        else:
            result = None

        fingerprint = True if match_byte == 0x00 else False

        # Update fingerprint binary sensor
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.FINGERPRINT,
            native_value=fingerprint,
            device_class=ExtendedBinarySensorDeviceClass.FINGERPRINT,
            name="Fingerprint",
        )
        # Update key_id sensor. The safe box does not follow the spec for the
        # key id here (e.g. 0100462000 for fingerprint 1), and the lock event
        # (obj000b) that comes with it already sets the correct key id.
        if device_type != "loock.safe.v1":
            device.update_sensor(
                key=ExtendedSensorDeviceClass.KEY_ID,
                name="Key id",
                device_class=ExtendedSensorDeviceClass.KEY_ID,
                native_value=key_type,
                native_unit_of_measurement=None,
            )
        # Fire Fingerprint action event
        if result:
            device.fire_event(
                key=EventDeviceKeys.FINGERPRINT,
                event_type=result,
                event_properties=None,
            )
    return {}


def obj0007(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Door"""
    door_byte = xobj[0]
    if door_byte == 0x00:
        # open the door
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.DOOR, True)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_STUCK,
            native_value=False,  # reset door stuck
            device_class=ExtendedBinarySensorDeviceClass.DOOR_STUCK,
            name="Door stuck",
        )
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.KNOCK_ON_THE_DOOR,
            native_value=False,  # reset knock on the door
            device_class=ExtendedBinarySensorDeviceClass.KNOCK_ON_THE_DOOR,
            name="Knock on the door",
        )
    elif door_byte == 0x01:
        # close the door
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.DOOR, False)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=False,  # reset door left open
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.PRY_THE_DOOR,
            native_value=False,  # reset pry the door
            device_class=ExtendedBinarySensorDeviceClass.PRY_THE_DOOR,
            name="Pry the door",
        )
        if device_type == "loock.safe.v1":
            # The safe never reports a lock action, it relocks when the door closes
            device.update_predefined_binary_sensor(BinarySensorDeviceClass.LOCK, False)
    elif door_byte == 0x02:
        # timeout, not closed
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.DOOR, True)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
    elif door_byte == 0x03:
        # knock on the door
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.DOOR, False)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.KNOCK_ON_THE_DOOR,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.KNOCK_ON_THE_DOOR,
            name="Knock on the door",
        )
    elif door_byte == 0x04:
        # pry the door
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.DOOR, True)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.PRY_THE_DOOR,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.PRY_THE_DOOR,
            name="Pry the door",
        )
    elif door_byte == 0x05:
        # door stuck
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.DOOR, False)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_STUCK,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.DOOR_STUCK,
            name="Door stuck",
        )
    return {}


def obj0008(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """armed away"""
    value = xobj[0] ^ 1
    device.update_binary_sensor(
        key=ExtendedBinarySensorDeviceClass.ARMED,
        native_value=bool(value),  # Armed away
        device_class=ExtendedBinarySensorDeviceClass.ARMED,
        name="Armed",
    )
    # Lift up door handle outside the door sends this event from DSL-C08.
    if device_type == "DSL-C08":
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.LOCK, bool(value)
        )
        # Fire Lock action event
        device.fire_event(
            key=EventDeviceKeys.LOCK,
            event_type="lock_outside_the_door",
            event_properties=None,
        )
        # # Update method sensor
        device.update_sensor(
            key=ExtendedSensorDeviceClass.LOCK_METHOD,
            name="Lock method",
            device_class=ExtendedSensorDeviceClass.LOCK_METHOD,
            native_value="manual",
            native_unit_of_measurement=None,
        )
    return {}


def obj0010(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Toothbrush"""
    if xobj[0] == 0:
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            native_value=True,  # Toothbrush On
            device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            name="Toothbrush",
        )
        if len(xobj) > 1:
            device.update_sensor(
                key=ExtendedSensorDeviceClass.COUNTER,
                name="Counter",
                native_unit_of_measurement=None,
                device_class=ExtendedSensorDeviceClass.COUNTER,
                native_value=xobj[1],
            )
    else:
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            native_value=False,  # Toothbrush Off
            device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            name="Toothbrush",
        )
        if len(xobj) > 1:
            device.update_sensor(
                key=ExtendedSensorDeviceClass.SCORE,
                name="Score",
                native_unit_of_measurement=None,
                device_class=ExtendedSensorDeviceClass.SCORE,
                native_value=xobj[1],
            )
    return {}


def obj000a(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Body Temperature"""
    if len(xobj) == 2:
        temp = T_STRUCT(xobj)[0]
        if temp:
            device.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS, temp / 100
            )
    return {}


def obj000b(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Lock"""
    if len(xobj) == 9:
        lock_action_int = xobj[0] & 0x0F
        lock_method_int = xobj[0] >> 4
        key_id = int.from_bytes(xobj[1:5], "little")
        short_key_id = key_id & 0xFFFF

        # Lock action (event) and lock method (sensor)
        if (
            lock_action_int not in BLE_LOCK_ACTION
            or lock_method_int not in BLE_LOCK_METHOD
        ):
            return {}
        lock_action = BLE_LOCK_ACTION[lock_action_int][2]
        lock_method = BLE_LOCK_METHOD[lock_method_int]

        # Some specific key_ids represent an error
        error = BLE_LOCK_ERROR.get(key_id)

        if not error:
            if key_id == 0x00000000:
                key_type = "administrator"
            elif key_id == 0xFFFFFFFF:
                key_type = "unknown operator"
            elif key_id == 0xDEADBEEF:
                key_type = "invalid operator"
            elif key_id <= 0x7FFFFFFF:
                # Bluetooth (up to 2147483647)
                key_type = f"Bluetooth key {key_id}"
            else:
                # All other key methods have only key ids up to 65536

                if key_id <= 0x8001FFFF:
                    key_type = f"Fingerprint key id {short_key_id}"
                elif key_id <= 0x8002FFFF:
                    key_type = f"Password key id {short_key_id}"
                elif key_id <= 0x8003FFFF:
                    key_type = f"Keys key id {short_key_id}"
                elif key_id <= 0x8004FFFF:
                    key_type = f"NFC key id {short_key_id}"
                elif key_id <= 0x8005FFFF:
                    key_type = f"Two-step verification key id {short_key_id}"
                elif key_id <= 0x8006FFFF:
                    key_type = f"Human face key id {short_key_id}"
                elif key_id <= 0x8007FFFF:
                    key_type = f"Finger veins key id {short_key_id}"
                elif key_id <= 0x8008FFFF:
                    key_type = f"Palm print key id {short_key_id}"
                else:
                    key_type = f"key id {short_key_id}"

        # Lock type and state
        # Lock type can be `lock` or for ZNMS17LM `lock`, `childlock` or `antilock`
        if device_type == "ZNMS17LM":
            # Lock type can be `lock`, `childlock` or `antilock`
            lock_type = BLE_LOCK_ACTION[lock_action_int][1]
        else:
            # Lock type can only be `lock` for other locks
            lock_type = "lock"
        lock_state = BLE_LOCK_ACTION[lock_action_int][0]

        # Update lock state
        if lock_type == "lock":
            device.update_predefined_binary_sensor(
                BinarySensorDeviceClass.LOCK, lock_state
            )
        elif lock_type == "childlock":
            device.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.CHILDLOCK,
                native_value=lock_state,
                device_class=ExtendedBinarySensorDeviceClass.CHILDLOCK,
                name="Childlock",
            )
        elif lock_type == "antilock":
            device.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.ANTILOCK,
                native_value=lock_state,
                device_class=ExtendedBinarySensorDeviceClass.ANTILOCK,
                name="Antilock",
            )
        else:
            return {}

        # Update key_id sensor
        device.update_sensor(
            key=ExtendedSensorDeviceClass.KEY_ID,
            name="Key id",
            device_class=ExtendedSensorDeviceClass.KEY_ID,
            native_value=key_type,
            native_unit_of_measurement=None,
        )
        # Fire Lock action event: see BLE_LOCK_ACTTION
        device.fire_event(
            key=EventDeviceKeys.LOCK,
            event_type=lock_action,
            event_properties=None,
        )
        # # Update method sensor: see BLE_LOCK_METHOD
        device.update_sensor(
            key=ExtendedSensorDeviceClass.LOCK_METHOD,
            name="Lock method",
            device_class=ExtendedSensorDeviceClass.LOCK_METHOD,
            native_value=lock_method.value,
            native_unit_of_measurement=None,
        )
        if error:
            # Fire event with the error: see BLE_LOCK_ERROR
            device.fire_event(
                key=EventDeviceKeys.ERROR,
                event_type=error,
                event_properties=None,
            )
    return {}


def obj000f(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Moving with light"""
    if len(xobj) == 3:
        illum = LIGHT_STRUCT(xobj + b"\x00")[0]
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.MOTION, True)
        if device_type in ["MJYD02YL", "RTCGQ02LM"]:
            # MJYD02YL:  1 - moving no light, 100 - moving with light
            # RTCGQ02LM: 0 - moving no light, 256 - moving with light
            device.update_predefined_binary_sensor(
                BinarySensorDeviceClass.LIGHT, bool(illum >= 100)
            )
        elif device_type == "CGPR1":
            # CGPR1:     moving, value is illumination in lux
            device.update_predefined_sensor(SensorLibrary.LIGHT__LIGHT_LUX, illum)
    return {}


def obj1001(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """button"""
    if len(xobj) != 3:
        return {}

    button_type, value, press_type = BUTTON_STRUCT(xobj)

    # button_type represents the pressed button or rubiks cube rotation direction
    remote_command = None
    fan_remote_command = None
    ven_fan_remote_command = None
    bathroom_remote_command = None
    cube_rotation = None

    one_btn_switch = False
    two_btn_switch_left = False
    two_btn_switch_right = False
    three_btn_switch_left = False
    three_btn_switch_middle = False
    three_btn_switch_right = False

    if button_type == 0:
        remote_command = "on"
        fan_remote_command = "fan"
        ven_fan_remote_command = "swing"
        bathroom_remote_command = "stop"
        one_btn_switch = True
        two_btn_switch_left = True
        three_btn_switch_left = True
        cube_rotation = "rotate_right"
    elif button_type == 1:
        remote_command = "off"
        fan_remote_command = "light"
        ven_fan_remote_command = "power"
        bathroom_remote_command = "air_exchange"
        two_btn_switch_right = True
        three_btn_switch_middle = True
        cube_rotation = "rotate_left"
    elif button_type == 2:
        remote_command = "brightness"
        fan_remote_command = "wind_speed"
        ven_fan_remote_command = "timer_60_minutes"
        bathroom_remote_command = "fan"
        two_btn_switch_left = True
        two_btn_switch_right = True
        three_btn_switch_right = True
    elif button_type == 3:
        remote_command = "plus"
        fan_remote_command = "color_temperature"
        ven_fan_remote_command = "increase_wind_speed"
        bathroom_remote_command = "increase_speed"
        three_btn_switch_left = True
        three_btn_switch_middle = True
    elif button_type == 4:
        remote_command = "M"
        fan_remote_command = "wind_mode"
        ven_fan_remote_command = "timer_30_minutes"
        bathroom_remote_command = "decrease_speed"
        three_btn_switch_middle = True
        three_btn_switch_right = True
    elif button_type == 5:
        remote_command = "min"
        fan_remote_command = "brightness"
        ven_fan_remote_command = "decrease_wind_speed"
        bathroom_remote_command = "dry"
        three_btn_switch_left = True
        three_btn_switch_right = True
    elif button_type == 6:
        bathroom_remote_command = "light"
        three_btn_switch_left = True
        three_btn_switch_middle = True
        three_btn_switch_right = True
    elif button_type == 7:
        bathroom_remote_command = "swing"
    elif button_type == 8:
        bathroom_remote_command = "heat"

    # press_type represents the type of press or rotate
    # for dimmers, buton_type is used to represent the type of press
    # for dimmers, value or button_type is used to represent the direction and number
    # of steps, number of presses or duration of long press
    button_press_type = "no_press"
    btn_switch_press_type = None
    dimmer_value: int = 0

    if press_type == 0:
        button_press_type = "press"
        btn_switch_press_type = "press"
    elif press_type == 1:
        button_press_type = "double_press"
        btn_switch_press_type = "long_press"
    elif press_type == 2:
        button_press_type = "long_press"
        btn_switch_press_type = "double_press"
    elif press_type == 3:
        if button_type == 0:
            button_press_type = "press"
            dimmer_value = value
        if button_type == 1:
            button_press_type = "long_press"
            dimmer_value = value
    elif press_type == 4:
        if button_type == 0:
            if value <= 127:
                button_press_type = "rotate_right"
                dimmer_value = value
            else:
                button_press_type = "rotate_left"
                dimmer_value = 256 - value
        elif button_type <= 127:
            button_press_type = "rotate_right_pressed"
            dimmer_value = button_type
        else:
            button_press_type = "rotate_left_pressed"
            dimmer_value = 256 - button_type
    elif press_type == 5:
        button_press_type = "press"
    elif press_type == 6:
        button_press_type = "long_press"

    # return device specific output
    if device_type in ["RTCGQ02LM", "YLAI003", "JTYJGD03MI", "SJWS01LM"]:
        # RTCGQ02LM, JTYJGD03MI, SJWS01LM: press
        # YLAI003: press, double_press or long_press
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type=button_press_type,
            event_properties=None,
        )
    elif device_type == "XMMF01JQD":
        # cube_rotation: rotate_left or rotate_right
        device.fire_event(
            key=EventDeviceKeys.CUBE,
            event_type=cube_rotation,
            event_properties=None,
        )
    elif device_type == "YLYK01YL":
        # Buttons: on, off, brightness, plus, min, M
        # Press types: press and long_press
        if remote_command == "on":
            device.update_predefined_binary_sensor(BinarySensorDeviceClass.POWER, True)
        elif remote_command == "off":
            device.update_predefined_binary_sensor(BinarySensorDeviceClass.POWER, False)
        device.fire_event(
            key=f"{str(EventDeviceKeys.BUTTON)}_{remote_command}",
            event_type=button_press_type,
            event_properties=None,
        )
    elif device_type == "YLYK01YL-FANCL":
        # Buttons: fan, light, wind_speed, wind_mode, brightness, color_temperature
        # Press types: press and long_press
        device.fire_event(
            key=f"{str(EventDeviceKeys.BUTTON)}_{fan_remote_command}",
            event_type=button_press_type,
            event_properties=None,
        )
    elif device_type == "YLYK01YL-VENFAN":
        # Buttons: swing, power, timer_30_minutes, timer_60_minutes,
        # increase_wind_speed, decrease_wind_speed
        # Press types: press and long_press
        device.fire_event(
            key=f"{str(EventDeviceKeys.BUTTON)}_{ven_fan_remote_command}",
            event_type=button_press_type,
            event_properties=None,
        )
    elif device_type == "YLYB01YL-BHFRC":
        # Buttons: heat, air_exchange, dry, fan, swing, decrease_speed, increase_speed,
        # stop or light
        # Press types: press and long_press
        device.fire_event(
            key=f"{str(EventDeviceKeys.BUTTON)}_{bathroom_remote_command}",
            event_type=button_press_type,
            event_properties=None,
        )
    elif device_type == "YLKG07YL/YLKG08YL":
        # Dimmer reports: press, long_press, rotate_left, rotate_right,
        # rotate_left_pressed  or rotate_right_pressed
        if button_press_type == "press":
            # it also reports how many times you pressed the dimmer.
            event_property = "number_of_presses"
        elif button_press_type == "long_press":
            # it also reports the duration (in seconds) you pressed the dimmer
            event_property = "duration"
        elif button_press_type in [
            "rotate_right",
            "rotate_left",
            "rotate_right_pressed",
            "rotate_left_pressed",
        ]:
            # it reports how far you rotate, measured in number of `steps`.
            event_property = "steps"
        else:
            event_property = None
        event_properties = parse_event_properties(
            event_property=event_property, value=dimmer_value
        )
        device.fire_event(
            key=EventDeviceKeys.DIMMER,
            event_type=button_press_type,
            event_properties=event_properties,
        )
    elif device_type == "K9B-1BTN":
        # Press types: press, double_press, long_press
        if one_btn_switch:
            device.fire_event(
                key=EventDeviceKeys.BUTTON,
                event_type=btn_switch_press_type,
                event_properties=None,
            )
    elif device_type == "K9B-2BTN":
        # Buttons: left and/or right
        # Press types: press, double_press, long_press
        # device can send button press of multiple buttons in one message
        if two_btn_switch_left:
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type=btn_switch_press_type,
                event_properties=None,
            )
        if two_btn_switch_right:
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type=btn_switch_press_type,
                event_properties=None,
            )
    elif device_type == "K9B-3BTN":
        # Buttons: left, middle and/or right
        # result can be press, double_press or long_press
        # device can send button press of multiple buttons in one message
        if three_btn_switch_left:
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type=btn_switch_press_type,
                event_properties=None,
            )
        if three_btn_switch_middle:
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_middle",
                event_type=btn_switch_press_type,
                event_properties=None,
            )
        if three_btn_switch_right:
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type=btn_switch_press_type,
                event_properties=None,
            )
    return {}


def obj1004(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Temperature"""
    if len(xobj) == 2:
        temp = T_STRUCT(xobj)[0]
        device.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, temp / 10)
    return {}


def obj1005(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Power on/off and Temperature"""
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.POWER, xobj[0])
    device.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, xobj[1])
    return {}


def obj1006(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Humidity"""
    if len(xobj) == 2:
        humi = H_STRUCT(xobj)[0]
        if device_type in ["LYWSD03MMC", "MHO-C401"]:
            # To handle jagged stair stepping readings from these sensors.
            # https://github.com/custom-components/ble_monitor/blob/ef2e3944b9c1a635208390b8563710d0eec2a945/custom_components/ble_monitor/sensor.py#L752
            # https://github.com/esphome/esphome/blob/c39f6d0738d97ecc11238220b493731ec70c701c/esphome/components/xiaomi_lywsd03mmc/xiaomi_lywsd03mmc.cpp#L44C14-L44C99
            # https://github.com/custom-components/ble_monitor/issues/7#issuecomment-595948254
            device.update_predefined_sensor(
                SensorLibrary.HUMIDITY__PERCENTAGE, int(humi / 10)
            )
        else:
            device.update_predefined_sensor(
                SensorLibrary.HUMIDITY__PERCENTAGE, humi / 10
            )
    return {}


def obj1007(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Illuminance"""
    if len(xobj) == 3:
        illum = ILL_STRUCT(xobj + b"\x00")[0]
        if device_type in ["MJYD02YL", "MCCGQ02HL"]:
            # 100 means light, else dark (0 or 1)
            # MCCGQ02HL might use obj1018 for light sensor, just added here to be sure.
            device.update_predefined_binary_sensor(
                BinarySensorDeviceClass.LIGHT, illum == 100
            )
        elif device_type in ["HHCCJCY01", "GCLS002"]:
            # illumination in lux
            device.update_predefined_sensor(SensorLibrary.LIGHT__LIGHT_LUX, illum)
    return {}


def obj1008(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Moisture"""
    device.update_predefined_sensor(SensorLibrary.MOISTURE__PERCENTAGE, xobj[0])
    return {}


def obj1009(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Conductivity"""
    if len(xobj) == 2:
        cond = CND_STRUCT(xobj)[0]
        device.update_predefined_sensor(SensorLibrary.CONDUCTIVITY__CONDUCTIVITY, cond)
    return {}


def obj1010(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Formaldehyde"""
    if len(xobj) == 2:
        fmdh = FMDH_STRUCT(xobj)[0]
        device.update_predefined_sensor(
            SensorLibrary.FORMALDEHYDE__CONCENTRATION_MILLIGRAMS_PER_CUBIC_METER,
            fmdh / 100,
        )
    return {}


def obj1012(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Power on/off"""
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.POWER, xobj[0])
    return {}


def obj1013(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Consumable (in percent)"""
    device.update_sensor(
        key=ExtendedSensorDeviceClass.CONSUMABLE,
        name="Consumable",
        native_unit_of_measurement=Units.PERCENTAGE,
        device_class=ExtendedSensorDeviceClass.CONSUMABLE,
        native_value=xobj[0],
    )
    return {}


def obj1014(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Moisture"""
    device.update_predefined_binary_sensor(
        BinarySensorDeviceClass.MOISTURE, xobj[0] > 0
    )
    return {}


def obj1015(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Smoke"""
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.SMOKE, xobj[0] > 0)
    return {}


def obj1017(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Time in seconds without motion"""
    if len(xobj) == 4:
        no_motion_time = M_STRUCT(xobj)[0]
        # seconds since last motion detected message
        # 0x1017 is sent 3 seconds after 0x000f, 5 seconds arter 0x1007
        # and at 60, 120, 300, 600, 1200 and 1800 seconds after last motion.
        # Anything <= 30 seconds is regarded motion detected in the MiHome app.
        if no_motion_time <= 30:
            device.update_predefined_binary_sensor(BinarySensorDeviceClass.MOTION, True)
        else:
            device.update_predefined_binary_sensor(
                BinarySensorDeviceClass.MOTION, False
            )
    return {}


def obj1018(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Light intensity"""
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.LIGHT, bool(xobj[0]))
    return {}


def obj1019(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Door/Window sensor"""
    open_obj = xobj[0]
    if open_obj == 0:
        # opened
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
    elif open_obj == 1:
        # closed
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, False)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=False,  # reset door left open
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
    elif open_obj == 2:
        # closing timeout
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
    elif open_obj == 3:
        # device reset (not implemented)
        return {}
    else:
        return {}
    return {}


def obj100a(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Battery"""
    batt = xobj[0]
    if device_type == "loock.safe.v1":
        # Not a coin cell, so the CR2032 voltage estimate below would be wrong
        device.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, batt)
        return {}
    if device_type in ["LYWSDCGQ", "CGDK3"]:
        # Those devices have a single AAA 1.5V battery
        volt = 0.8 + (1.6 - 0.8) * (batt / 100)
    else:
        # The rest has CR2032 3V battery
        volt = 2.2 + (3.1 - 2.2) * (batt / 100)
    device.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, batt)
    device.update_predefined_sensor(
        SensorLibrary.VOLTAGE__ELECTRIC_POTENTIAL_VOLT, volt
    )
    return {}


def obj100d(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Temperature and humidity"""
    if len(xobj) == 4:
        temp, humi = TH_STRUCT(xobj)
        device.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, temp / 10)
        device.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humi / 10)
    return {}


def obj100e(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Lock common attribute"""
    # https://iot.mi.com/new/doc/accesses/direct-access/embedded-development/ble/object-definition#%E9%94%81%E5%B1%9E%E6%80%A7
    if len(xobj) == 1:
        # Unlock by type on some devices
        if device_type == "DSL-C08":
            lock_attribute = int.from_bytes(xobj, "little")

            device.update_predefined_binary_sensor(
                BinarySensorDeviceClass.LOCK, bool(lock_attribute & 0x01 ^ 1)
            )
            device.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.CHILDLOCK,
                native_value=bool(lock_attribute >> 3 ^ 1),
                device_class=ExtendedBinarySensorDeviceClass.CHILDLOCK,
                name="Childlock",
            )
    return {}


def obj100f(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Door common attribute"""
    # https://iot.mi.com/new/doc/accesses/direct-access/embedded-development/ble/object-definition#%E9%97%A8%E5%B1%9E%E6%80%A7
    # 0x00 = door open, 0x01 = door closed, 0xFF = abnormal (ignored).
    # Only enabled for the Mi Smart Safe Box (loock.safe.v1) so far, which
    # repeats it about once a minute, so the door state survives a restart.
    if device_type == "loock.safe.v1" and len(xobj) == 1 and xobj[0] in (0x00, 0x01):
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.DOOR, xobj[0] == 0x00
        )
        if xobj[0] == 0x01:
            # The safe never reports a lock action, it relocks when the door closes
            device.update_predefined_binary_sensor(BinarySensorDeviceClass.LOCK, False)
    return {}


def obj101b(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Timeout no movement"""
    # https://iot.mi.com/new/doc/accesses/direct-access/embedded-development/ble/object-definition#%E9%80%9A%E7%94%A8%E5%B1%9E%E6%80%A7
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.MOTION, False)
    return {}


# MMC-T201 body temperature, as computed by the vendor app (MiaoMiaoCe "Meawow",
# predictor MMC_Algorithm_xp with its default parameters). t1 is the skin-side
# sensor, t2 the outer one; the difference estimates the heat lost to the outside.
MMC_T201_A = 110.975
MMC_T201_B = -4.86445
MMC_T201_C = 0.07764
MMC_T201_D = 0.454376
MMC_T201_MAX_DELTA = 1.5
# raw values from 0x7FF0 up are sensor error codes, not temperatures (the vendor
# app ignores 0x7FF0 and 0x7FFF; 0x7FF2 is sent by the outer sensor off-body)
MMC_T201_ERROR_FROM = 0x7FF0
# The app only predicts above the vertex of the quadratic (about 31.33 °C)
MMC_T201_PREDICT_FROM = -MMC_T201_B / (2 * MMC_T201_C)


def mmc_t201_body_temperature(temp1: float, temp2: float) -> float:
    """Body temperature from the MMC-T201 skin (temp1) and outer (temp2) sensors.

    Same formula as the vendor app. The app additionally limits the rise to
    0.3 °C per reading and the delta to 1.2 °C during the first five minutes;
    those depend on earlier readings and are left out here.
    """
    if temp2 < 0.001 or temp1 < MMC_T201_PREDICT_FROM:
        return temp1
    delta = min(temp1 - temp2, MMC_T201_MAX_DELTA)
    predicted = (
        MMC_T201_A
        + MMC_T201_B * temp1
        + MMC_T201_C * temp1 * temp1
        + MMC_T201_D * delta
    )
    return max(predicted, temp1)


def obj2000(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Body temperature"""
    if len(xobj) == 5:
        temp1, temp2, bat = TTB_STRUCT(xobj)
        if temp1 < MMC_T201_ERROR_FROM:
            if temp2 >= MMC_T201_ERROR_FROM:
                temp2 = 0  # no valid outer reading: skin temperature only
            device.update_predefined_sensor(
                SensorLibrary.TEMPERATURE__CELSIUS,
                mmc_t201_body_temperature(temp1 / 100, temp2 / 100),
            )
        device.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, bat)
    return {}


def obj3003(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Brushing"""
    result = {}
    start_obj = xobj[0]
    if start_obj == 0:
        # Start of brushing
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            native_value=True,  # Toothbrush On
            device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            name="Toothbrush",
        )
        # Start time has not been implemented
        start_time = struct.unpack("<L", xobj[1:5])[0]
        result["start time"] = datetime.datetime.fromtimestamp(
            start_time, tz=datetime.timezone.utc
        ).replace(tzinfo=None)
    elif start_obj == 1:
        # End of brushing
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            native_value=False,  # Toothbrush Off
            device_class=ExtendedBinarySensorDeviceClass.TOOTHBRUSH,
            name="Toothbrush",
        )
        # End time has not been implemented
        end_time = struct.unpack("<L", xobj[1:5])[0]
        result["end time"] = datetime.datetime.fromtimestamp(
            end_time, tz=datetime.timezone.utc
        ).replace(tzinfo=None)
    if len(xobj) == 6:
        device.update_sensor(
            key=ExtendedSensorDeviceClass.SCORE,
            name="Score",
            native_unit_of_measurement=None,
            device_class=ExtendedSensorDeviceClass.SCORE,
            native_value=xobj[5],
        )
    return result


# The following data objects are device specific.
# https://miot-spec.org/miot-spec-v2/instances?status=all
def obj4801(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Temperature"""
    temp = FLOAT_STRUCT(xobj)[0]
    device.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, round(temp, 1))
    return {}


def obj4802(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Humidity"""
    device.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, xobj[0])
    return {}


def obj4803(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Battery"""
    device.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, xobj[0])
    return {}


def obj4804(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Opening (state)"""
    opening_state = xobj[0]
    # State of the door/window, used in combination with obj4a12
    if opening_state == 1:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
    elif opening_state == 2:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, False)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=False,  # reset door left open
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            native_value=False,  # reset device forcibly removed
            device_class=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            name="Device forcibly removed",
        )
    return {}


def obj4805(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Illuminance in lux"""
    illum = FLOAT_STRUCT(xobj)[0]
    device.update_predefined_sensor(SensorLibrary.LIGHT__LIGHT_LUX, illum)
    return {}


def obj4806(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Moisture"""
    if len(xobj) != 1:
        return {}
    if device_type in (
        "SJWS02LM",
        "zhiee.flood.sj01",
    ):
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.MOISTURE,
            xobj[0] > 0,
            key="bottom_submersion",
            name="Bottom submersion",
        )
        return {}
    device.update_predefined_binary_sensor(
        BinarySensorDeviceClass.MOISTURE, xobj[0] > 0
    )
    return {}


def obj487b(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Top splash sensor state for Xiaomi Water Leak Sensor 2."""
    if len(xobj) == 1 and device_type == "SJWS02LM":
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.MOISTURE,
            xobj[0] > 0,
            key="top_splash",
            name="Top splash",
        )
    return {}


def obj4808(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Humidity"""
    humi = FLOAT_STRUCT(xobj)[0]
    device.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, round(humi, 1))
    return {}


def obj480c(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Door/Window state for zhiee.magnet.mc01 and similar devices."""
    if len(xobj) != 1:
        return {}
    state = xobj[0]
    if state == 0x00:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
    elif state == 0x01:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, False)
    return {}


def obj4818(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Time in seconds of no motion"""
    if len(xobj) == 2:
        (no_motion_time,) = struct.unpack("<H", xobj)
        # seconds since last motion detected message
        # 0 = motion detected
        # also send at 60, 120, 300, 600, 1200 and 1800 seconds after last motion.
        # Anything <= 30 seconds is regarded motion detected in the MiHome app.
        if no_motion_time <= 30:
            device.update_predefined_binary_sensor(BinarySensorDeviceClass.MOTION, True)
        else:
            device.update_predefined_binary_sensor(
                BinarySensorDeviceClass.MOTION, False
            )
    return {}


def obj483c(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Pressure Present State: uint8: 0 - No pressure, 1 - Pressure detected"""
    if len(xobj) != 1:
        return {}
    device.update_predefined_binary_sensor(
        BinarySensorDeviceClass.OCCUPANCY, xobj[0] > 0
    )
    return {}


def obj483d(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Pressure Present Duration in seconds"""
    if len(xobj) == 4:
        (duration,) = struct.unpack("<I", xobj)
        device.update_sensor(
            key=ExtendedSensorDeviceClass.PRESSURE_PRESENT_DURATION,
            name="Pressure present duration",
            native_unit_of_measurement=Units.TIME_SECONDS,
            device_class=ExtendedSensorDeviceClass.PRESSURE_PRESENT_DURATION,
            native_value=duration,
        )
    return {}


def obj483e(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Pressure Not Present Duration in seconds"""
    if len(xobj) == 4:
        (duration,) = struct.unpack("<I", xobj)
        device.update_sensor(
            key=ExtendedSensorDeviceClass.PRESSURE_NOT_PRESENT_DURATION,
            name="Pressure not present duration",
            native_unit_of_measurement=Units.TIME_SECONDS,
            device_class=ExtendedSensorDeviceClass.PRESSURE_NOT_PRESENT_DURATION,
            native_value=duration,
        )
    return {}


def obj484e(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """From miot-spec: occupancy-status: uint8: 0 - No One, 1 - Has One"""
    """Translate to: occupancy: bool: 0 - Clear, 1 - Detected"""
    if device_type == "XMOSB01XS":
        """Translate to: occupancy: bool: 0 - Clear, 1 - Detected, 2 - Clear"""
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.OCCUPANCY, xobj[0] == 1
        )
    else:
        """
        Translate to: occupancy: bool: 0 - Clear, 1 - Detected

        For Linptech ES3, the value also indicates the distance used to detect
        occupancy. The value of xobj[0] is an 8-bit bitmask, where the lowest
        bit represents a distance of 0–0.75 m, and each subsequent bit represents
        the next 0.75 m interval. The maximum detection distance is 6 m.
        """
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.OCCUPANCY, xobj[0] > 0
        )
    return {}


def obj4851(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """From miot-spec: has-someone-duration: uint8: 2 - 2 minutes, 5 - 5 minutes"""
    """Translate to: duration_detected: uint8: 2 - 2 minutes, 5 - 5 minutes"""
    device.update_sensor(
        key=ExtendedSensorDeviceClass.DURATION_DETECTED,
        name="Duration detected",
        native_unit_of_measurement=Units.TIME_MINUTES,
        device_class=ExtendedSensorDeviceClass.DURATION_DETECTED,
        native_value=xobj[0],
    )
    return {}


def obj4852(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """From miot-spec: no-one-duration: uint8: 2/5/10/30 - 2/5/10/30 minutes"""
    """Translate to: duration_cleared: uint8: 2/5/10/30 - 2/5/10/30 minutes"""
    device.update_sensor(
        key=ExtendedSensorDeviceClass.DURATION_CLEARED,
        name="Duration cleared",
        native_unit_of_measurement=Units.TIME_MINUTES,
        device_class=ExtendedSensorDeviceClass.DURATION_CLEARED,
        native_value=xobj[0],
    )
    return {}


def obj4a01(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Low Battery"""
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.BATTERY, xobj[0])
    return {}


def obj4a08(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Motion detected with Illuminance in lux"""
    (illum,) = struct.unpack("<f", xobj)
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.MOTION, True)
    device.update_predefined_sensor(SensorLibrary.LIGHT__LIGHT_LUX, illum)
    return {}


def obj4a0c(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Single press"""
    if device_type == "XMWS01XS":
        press = xobj[0]
        if press == 0:
            # left button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="press",
                event_properties=None,
            )
        elif press == 1:
            # right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="press",
                event_properties=None,
            )
    else:
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="press",
            event_properties=None,
        )

    return {}


def obj4a0d(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Double press"""
    if device_type == "XMWS01XS":
        press = xobj[0]
        if press == 0:
            # left button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="double_press",
                event_properties=None,
            )
        elif press == 1:
            # right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="double_press",
                event_properties=None,
            )
    else:
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="double_press",
            event_properties=None,
        )

    return {}


def obj4a0e(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Long press"""
    if device_type == "XMWS01XS":
        press = xobj[0]
        if press == 0:
            # left button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="long_press",
                event_properties=None,
            )
        elif press == 1:
            # right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="long_press",
                event_properties=None,
            )
    else:
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="long_press",
            event_properties=None,
        )

    return {}


def obj4a0f(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Device forcibly removed"""
    dev_forced = xobj[0]
    if dev_forced == 1:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            name="Device forcibly removed",
        )
    return {}


def obj4a12(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Opening (event)"""
    opening_state = xobj[0]
    # Opening event, used in combination with obj4804
    if opening_state == 1:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
    elif opening_state == 2:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, False)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=False,
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            native_value=False,  # reset device forcibly removed
            device_class=ExtendedBinarySensorDeviceClass.DEVICE_FORCIBLY_REMOVED,
            name="Device forcibly removed",
        )
    return {}


def obj4a13(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Button press (MS1BB(MI))"""
    press = xobj[0]
    if press == 1:
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="press",
            event_properties=None,
        )
    return {}


def obj4a1a(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Door left open"""
    if xobj[0] == 1:
        device.update_predefined_binary_sensor(BinarySensorDeviceClass.OPENING, True)
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            native_value=True,
            device_class=ExtendedBinarySensorDeviceClass.DOOR_LEFT_OPEN,
            name="Door left open",
        )
    return {}


def obj4a68(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Water alarm/clear event for Xiaomi Water Leak Sensor 2.

    The device does not always include its persistent 0x4806/0x487B state in
    the same advertisement, so these transition events also reconcile the two
    binary sensor values.
    """
    if len(xobj) != 1 or device_type != "SJWS02LM":
        return {}

    event_type = xobj[0]
    if event_type in (0, 1):
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.MOISTURE,
            event_type == 0,
            key="bottom_submersion",
            name="Bottom submersion",
        )
    elif event_type in (2, 3):
        device.update_predefined_binary_sensor(
            BinarySensorDeviceClass.MOISTURE,
            event_type == 2,
            key="top_splash",
            name="Top splash",
        )
    return {}


def obj4c01(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Temperature"""
    if len(xobj) == 4:
        temp = FLOAT_STRUCT(xobj)[0]
        device.update_predefined_sensor(
            SensorLibrary.TEMPERATURE__CELSIUS, round(temp, 2)
        )
    return {}


def obj4c02(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Humidity"""
    if len(xobj) == 1:
        humi = xobj[0]
        device.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humi)
    return {}


def obj4c03(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Battery"""
    device.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, xobj[0])
    return {}


def obj4c08(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Humidity"""
    if len(xobj) == 4:
        humi = FLOAT_STRUCT(xobj)[0]
        device.update_predefined_sensor(SensorLibrary.HUMIDITY__PERCENTAGE, humi)
    return {}


def obj4c14(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Mode"""
    mode = xobj[0]
    return {"mode": mode}


def obj4c1d(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """CO2"""
    if len(xobj) == 2:
        (co2,) = struct.unpack("<H", xobj)
        device.update_predefined_sensor(
            SensorLibrary.CO2__CONCENTRATION_PARTS_PER_MILLION, co2
        )
    return {}


def obj4e01(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Low Battery"""
    device.update_predefined_binary_sensor(BinarySensorDeviceClass.BATTERY, xobj[0])
    return {}


def obj4e0c(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Button press"""
    if device_type == "XMWXKG01YL":
        press = xobj[0]
        if press == 1:
            # left button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="press",
                event_properties=None,
            )
        elif press == 2:
            # right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="press",
                event_properties=None,
            )
        elif press == 3:
            # both left and right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="press",
                event_properties=None,
            )
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="press",
                event_properties=None,
            )
    elif device_type == "K9BB-1BTN":
        press = xobj[0]
        if press == 1:
            device.fire_event(
                key=EventDeviceKeys.BUTTON,
                event_type="press",
                event_properties=None,
            )
        elif press == 8:
            device.fire_event(
                key=EventDeviceKeys.BUTTON,
                event_type="long_press",
                event_properties=None,
            )
        elif press == 15:
            device.fire_event(
                key=EventDeviceKeys.BUTTON,
                event_type="double_press",
                event_properties=None,
            )
    elif device_type == "XMWXKG01LM":
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="press",
            event_properties=None,
        )
    return {}


def obj4e0d(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Double Press"""
    if device_type == "XMWXKG01YL":
        press = xobj[0]
        if press == 1:
            # left button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="double_press",
                event_properties=None,
            )
        elif press == 2:
            # right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="double_press",
                event_properties=None,
            )
        elif press == 3:
            # both left and right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="double_press",
                event_properties=None,
            )
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="double_press",
                event_properties=None,
            )
    elif device_type == "XMWXKG01LM":
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="double_press",
            event_properties=None,
        )
    return {}


def obj4e0e(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Long Press"""
    if device_type == "XMWXKG01YL":
        press = xobj[0]
        if press == 1:
            # left button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="long_press",
                event_properties=None,
            )
        elif press == 2:
            # right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="long_press",
                event_properties=None,
            )
        elif press == 3:
            # both left and right button
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_left",
                event_type="long_press",
                event_properties=None,
            )
            device.fire_event(
                key=f"{str(EventDeviceKeys.BUTTON)}_right",
                event_type="long_press",
                event_properties=None,
            )
    elif device_type == "XMWXKG01LM":
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="long_press",
            event_properties=None,
        )
    return {}


def obj4e1c(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Device reset"""
    return {"device reset": True}


def obj5003(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Battery"""
    device.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, xobj[0])
    return {}


def _update_occupancy_close_range(
    xobj: bytes, device: XiaomiBluetoothDeviceData
) -> dict[str, Any]:
    """Shared close-range occupancy binary sensor (0 - clear, >0 - detected)"""
    device.update_binary_sensor(
        key=BinarySensorDeviceClass.OCCUPANCY + "_close_range",
        native_value=xobj[0] > 0,
        device_class=BinarySensorDeviceClass.OCCUPANCY,
        name="Occupancy close range",
    )
    return {}


def obj5412(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """ES3 custom property: occupancy within the user-configured close-range
    distance (0 - clear, >0 - detected)"""
    if device_type != "ES3":
        return {}
    return _update_occupancy_close_range(xobj, device)


def obj5413(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Customized Property"""
    """ES5BB customized-property-2 same as occupancy-status"""
    if device_type != "ES5BB":
        return {}
    return _update_occupancy_close_range(xobj, device)


def obj5414(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Device mode (KSI and KSIBP, not used in HA)"""
    return {"mode": xobj[0]}


def obj5422(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Charging State"""
    if len(xobj) != 1:
        return {}
    if xobj[0] == 0:
        charging_state = "Charging"
    elif xobj[0] == 1:
        charging_state = "Not Charging"
    elif xobj[0] == 2:
        charging_state = "Full"
    else:
        charging_state = "Unknown"
    device.update_sensor(
        key=ExtendedSensorDeviceClass.CHARGING_STATE,
        device_class=ExtendedSensorDeviceClass.CHARGING_STATE,
        name="Charging State",
        native_value=charging_state,
        native_unit_of_measurement=None,
    )
    return {}


def obj560c(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Button press"""
    if device_type not in [
        "KS1",
        "KS1BP",
        "KS2BB",
        "AFWXKG220000",
        "lemesh.remote.ts00",
    ]:
        return {}
    if device_type in ["KS2BB", "AFWXKG220000", "lemesh.remote.ts00"]:
        button_key = EventDeviceKeys.BUTTON
    else:
        button = xobj[0]
        button_name = QUAD_BUTTON_TO_NAME.get(button)
        button_key = (
            f"{str(EventDeviceKeys.BUTTON)}_{button_name}"
            if button_name
            else EventDeviceKeys.BUTTON
        )

    device.fire_event(
        key=button_key,
        event_type="press",
        event_properties=None,
    )
    return {}


def obj560d(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Double button press"""
    if device_type not in [
        "KS1",
        "KS1BP",
        "KS2BB",
        "AFWXKG220000",
        "lemesh.remote.ts00",
    ]:
        return {}
    if device_type in ["KS2BB", "AFWXKG220000", "lemesh.remote.ts00"]:
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="double_press",
            event_properties=None,
        )
        return {}
    button = xobj[0]
    if button_name := QUAD_BUTTON_TO_NAME[button]:
        device.fire_event(
            key=f"{str(EventDeviceKeys.BUTTON)}_{button_name}",
            event_type="double_press",
            event_properties=None,
        )
    return {}


def obj560e(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Long button press"""
    if device_type not in [
        "KS1",
        "KS1BP",
        "KS2BB",
        "AFWXKG220000",
        "lemesh.remote.ts00",
    ]:
        return {}
    if device_type in ["KS2BB", "AFWXKG220000", "lemesh.remote.ts00"]:
        device.fire_event(
            key=EventDeviceKeys.BUTTON,
            event_type="long_press",
            event_properties=None,
        )
        return {}
    button = xobj[0]
    if button_name := QUAD_BUTTON_TO_NAME[button]:
        device.fire_event(
            key=f"{str(EventDeviceKeys.BUTTON)}_{button_name}",
            event_type="long_press",
            event_properties=None,
        )
    return {}


def obj4e16(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """
    Parser for Xiaomi Smart Scale S200 MJTZC02YM
    https://www.mi.com/global/product/xiaomi-smart-scale-s200/
    """

    if len(xobj) != 9:
        return {}

    profile_id, data, timestamp = struct.unpack("<BII", xobj)
    if data == 0:
        return {}

    weight_kg = data / 100.0
    device.update_predefined_sensor(SensorLibrary.MASS__MASS_KILOGRAMS, weight_kg)
    # The S200 only broadcasts this object once the weight is final.
    # It is reset to False by the following idle (no-object) advertisement.
    device.update_binary_sensor(
        key=ExtendedBinarySensorDeviceClass.STABILIZED,
        name="Stabilized",
        device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
        native_value=True,
    )
    device.update_sensor(
        key=ExtendedSensorDeviceClass.PROFILE_ID,
        name="Profile ID",
        device_class=ExtendedSensorDeviceClass.PROFILE_ID,
        native_unit_of_measurement=None,
        native_value=profile_id,
    )

    return {}


def obj5810(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Sleep State"""
    if len(xobj) != 1:
        return {}
    sleep_state = xobj[0] ^ 1
    device.update_binary_sensor(
        key=ExtendedBinarySensorDeviceClass.ASLEEP,
        native_value=sleep_state,
        device_class=ExtendedBinarySensorDeviceClass.ASLEEP,
        name="Asleep",
    )
    return {}


def obj6461(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Wearing State"""
    if len(xobj) != 1:
        return {}
    wearing_state = xobj[0] ^ 1
    device.update_binary_sensor(
        key=ExtendedBinarySensorDeviceClass.WEARING,
        native_value=wearing_state,
        device_class=ExtendedBinarySensorDeviceClass.WEARING,
        name="Wearing",
    )
    return {}


def obj6e16(
    xobj: bytes, device: XiaomiBluetoothDeviceData, device_type: str
) -> dict[str, Any]:
    """Body Composition Scale S400"""
    profile_id, data, _ = struct.unpack("<BII", xobj)
    mass = data & 0x7FF
    heart_rate = (data >> 11) & 0x7F
    impedance = data >> 18
    if mass == 0x7FF:
        # S400 Pro (MJTZC03YM) marks "no weight" with all mass bits set
        mass = 0

    device.update_sensor(
        key=ExtendedSensorDeviceClass.PROFILE_ID,
        name="Profile ID",
        device_class=ExtendedSensorDeviceClass.PROFILE_ID,
        native_unit_of_measurement=None,
        native_value=profile_id,
    )

    if mass == 0 and heart_rate == 0 and impedance == 0:
        # Person stepped off the scale → reset
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.STABILIZED,
            name="Stabilized",
            device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            native_value=False,
        )
        return {}

    if mass != 0:
        device.update_predefined_sensor(SensorLibrary.MASS__MASS_KILOGRAMS, mass / 10)
    if 0 < heart_rate < 127:
        device.update_sensor(
            key=ExtendedSensorDeviceClass.HEART_RATE,
            name="Heart Rate",
            device_class=ExtendedSensorDeviceClass.HEART_RATE,
            native_unit_of_measurement="bpm",
            native_value=heart_rate + 50,
        )

    if mass == 0 and heart_rate == 0:
        # Last packet → high frequency 250 kHz → impedance_high → stabilized
        device.update_sensor(
            key=ExtendedSensorDeviceClass.IMPEDANCE_HIGH,
            name="Impedance High",
            device_class=ExtendedSensorDeviceClass.IMPEDANCE_HIGH,
            native_unit_of_measurement=Units.OHM,
            native_value=impedance / 10,
        )
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.STABILIZED,
            name="Stabilized",
            device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            native_value=True,
        )
    elif impedance != 0:
        # Packet with weight → low frequency 50 kHz → impedance_low
        device.update_sensor(
            key=ExtendedSensorDeviceClass.IMPEDANCE_LOW,
            name="Impedance Low",
            device_class=ExtendedSensorDeviceClass.IMPEDANCE_LOW,
            native_unit_of_measurement=Units.OHM,
            native_value=impedance / 10,
        )
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.STABILIZED,
            name="Stabilized",
            device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            native_value=False,
        )
    else:
        # Packet with weight only → with socks → stabilized
        device.update_binary_sensor(
            key=ExtendedBinarySensorDeviceClass.STABILIZED,
            name="Stabilized",
            device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
            native_value=True,
        )

    return {}


# Dataobject dictionary
# {dataObject_id: (converter}
xiaomi_dataobject_dict = {
    0x0003: obj0003,
    0x0006: obj0006,
    0x0007: obj0007,
    0x0008: obj0008,
    0x0010: obj0010,
    0x000A: obj000a,
    0x000B: obj000b,
    0x000F: obj000f,
    0x1001: obj1001,
    0x1004: obj1004,
    0x1005: obj1005,
    0x1006: obj1006,
    0x1007: obj1007,
    0x1008: obj1008,
    0x1009: obj1009,
    0x1010: obj1010,
    0x1012: obj1012,
    0x1013: obj1013,
    0x1014: obj1014,
    0x1015: obj1015,
    0x1017: obj1017,
    0x1018: obj1018,
    0x1019: obj1019,
    0x100A: obj100a,
    0x100D: obj100d,
    0x100E: obj100e,
    0x100F: obj100f,
    0x101B: obj101b,
    0x2000: obj2000,
    0x3003: obj3003,
    0x4801: obj4801,
    0x4802: obj4802,
    0x4803: obj4803,
    0x4804: obj4804,
    0x4805: obj4805,
    0x4806: obj4806,
    0x4808: obj4808,
    0x480C: obj480c,
    0x4818: obj4818,
    0x483C: obj483c,
    0x483D: obj483d,
    0x483E: obj483e,
    0x484E: obj484e,
    0x4851: obj4851,
    0x4852: obj4852,
    0x487B: obj487b,
    0x4A01: obj4a01,
    0x4A08: obj4a08,
    0x4A0C: obj4a0c,
    0x4A0D: obj4a0d,
    0x4A0E: obj4a0e,
    0x4A0F: obj4a0f,
    0x4A12: obj4a12,
    0x4A13: obj4a13,
    0x4A1A: obj4a1a,
    0x4A68: obj4a68,
    0x4C01: obj4c01,
    0x4C02: obj4c02,
    0x4C03: obj4c03,
    0x4C08: obj4c08,
    0x4C14: obj4c14,
    0x4C1D: obj4c1d,
    0x4E01: obj4e01,
    0x4E16: obj4e16,
    0x4E1C: obj4e1c,
    0x4E0C: obj4e0c,
    0x4E0D: obj4e0d,
    0x4E0E: obj4e0e,
    0x5003: obj5003,
    0x5412: obj5412,
    0x5413: obj5413,
    0x5414: obj5414,
    0x5422: obj5422,
    0x560C: obj560c,
    0x560D: obj560d,
    0x560E: obj560e,
    0x5810: obj5810,
    0x6461: obj6461,
    0x6E16: obj6e16,
}


def decode_temps(packet_value: int) -> float:
    """Decode potential negative temperatures."""
    # https://github.com/Thrilleratplay/XiaomiWatcher/issues/2
    if packet_value & 0x800000:
        return float((packet_value ^ 0x800000) / -10000)
    return float(packet_value / 10000)


def decode_temps_probes(packet_value: int) -> float:
    """Filter potential negative temperatures."""
    if packet_value < 0:
        return 0.0
    return float(packet_value / 100)


# Product ids of devices that may send unencrypted MiBeacon frames with
# version < 2 (old firmware), which are otherwise ignored.
LEGACY_UNENCRYPTED_FRAME_DEVICE_IDS = {
    0x0153,  # YLYK01YL
}


# MiScale V2 frame (0x181B, 13 bytes): 0 flags (bit 0 lb, bit 2 under 10 kg),
# 1 flags (bit 1 impedance valid, bit 5 stabilized, bit 6 catty, bit 7 removed),
# 2-8 local clock (frozen while a weight is locked), 9-10 impedance or status
# code, 11-12 weight (kg * 200, lb or catty * 100)
SCALE_V2_IMPEDANCE_NO_CONTACT = 0xFFFD
SCALE_V2_MAX_CLOCK_DRIFT = 120  # seconds
SCALE_V2_UNITS = {"kg": 0, "lb": 1, "catty": 2}
SCALE_V2_FACTORY_CLOCK = datetime.datetime(1970, 1, 1)
SCALE_V2_MAX_UNIT_WRITES = 3  # failed writes before a unit request is dropped


def _scale_v2_measurement_status(
    impedance: int,
    mass: float,
    mass_stabilized: bool,
    mass_removed: bool,
    impedance_valid: bool,
    previous: str | None,
    weight_only: bool,
) -> str | None:
    """Return where a MiScale V2 measurement stands, None for idle frames.

    A no-contact code first seen on step-off means the person left early.
    """
    if impedance_valid:
        return "complete"
    if weight_only and (mass_stabilized or mass_removed):
        return "weight_only"
    if impedance == SCALE_V2_IMPEDANCE_NO_CONTACT:
        if mass_removed and previous in ("measuring_impedance", "interrupted"):
            return "interrupted"
        return "impedance_failed"
    if mass_removed:
        return "interrupted"
    if mass_stabilized:
        return "measuring_impedance"
    return "weighing" if mass > 0 else None


def _scale_v2_clock(raw: bytes) -> datetime.datetime | None:
    """Decode the MiScale V2 clock, None if never set (1970) or invalid."""
    try:
        clock = datetime.datetime(int.from_bytes(raw[:2], "little"), *raw[2:7])
    except ValueError:
        return None
    return clock if clock.year >= 2000 else None


def _scale_v2_clock_needs_sync(
    frame: bytes, last_poll: float | None, now: datetime.datetime
) -> bool:
    """Tell if a MiScale V2 step-off frame shows a clock to set.

    Only step-off frames: the scale stops broadcasting while connected.
    """
    if len(frame) != 13 or not frame[1] & 0x80:
        return False
    if last_poll is not None and last_poll < TIMEOUT_1HOUR:
        return False
    clock = _scale_v2_clock(frame[2:9])
    return clock is None or abs((clock - now).total_seconds()) > (
        SCALE_V2_MAX_CLOCK_DRIFT
    )


def _current_time_payload(now: datetime.datetime) -> bytes:
    """Build a Current Time (0x2A2B) value, as openScale writes it."""
    return now.year.to_bytes(2, "little") + bytes(
        [now.month, now.day, now.hour, now.minute, now.second, 0, 0, 1]
    )


class XiaomiBluetoothDeviceData(BluetoothData):
    """Data for Xiaomi BLE sensors."""

    def __init__(self, bindkey: bytes | None = None) -> None:
        super().__init__()
        self.set_bindkey(bindkey)

        # Data that we know how to parse but don't yet map to the SensorData model.
        self.unhandled: dict[str, Any] = {}

        # The type of encryption to expect, based on flags in the bluetooth
        # frame.
        self.encryption_scheme = EncryptionScheme.NONE

        # If true then we have used the provided encryption key to decrypt at least
        # one payload.
        # If false then we have either not seen an encrypted payload, the key is wrong
        # or encryption is not in use
        self.bindkey_verified = False

        # If True then the decryption has failed or has not been verified yet.
        # If False then the decryption has succeeded.
        self.decryption_failed = True

        # If this is True, then we have not seen an advertisement with a payload
        # Until we see a payload, we can't tell if this device is encrypted or not
        self.pending = True

        # The model of the device, known once we see a MiBeacon advertisement
        self.device_type: str | None = None

        # The last service_info we saw that had a payload
        # We keep this to help in reauth flows where we want to reprocess and old
        # value with a new bindkey.
        self.last_service_info: BluetoothServiceInfo | None = None

        # If this is True, the device is not sending advertisements
        # in a regular interval
        self.sleepy_device = False

        # MiScale V2
        self.is_scale_v2 = False
        self.scale_v2_unit: str | None = None
        self.scale_v2_requested_unit: str | None = None
        self.scale_v2_clock_sync_requested = False
        self.scale_v2_clock_reset_requested = False
        self.scale_v2_auto_clock_sync = True  # off after a clock reset
        self.scale_v2_live_step_off = False  # first step-off after a weighing
        # Time zone of the scale clock, None for the one of the process
        self.scale_v2_timezone: datetime.tzinfo | None = None
        self._scale_v2_loaded = False
        self._scale_v2_locked_weight: float | None = None
        self._scale_v2_unit_write_failures = 0
        self._scale_v2_status: str | None = None
        self._scale_v2_step_off_weight: float | None = None
        self._scale_v2_clock_due = False
        self._scale_v2_versions_read = False
        self._scale_v2_frame: bytes | None = None
        self._scale_v2_frame_at: datetime.datetime | None = None
        self._scale_v2_last_poll: datetime.datetime | None = None
        self._scale_v2_last_poll_error: str | None = None

    def set_bindkey(self, bindkey: bytes | None) -> None:
        """Set the bindkey."""
        if bindkey:
            if len(bindkey) == 12:
                # MiBeacon v2/v3 bindkey (requires 4 additional (fixed) bytes)
                bindkey = b"".join(
                    [bindkey[0:6], bytes.fromhex("8d3d3c97"), bindkey[6:]]
                )
            elif len(bindkey) == 16:
                self.cipher: AESCCM | None = AESCCM(bindkey, tag_length=4)
        else:
            self.cipher = None
        self.bindkey = bindkey

    def supported(self, data: BluetoothServiceInfo) -> bool:
        if not super().supported(data):
            return False
        return True

    def _start_update(self, service_info: BluetoothServiceInfo) -> None:
        """Update from BLE advertisement data."""
        _LOGGER.debug("Parsing Xiaomi BLE advertisement data: %s", service_info)

        for uuid, data in service_info.service_data.items():
            if uuid == SERVICE_MIBEACON:
                if self._parse_xiaomi(service_info, service_info.name, data):
                    self.last_service_info = service_info
            elif uuid == SERVICE_HHCCJCY10:
                if self._parse_hhcc(service_info, data):
                    self.last_service_info = service_info
            elif uuid == SERVICE_SCALE1:
                if self._parse_scale_v1(service_info, data):
                    self.last_service_info = service_info
            elif uuid == SERVICE_SCALE2:
                if self._parse_scale_v2(service_info, data):
                    self.last_service_info = service_info

    def _parse_hhcc(self, service_info: BluetoothServiceInfo, data: bytes) -> bool:
        """Parser for Pink version of HHCCJCY10."""
        if len(data) != 9:
            return False

        identifier = short_address(service_info.address)
        self.set_title(f"Plant Sensor {identifier} (HHCCJCY10)")
        self.set_device_name(f"Plant Sensor {identifier}")
        self.set_device_type("HHCCJCY10")
        self.set_device_manufacturer("HHCC Plant Technology Co. Ltd")

        xvalue_1 = data[0:3]
        moist, temp = struct.unpack(">BH", xvalue_1)
        self.update_predefined_sensor(SensorLibrary.TEMPERATURE__CELSIUS, temp / 10)
        self.update_predefined_sensor(SensorLibrary.MOISTURE__PERCENTAGE, moist)

        xvalue_2 = data[3:6]
        (illu,) = struct.unpack(">i", b"\x00" + xvalue_2)
        self.update_predefined_sensor(SensorLibrary.LIGHT__LIGHT_LUX, illu)

        xvalue_3 = data[6:9]
        batt, cond = struct.unpack(">BH", xvalue_3)
        self.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, batt)
        self.update_predefined_sensor(SensorLibrary.CONDUCTIVITY__CONDUCTIVITY, cond)

        return True

    def _parse_xiaomi(
        self, service_info: BluetoothServiceInfo, name: str, data: bytes
    ) -> bool:
        """Parser for Xiaomi sensors"""
        # check for adstruc length
        i = 5  # till Frame Counter
        msg_length = len(data)
        if msg_length < i:
            _LOGGER.debug("Invalid data length (initial check), adv: %s", data.hex())
            return False

        mac_readable = service_info.address
        source_mac = bytes.fromhex(mac_readable.replace(":", ""))

        # extract frame control bits
        frctrl = data[0] + (data[1] << 8)
        frctrl_mesh = (frctrl >> 7) & 1  # mesh device
        frctrl_version = frctrl >> 12  # version
        frctrl_auth_mode = (frctrl >> 10) & 3
        frctrl_solicited = (frctrl >> 9) & 1
        frctrl_registered = (frctrl >> 8) & 1
        frctrl_object_include = (frctrl >> 6) & 1
        frctrl_capability_include = (frctrl >> 5) & 1
        frctrl_mac_include = (frctrl >> 4) & 1  # check for MAC address in data
        frctrl_is_encrypted = (frctrl >> 3) & 1  # check for encryption being used
        frctrl_request_timing = frctrl & 1  # old version

        # Check that device is not of mesh type
        if frctrl_mesh != 0:
            _LOGGER.debug(
                "Device is a mesh type device, which is not supported. Data: %s",
                data.hex(),
            )
            return False

        # Check that version is 2 or higher. Some old-firmware devices (e.g. the
        # YLYK01YL remote) send unencrypted frames with version 0, which use the
        # same layout as version 2/3 and can be parsed as such.
        if frctrl_version < 2 and not (
            frctrl_is_encrypted == 0
            and data[2] + (data[3] << 8) in LEGACY_UNENCRYPTED_FRAME_DEVICE_IDS
        ):
            _LOGGER.debug(
                "Device is using old data format, which is not supported. Data: %s",
                data.hex(),
            )
            return False

        # Check that MAC in data is the same as the source MAC
        if frctrl_mac_include != 0:
            i += 6
            if msg_length < i:
                _LOGGER.debug("Invalid data length (in MAC check), adv: %s", data.hex())
                return False
            xiaomi_mac_reversed = data[5:11]
            xiaomi_mac = xiaomi_mac_reversed[::-1]
            if xiaomi_mac != source_mac:
                _LOGGER.debug(
                    "MAC address doesn't match data frame. Expected: %s, Got: %s",
                    to_mac(xiaomi_mac),
                    to_mac(source_mac),
                )
                return False
        else:
            xiaomi_mac = source_mac

        # determine the device type
        device_id = data[2] + (data[3] << 8)
        try:
            device = DEVICE_TYPES[device_id]
        except KeyError:
            _LOGGER.info(
                "BLE ADV from UNKNOWN Xiaomi device: MAC: %s, product_id: %s, ADV: %s",
                to_mac(source_mac),
                hex(device_id),
                data.hex(),
            )
            _LOGGER.debug(
                "Unknown Xiaomi device found. product_id: %s, Data: %s",
                hex(device_id),
                data.hex(),
            )
            return False

        device_type = device.model

        self.device_id = device_id
        self.device_type = device_type

        # set to True if the device is not sending regular BLE advertisements
        self.sleepy_device = device_type in SLEEPY_DEVICE_MODELS

        packet_id = data[4]

        sinfo = "MiVer: " + str(frctrl_version)
        sinfo += ", DevID: " + hex(device_id) + " : " + device_type
        sinfo += ", FnCnt: " + str(packet_id)
        if frctrl_request_timing != 0:
            sinfo += ", Request timing"
        if frctrl_registered != 0:
            sinfo += ", Registered and bound"
        else:
            sinfo += ", Not bound"
        if frctrl_solicited != 0:
            sinfo += ", Request APP to register and bind"
        if frctrl_auth_mode == 0:
            sinfo += ", Old version certification"
        elif frctrl_auth_mode == 1:
            sinfo += ", Safety certification"
        elif frctrl_auth_mode == 2:
            sinfo += ", Standard certification"

        # check for capability byte present
        if frctrl_capability_include != 0:
            i += 1
            if msg_length < i:
                _LOGGER.debug(
                    "Invalid data length (in capability check), adv: %s", data.hex()
                )
                return False
            capability_types = data[i - 1]
            sinfo += ", Capability: " + hex(capability_types)
            if (capability_types & 0x20) != 0:
                i += 1
                if msg_length < i:
                    _LOGGER.debug(
                        "Invalid data length (in capability type check), adv: %s",
                        data.hex(),
                    )
                    return False
                capability_io = data[i - 1]
                sinfo += ", IO: " + hex(capability_io)

        identifier = short_address(service_info.address)
        self.set_title(f"{device.name} {identifier} ({device.model})")
        self.set_device_name(f"{device.name} {identifier}")
        self.set_device_type(device.model)
        self.set_device_manufacturer(device.manufacturer)

        # check that data contains object
        if frctrl_object_include == 0:
            # data does not contain Object
            _LOGGER.debug("Advertisement doesn't contain payload, adv: %s", data.hex())
            # Scale idle packet (S200/S400) — reset stabilized
            if device_type in SCALE_MODELS_WITH_STABILIZED:
                self.update_binary_sensor(
                    key=ExtendedBinarySensorDeviceClass.STABILIZED,
                    name="Stabilized",
                    device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                    native_value=False,
                )
            return False

        self.pending = False

        # check for encryption
        if frctrl_is_encrypted != 0:
            sinfo += ", Encryption"
            firmware = "Xiaomi (MiBeacon V" + str(frctrl_version) + " encrypted)"
            if frctrl_version <= 3:
                self.encryption_scheme = EncryptionScheme.MIBEACON_LEGACY
                payload = self._decrypt_mibeacon_legacy(data, i, xiaomi_mac)
            else:
                self.encryption_scheme = EncryptionScheme.MIBEACON_4_5
                payload = self._decrypt_mibeacon_v4_v5(data, i, xiaomi_mac)
        else:  # No encryption
            # check minimum advertisement length with data
            firmware = "Xiaomi (MiBeacon V" + str(frctrl_version) + ")"
            sinfo += ", No encryption"
            if msg_length < i + 3:
                _LOGGER.debug(
                    "Invalid data length (in non-encrypted data), adv: %s",
                    data.hex(),
                )
                return False
            payload = data[i:]

        self.set_device_sw_version(firmware)

        if payload is not None:
            sinfo += ", Object data: " + payload.hex()
            # loop through parse_xiaomi payload
            payload_start = 0
            payload_length = len(payload)
            # assume that the data may have several values of different types
            while payload_length >= payload_start + 3:
                obj_typecode = payload[payload_start] + (
                    payload[payload_start + 1] << 8
                )
                obj_length = payload[payload_start + 2]
                next_start = payload_start + 3 + obj_length
                if payload_length < next_start:
                    # The payload segments are corrupted - if this is legacy encryption
                    # then the key is probably just wrong
                    # V4/V5 encryption has an authentication tag, so we don't apply the
                    # same restriction there.
                    if self.encryption_scheme == EncryptionScheme.MIBEACON_LEGACY:
                        if self.decryption_failed is True:
                            # we only ask for reautentification
                            # till the decryption has failed twice.
                            self.bindkey_verified = False
                        else:
                            self.decryption_failed = True
                    _LOGGER.debug(
                        "Invalid payload data length, payload: %s", payload.hex()
                    )
                    break
                this_start = payload_start + 3
                dobject = payload[this_start:next_start]
                if (
                    dobject
                    and obj_length != 0
                    or hex(obj_typecode) in OBJECTS_DEVICE_TYPE
                ):
                    resfunc = xiaomi_dataobject_dict.get(obj_typecode, None)
                    if resfunc:
                        try:
                            self.unhandled.update(resfunc(dobject, self, device_type))
                        except (IndexError, struct.error, ValueError) as err:
                            # A single malformed or truncated object must not
                            # abort parsing of the whole packet. This happens
                            # with corrupted frames or adverts from non-Xiaomi
                            # devices that reuse a registered product_id and
                            # carry an object whose declared length does not
                            # match what the decoder expects. Skip it and let
                            # any remaining objects in the payload parse.
                            _LOGGER.debug(
                                "%s, skipping malformed object 0x%x (data %s): %s",
                                sinfo,
                                obj_typecode,
                                dobject.hex(),
                                err,
                            )
                    else:
                        _LOGGER.info(
                            "%s, UNKNOWN dataobject in payload! Adv: %s",
                            sinfo,
                            data.hex(),
                        )
                payload_start = next_start

        return True

    def _parse_scale_v1(self, service_info: BluetoothServiceInfo, data: bytes) -> bool:
        if len(data) != 10:
            return False

        uuid16 = (data[3] << 8) | data[2]

        identifier = short_address(service_info.address)

        self.device_id = uuid16
        self.set_title(f"Mi Smart Scale ({identifier})")
        self.set_device_name(f"Mi Smart Scale ({identifier})")
        self.set_device_type("XMTZC01HM/XMTZC04HM")
        self.set_device_manufacturer("Xiaomi")
        self.pending = False
        self.sleepy_device = True

        control_byte = data[0]
        mass = float(int.from_bytes(data[1:3], byteorder="little"))

        mass_in_pounds = bool(int(control_byte & (1 << 0)))
        mass_in_catty = bool(int(control_byte & (1 << 4)))
        mass_in_kilograms = not mass_in_catty and not mass_in_pounds
        mass_stabilized = bool(int(control_byte & (1 << 5)))
        mass_removed = bool(int(control_byte & (1 << 7)))

        # Reset stabilization state when scale is empty / user steps off
        if mass == 0:
            self.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.STABILIZED,
                name="Stabilized",
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                native_value=False,
            )

        if mass_in_kilograms:
            # sensor advertises kg * 200
            mass /= 200
        elif mass_in_pounds:
            # sensor advertises lbs * 100, conversion to kg (1 lbs = 0.45359237 kg)
            mass *= 0.0045359237
        else:
            # sensor advertises catty * 100, conversion to kg (1 catty = 0.5 kg)
            mass *= 0.005

        self.update_predefined_sensor(
            SensorLibrary.MASS_NON_STABILIZED__MASS_KILOGRAMS, mass
        )

        # Handling stabilization sensor based on weight status
        if mass_stabilized and not mass_removed and mass > 0:
            self.update_predefined_sensor(SensorLibrary.MASS__MASS_KILOGRAMS, mass)
            self.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.STABILIZED,
                name="Stabilized",
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                native_value=True,
            )
        else:
            # Scale is measuring / not stabilized yet
            if mass > 0:
                self.update_binary_sensor(
                    key=ExtendedBinarySensorDeviceClass.STABILIZED,
                    name="Stabilized",
                    device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                    native_value=False,
                )

        return True

    def _parse_scale_v2(self, service_info: BluetoothServiceInfo, data: bytes) -> bool:
        if len(data) != 13:
            return False

        uuid16 = (data[3] << 8) | data[2]

        identifier = short_address(service_info.address)

        self.device_id = uuid16
        self.set_title(f"Mi Body Composition Scale ({identifier})")
        self.set_device_name(f"Mi Body Composition Scale ({identifier})")
        self.set_device_type("XMTZC02HM/XMTZC05HM/NUN4049CN")
        self.set_device_manufacturer("Xiaomi")
        self.pending = False
        self.sleepy_device = True
        self.is_scale_v2 = True
        # Only a frame that follows a different one is live, not a cached one
        self._scale_v2_frame_at = (
            self._scale_v2_now()
            if self._scale_v2_frame is not None and data != self._scale_v2_frame
            else None
        )
        self._scale_v2_frame = data

        control_bytes = data[:2]
        # skip bytes containing date and time
        impedance = int.from_bytes(data[9:11], byteorder="little")
        mass = raw_mass = float(int.from_bytes(data[11:13], byteorder="little"))

        # Decode control bytes
        control_flags = "".join([bin(byte)[2:].zfill(8) for byte in control_bytes])

        mass_in_pounds = bool(int(control_flags[7]))
        mass_in_catty = bool(int(control_flags[9]))
        mass_in_kilograms = not mass_in_catty and not mass_in_pounds
        mass_stabilized = bool(int(control_flags[10]))
        mass_removed = bool(int(control_flags[8]))
        impedance_valid = bool(int(control_flags[14])) and 0 < impedance < 0xFF00
        self.scale_v2_unit = (
            "lb" if mass_in_pounds else "catty" if mass_in_catty else "kg"
        )
        if self.scale_v2_requested_unit == self.scale_v2_unit:
            self.scale_v2_requested_unit = None

        # A step-off after a full measurement repeats its weight and impedance
        completed_mass = (
            mass if mass_removed and mass_stabilized and impedance_valid else 0.0
        )
        if mass_removed:
            # Other step-off frames carry a junk weight
            self._scale_v2_step_off_weight = mass
            mass = 0.0
        elif mass == self._scale_v2_step_off_weight and not mass_stabilized:
            # Wake-up frame repeating the junk weight: a weighing starts
            self._scale_v2_step_off_weight = None
            self.scale_v2_live_step_off = False
            return True
        else:
            self._scale_v2_step_off_weight = None

        self.scale_v2_live_step_off = mass_removed and self._scale_v2_loaded
        self._scale_v2_loaded = not mass_removed and mass > 0

        # Reset stabilization state when scale is empty / user steps off
        if mass == 0:
            self.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.STABILIZED,
                name="Stabilized",
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                native_value=False,
            )

        def to_kilograms(raw: float) -> float:
            if mass_in_kilograms:
                # sensor advertises kg * 200
                return raw / 200
            if mass_in_pounds:
                # sensor advertises lbs * 100, conversion to kg (1 lbs = 0.45359237 kg)
                return raw * 0.0045359237
            # sensor advertises catty * 100, conversion to kg (1 catty = 0.5 kg)
            return raw * 0.005

        mass = to_kilograms(mass)

        self.update_predefined_sensor(
            SensorLibrary.MASS_NON_STABILIZED__MASS_KILOGRAMS, mass
        )

        # Handling stabilization sensor based on weight status
        if mass_stabilized and not mass_removed and mass > 0:
            self.update_predefined_sensor(SensorLibrary.MASS__MASS_KILOGRAMS, mass)
            if impedance_valid:
                self.update_predefined_sensor(SensorLibrary.IMPEDANCE__OHM, impedance)
            if clock := _scale_v2_clock(data[2:9]):
                self._scale_v2_locked_weight = raw_mass
                self.update_predefined_sensor(
                    SensorLibrary.TIMESTAMP__NONE, self._scale_v2_aware(clock)
                )
            else:
                self._scale_v2_clear_timestamp()

            self.update_binary_sensor(
                key=ExtendedBinarySensorDeviceClass.STABILIZED,
                name="Stabilized",
                device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                native_value=True,
            )
        elif completed_mass:
            self.update_predefined_sensor(
                SensorLibrary.MASS__MASS_KILOGRAMS, to_kilograms(completed_mass)
            )
            self.update_predefined_sensor(SensorLibrary.IMPEDANCE__OHM, impedance)
            # The clock runs again on step-off: keep the time of the locked
            # frame only if it was this weighing's
            if completed_mass != self._scale_v2_locked_weight:
                self._scale_v2_clear_timestamp()
        else:
            # Scale is measuring / not stabilized yet
            if mass > 0:
                self.update_binary_sensor(
                    key=ExtendedBinarySensorDeviceClass.STABILIZED,
                    name="Stabilized",
                    device_class=ExtendedBinarySensorDeviceClass.STABILIZED,
                    native_value=False,
                )

        status = _scale_v2_measurement_status(
            impedance,
            mass,
            mass_stabilized,
            mass_removed,
            impedance_valid,
            self._scale_v2_status,
            bool(control_bytes[0] & 0x04),
        )
        if status is not None:
            self._scale_v2_status = status
            self.update_sensor(
                key=ExtendedSensorDeviceClass.MEASUREMENT_STATUS,
                name="Measurement Status",
                device_class=ExtendedSensorDeviceClass.MEASUREMENT_STATUS,
                native_unit_of_measurement=None,
                native_value=status,
            )

        return True

    def _decrypt_mibeacon_v4_v5(
        self, data: bytes, i: int, xiaomi_mac: bytes
    ) -> bytes | None:
        """decrypt MiBeacon v4/v5 encrypted advertisements"""
        # check for minimum length of encrypted advertisement
        if len(data) < i + 9:
            _LOGGER.debug("Invalid data length (for decryption), adv: %s", data.hex())
            return None

        if not self.bindkey:
            self.bindkey_verified = False
            _LOGGER.debug("Encryption key not set and adv is encrypted")
            return None

        if not self.bindkey or len(self.bindkey) != 16:
            self.bindkey_verified = False
            _LOGGER.error("Encryption key should be 16 bytes (32 characters) long")
            return None

        nonce = b"".join([xiaomi_mac[::-1], data[2:5], data[-7:-4]])
        associated_data = b"\x11"
        mic = data[-4:]
        encrypted_payload = data[i:-7]

        assert self.cipher is not None  # nosec
        # decrypt the data
        try:
            decrypted_payload = self.cipher.decrypt(
                nonce, encrypted_payload + mic, associated_data
            )
        except InvalidTag as error:
            if self.decryption_failed is True:
                # we only ask for reautentification till
                # the decryption has failed twice.
                self.bindkey_verified = False
            else:
                self.decryption_failed = True
            _LOGGER.warning("Decryption failed: %s", error)
            _LOGGER.debug("mic: %s", mic.hex())
            _LOGGER.debug("nonce: %s", nonce.hex())
            _LOGGER.debug("encrypted payload: %s", encrypted_payload.hex())
            return None
        if decrypted_payload is None:
            self.bindkey_verified = False
            _LOGGER.error(
                "Decryption failed for %s, decrypted payload is None",
                to_mac(xiaomi_mac),
            )
            return None
        self.decryption_failed = False
        self.bindkey_verified = True
        return decrypted_payload

    def _decrypt_mibeacon_legacy(
        self, data: bytes, i: int, xiaomi_mac: bytes
    ) -> bytes | None:
        """decrypt MiBeacon v2/v3 encrypted advertisements"""
        # check for minimum length of encrypted advertisement
        if len(data) < i + 7:
            _LOGGER.debug("Invalid data length (for decryption), adv: %s", data.hex())
            return None

        if not self.bindkey:
            self.bindkey_verified = False
            _LOGGER.debug("Encryption key not set and adv is encrypted")
            return None

        if len(self.bindkey) != 16:
            self.bindkey_verified = False
            _LOGGER.error("Encryption key should be 12 bytes (24 characters) long")
            return None

        nonce = b"".join([data[0:5], data[-4:-1], xiaomi_mac[::-1][:-1]])
        encrypted_payload = data[i:-4]
        # cryptography can't decrypt a message without authentication
        # so we have to use Cryptodome
        associated_data = b"\x11"
        cipher = AES.new(self.bindkey, AES.MODE_CCM, nonce=nonce, mac_len=4)
        cipher.update(associated_data)

        assert cipher is not None  # nosec
        # decrypt the data
        # note that V2/V3 encryption will often pass the decryption process with a
        # wrong encryption key, resulting in useless data, and we won't be able
        # to verify this, as V2/V3 encryption does not use a tag to verify
        # the decrypted data. This will be filtered as wrong data length
        # during the conversion of the payload to sensor data.
        try:
            decrypted_payload = cipher.decrypt(encrypted_payload)
        except ValueError as error:
            self.bindkey_verified = False
            _LOGGER.warning("Decryption failed: %s", error)
            _LOGGER.debug("nonce: %s", nonce.hex())
            _LOGGER.debug("encrypted payload: %s", encrypted_payload.hex())
            return None
        if decrypted_payload is None:
            self.bindkey_verified = False
            _LOGGER.warning(
                "Decryption failed for %s, decrypted payload is None",
                to_mac(xiaomi_mac),
            )
            return None
        self.bindkey_verified = True
        return decrypted_payload

    def poll_needed(
        self, service_info: BluetoothServiceInfo, last_poll: float | None
    ) -> bool:
        """
        This is called every time we get a service_info for a device. It means the
        device is working and online. If 24 hours has passed, it may be a good
        time to poll the device.
        """
        if self.pending:
            # Never need to poll if we are pending as we don't even know what
            # kind of device we are
            return False

        scale_v2_frame = service_info.service_data.get(SERVICE_SCALE2)
        if scale_v2_frame is not None:
            if not self.scale_v2_live_step_off:
                return False
            self._scale_v2_clock_due = (
                self.scale_v2_auto_clock_sync
                and _scale_v2_clock_needs_sync(
                    scale_v2_frame, last_poll, self._scale_v2_now()
                )
            )
            versions_due = not self._scale_v2_versions_read and (
                last_poll is None or last_poll > TIMEOUT_1HOUR
            )
            return (
                self.scale_v2_change_pending or self._scale_v2_clock_due or versions_due
            )

        if self.device_id not in [0x03BC, 0x0098]:
            return False

        return not last_poll or last_poll > TIMEOUT_1DAY

    async def async_poll(self, ble_device: BLEDevice) -> SensorUpdate:
        """
        Poll the device to retrieve any values we can't get from passive listening.
        """
        if self.device_id in [0x03BC, 0x0098]:
            client = await establish_connection(
                BleakClient, ble_device, ble_device.address
            )
            try:
                battery_char = client.services.get_characteristic(
                    CHARACTERISTIC_BATTERY
                )
                payload = await client.read_gatt_char(battery_char)
            finally:
                await client.disconnect()

            self.set_device_sw_version(payload[2:].decode("utf-8"))
            self.update_predefined_sensor(SensorLibrary.BATTERY__PERCENTAGE, payload[0])
        elif self.is_scale_v2:
            await self._async_poll_scale_v2(ble_device)

        return self._finish_update()

    @property
    def supports_set_time(self) -> bool:
        """Return True if the time of the device can be set with async_set_time."""
        return self.device_type in SET_TIME_DEVICE_MODELS

    async def async_set_time(
        self, ble_device: BLEDevice, dt: datetime.datetime
    ) -> None:
        """
        Connect to the device and set its clock to `dt`.

        `dt` must be timezone aware: the device shows the time in that time zone.
        The time it takes to connect is added to `dt` before the write.
        """
        if not self.supports_set_time:
            raise NotImplementedError(
                f"Setting the time is not supported for {self.device_type}"
            )
        await async_set_lywsd02_time(ble_device, dt)

    def _scale_v2_now(self) -> datetime.datetime:
        """Return the wall time the scale clock should show."""
        return datetime.datetime.now(self.scale_v2_timezone).replace(tzinfo=None)

    def _scale_v2_aware(self, clock: datetime.datetime) -> datetime.datetime:
        """Attach the scale time zone to a decoded clock."""
        if self.scale_v2_timezone is None:
            return clock.astimezone()
        return clock.replace(tzinfo=self.scale_v2_timezone)

    def _scale_v2_clear_timestamp(self) -> None:
        """Drop the time of an earlier weighing, so it is not paired with this one."""
        if self._scale_v2_locked_weight is not None:
            self._scale_v2_locked_weight = None
            self.update_predefined_sensor(SensorLibrary.TIMESTAMP__NONE, None)

    def scale_v2_diagnostics(self) -> dict[str, Any]:
        """Return the MiScale V2 state behind the next connection, no weights."""
        frame = self._scale_v2_frame
        clock = drift = None
        if frame is not None:
            clock = "{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}".format(
                int.from_bytes(frame[2:4], "little"), *frame[4:9]
            )
            decoded = _scale_v2_clock(frame[2:9])
            # The clock is frozen while a weight is locked
            running = not frame[1] & 0x20 or frame[1] & 0x80
            if decoded and running and self._scale_v2_frame_at:
                drift = round((decoded - self._scale_v2_frame_at).total_seconds())
        last_poll = self._scale_v2_last_poll
        return {
            "unit": self.scale_v2_unit,
            "requested_unit": self.scale_v2_requested_unit,
            "clock_sync_requested": self.scale_v2_clock_sync_requested,
            "clock_reset_requested": self.scale_v2_clock_reset_requested,
            "auto_clock_sync": self.scale_v2_auto_clock_sync,
            "change_pending": self.scale_v2_change_pending,
            "loaded": self._scale_v2_loaded,
            "measurement_status": self._scale_v2_status,
            "versions_read": self._scale_v2_versions_read,
            "clock_sync_due": self._scale_v2_clock_due,
            "clock": clock,
            "clock_drift_seconds": drift,
            "last_poll": last_poll.isoformat() if last_poll else None,
            "last_poll_error": self._scale_v2_last_poll_error,
        }

    @property
    def scale_v2_change_pending(self) -> bool:
        """Return True if a change waits for the next step-off."""
        return (
            self.scale_v2_clock_sync_requested
            or self.scale_v2_clock_reset_requested
            or self.scale_v2_requested_unit is not None
        )

    def request_scale_v2_clock_sync(self) -> None:
        """Set the clock on the next step-off and resume the automatic sync."""
        self.scale_v2_clock_sync_requested = True
        self.scale_v2_clock_reset_requested = False
        self.scale_v2_auto_clock_sync = True

    def request_scale_v2_clock_reset(self) -> None:
        """Reset the clock to 1970 on the next step-off, pause the automatic sync."""
        self.scale_v2_clock_reset_requested = True
        self.scale_v2_clock_sync_requested = False
        self.scale_v2_auto_clock_sync = False

    def request_scale_v2_unit(self, unit: str) -> None:
        """Switch the display unit on the next step-off."""
        if unit not in SCALE_V2_UNITS:
            raise ValueError(f"Unknown scale unit {unit}")
        self.scale_v2_requested_unit = None if unit == self.scale_v2_unit else unit
        self._scale_v2_unit_write_failures = 0

    async def _async_poll_scale_v2(self, ble_device: BLEDevice) -> None:
        """Write pending clock and unit changes, read the versions.

        Only a failed clock write fails the poll. A request made while the
        poll runs stays pending for the next one.
        """
        errors: list[str] = []
        try:
            client = await establish_connection(
                BleakClient, ble_device, ble_device.address
            )
            try:
                await self._async_write_scale_v2_clock(client)
                await self._async_write_scale_v2_unit(client, errors)
                await self._async_read_scale_v2_versions(client, errors)
            finally:
                try:
                    await client.disconnect()
                except Exception as err:  # keep the result of the poll
                    _LOGGER.debug("%s: disconnect failed: %s", ble_device.address, err)
        except Exception as err:
            errors.insert(0, f"{type(err).__name__}: {err}")
            raise
        finally:
            self._scale_v2_last_poll_error = "; ".join(errors) or None
            self._scale_v2_last_poll = datetime.datetime.now().astimezone()

    async def _async_write_scale_v2_clock(self, client: BleakClient) -> None:
        reset = self.scale_v2_clock_reset_requested
        if reset or self.scale_v2_clock_sync_requested or self._scale_v2_clock_due:
            # Chosen once connected, so the connection time is not lost
            when = SCALE_V2_FACTORY_CLOCK if reset else self._scale_v2_now()
            await client.write_gatt_char(
                CHARACTERISTIC_CURRENT_TIME, _current_time_payload(when), response=True
            )
            # Clear only what was written: the other request stays pending
            if reset:
                self.scale_v2_clock_reset_requested = False
            else:
                self.scale_v2_clock_sync_requested = False
        self._scale_v2_clock_due = False

    async def _async_write_scale_v2_unit(
        self, client: BleakClient, errors: list[str]
    ) -> None:
        if not (unit := self.scale_v2_requested_unit):
            return
        try:
            # Settled by the next broadcast, which reports the unit
            await client.write_gatt_char(
                CHARACTERISTIC_SCALE2_CONFIG,
                bytes([0x06, 0x04, 0x00, SCALE_V2_UNITS[unit]]),
                response=True,
            )
        except (BleakError, asyncio.TimeoutError) as err:
            self._scale_v2_unit_write_failures += 1
            errors.append(f"unit write: {type(err).__name__}: {err}")
            if self._scale_v2_unit_write_failures >= SCALE_V2_MAX_UNIT_WRITES:
                # Give up rather than connect after every weighing
                self.scale_v2_requested_unit = None
                self._scale_v2_unit_write_failures = 0
        else:
            self._scale_v2_unit_write_failures = 0

    async def _async_read_scale_v2_versions(
        self, client: BleakClient, errors: list[str]
    ) -> None:
        read = 0
        for uuid, setter in (
            (CHARACTERISTIC_SOFTWARE_REVISION, self.set_device_sw_version),
            (CHARACTERISTIC_HARDWARE_REVISION, self.set_device_hw_version),
        ):
            try:
                value = await client.read_gatt_char(uuid)
            except (BleakError, asyncio.TimeoutError) as err:
                errors.append(f"read {uuid[4:8]}: {type(err).__name__}: {err}")
                continue
            setter(value.decode("utf-8", errors="replace").strip("\x00 "))
            read += 1
        # Retried on a later step-off until both are read
        self._scale_v2_versions_read = read == 2
