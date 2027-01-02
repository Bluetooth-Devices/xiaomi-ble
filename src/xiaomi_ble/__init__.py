"""Parser for Xiaomi BLE advertisements.

This file is shamlessly copied from the following repository:
https://github.com/Ernst79/bleparser/blob/c42ae922e1abed2720c7fac993777e1bd59c0c93/package/bleparser/Xiaomi.py

MIT License applies.
"""

from __future__ import annotations

from sensor_state_data import (
    DeviceClass,
    DeviceKey,
    SensorDescription,
    SensorDeviceInfo,
    SensorUpdate,
    SensorValue,
    Units,
)

from .cloud import (
    XiaomiCloudBLEDevice,
    XiaomiCloudCaptchaRequiredException,
    XiaomiCloudException,
    XiaomiCloudInvalidAuthenticationException,
    XiaomiCloudInvalidPasswordException,
    XiaomiCloudInvalidUsernameException,
    XiaomiCloudTokenFetch,
    XiaomiCloudTwoFactorAuthenticationException,
)
from .devices import SET_TIME_DEVICE_MODELS, SLEEPY_DEVICE_MODELS
from .parser import EncryptionScheme, XiaomiBluetoothDeviceData

__version__ = "1.31.0"

__all__ = [
    "SET_TIME_DEVICE_MODELS",
    "SLEEPY_DEVICE_MODELS",
    "EncryptionScheme",
    "XiaomiBluetoothDeviceData",
    "SensorDescription",
    "SensorDeviceInfo",
    "DeviceClass",
    "DeviceKey",
    "SensorUpdate",
    "SensorDeviceInfo",
    "SensorValue",
    "Units",
    "XiaomiCloudBLEDevice",
    "XiaomiCloudCaptchaRequiredException",
    "XiaomiCloudException",
    "XiaomiCloudInvalidAuthenticationException",
    "XiaomiCloudInvalidPasswordException",
    "XiaomiCloudInvalidUsernameException",
    "XiaomiCloudTokenFetch",
    "XiaomiCloudTwoFactorAuthenticationException",
]
