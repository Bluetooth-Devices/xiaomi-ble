"""Constants for Xiaomi BLE advertisements."""

from enum import Enum

from sensor_state_data import BaseDeviceClass

TIMEOUT_1DAY = 86400
TIMEOUT_1HOUR = 3600

SERVICE_MIBEACON = "0000fe95-0000-1000-8000-00805f9b34fb"
SERVICE_HHCCJCY10 = "0000fd50-0000-1000-8000-00805f9b34fb"
SERVICE_SCALE1 = "0000181d-0000-1000-8000-00805f9b34fb"
SERVICE_SCALE2 = "0000181b-0000-1000-8000-00805f9b34fb"

# This characteristic contains the current battery level for a HHCCJCY01
# as well as the firmware version
CHARACTERISTIC_BATTERY = "00001a02-0000-1000-8000-00805f9b34fb"

# Writing to this characteristic sets the time on a LYWSD02 / LYWSD02MMC clock
CHARACTERISTIC_LYWSD02_TIME = "ebe0ccb7-7a0a-4b0c-8a1a-6ff2997da3a6"

# MiScale V2: Current Time, revisions and the vendor settings (unit)
CHARACTERISTIC_CURRENT_TIME = "00002a2b-0000-1000-8000-00805f9b34fb"
CHARACTERISTIC_HARDWARE_REVISION = "00002a27-0000-1000-8000-00805f9b34fb"
CHARACTERISTIC_SOFTWARE_REVISION = "00002a28-0000-1000-8000-00805f9b34fb"
CHARACTERISTIC_SCALE2_CONFIG = "00001542-0000-3512-2118-0009af100700"


class EncryptionScheme(Enum):
    """Encryption Schemes for Xiaomi MiBeacon."""

    # No encryption is needed to use this device
    NONE = "none"

    # 12 byte encryption key expected
    MIBEACON_LEGACY = "mibeacon_legacy"

    # 16 byte encryption key expected
    MIBEACON_4_5 = "mibeacon_4_5"


class ExtendedBinarySensorDeviceClass(BaseDeviceClass):
    """Device class for additional binary sensors (compared to sensor-state-data)."""

    # On means armed (away), Off means disarmed
    ARMED = "armed"

    # On means asleep, Off means awake
    ASLEEP = "asleep"

    # On means door left open, Off means door closed
    DEVICE_FORCIBLY_REMOVED = "device_forcibly_removed"

    # On means door left open, Off means door closed
    DOOR_LEFT_OPEN = "door_left_open"

    # On means door stuck, Off means clear
    DOOR_STUCK = "door_stuck"

    # On means fingerprint Ok, Off means fingerprint Not Ok
    FINGERPRINT = "fingerprint"

    # On means door someone knocking on the door, Off means no knocking
    KNOCK_ON_THE_DOOR = "knock_on_the_door"

    # On means door pried, Off means door not pried
    PRY_THE_DOOR = "pry_the_door"

    # On means measurement stabilized, Off means measuring or stepped off
    STABILIZED = "stabilized"

    # On means toothbrush On, Off means toothbrush Off
    TOOTHBRUSH = "toothbrush"

    # On means wearing, Off means not wearing
    WEARING = "wearing"

    # On means antilock turned On, Off means antilOck turned Off
    ANTILOCK = "antilock"

    # On means childlock Turned On, Off means childlock turned Off
    CHILDLOCK = "childlock"


class ExtendedSensorDeviceClass(BaseDeviceClass):
    """Device class for additional sensors (compared to sensor-state-data)."""

    # Charging State
    CHARGING_STATE = "charging_state"

    # Consumable
    CONSUMABLE = "consumable"

    # Toothbrush counter
    COUNTER = "counter"

    # Key id
    KEY_ID = "key_id"

    # Lock method
    LOCK_METHOD = "lock_method"

    # Toothbrush score
    SCORE = "score"

    # Has-Someone-Duration
    DURATION_DETECTED = "duration_detected"

    # No-One-Duration
    DURATION_CLEARED = "duration_cleared"

    # Low frequency impedance 50 kHz
    IMPEDANCE_LOW = "impedance_low"

    # High frequency impedance 250 kHz
    IMPEDANCE_HIGH = "impedance_high"

    # Heart rate
    HEART_RATE = "heart_rate"

    # User profile id
    PROFILE_ID = "profile_id"

    # Pressure Present Duration
    PRESSURE_PRESENT_DURATION = "pressure_present_duration"

    # Pressure Not Present Duration
    PRESSURE_NOT_PRESENT_DURATION = "pressure_not_present_duration"

    # Progress of a body composition scale measurement
    MEASUREMENT_STATUS = "measurement_status"
