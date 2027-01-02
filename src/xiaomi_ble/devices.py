import dataclasses


@dataclasses.dataclass
class DeviceEntry:
    name: str
    model: str
    manufacturer: str = "Xiaomi"


DEVICE_TYPES: dict[int, DeviceEntry] = {
    0x613D: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="qjiang.sensor_ht.002",
        manufacturer="RSH",
    ),
    0x0C3C: DeviceEntry(
        name="Alarm Clock",
        model="CGC1",
    ),
    0x0576: DeviceEntry(
        name="3-in-1 Alarm Clock",
        model="CGD1",
    ),
    0x066F: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="CGDK2",
    ),
    0x0347: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="CGG1",
    ),
    0x0B48: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="CGG1-ENCRYPTED",
    ),
    0x03D6: DeviceEntry(
        name="Door/Window Sensor",
        model="CGH1",
    ),
    0x78D1: DeviceEntry(
        name="Door/Window Sensor",
        model="MC-COMM",
    ),
    0x0A83: DeviceEntry(
        name="Motion/Light Sensor",
        model="CGPR1",
    ),
    0x03BC: DeviceEntry(
        name="Grow Care Garden",
        model="GCLS002",
    ),
    0x0098: DeviceEntry(
        name="Plant Sensor",
        model="HHCCJCY01",
    ),
    0x015D: DeviceEntry(
        name="Smart Flower Pot",
        model="HHCCPOT002",
    ),
    0x02DF: DeviceEntry(
        name="Formaldehyde Sensor",
        model="JQJCY01YM",
    ),
    0x0997: DeviceEntry(
        name="Smoke Detector",
        model="JTYJGD03MI",
    ),
    0x1568: DeviceEntry(
        name="Switch (single button)",
        model="K9B-1BTN",
    ),
    0x1569: DeviceEntry(
        name="Switch (double button)",
        model="K9B-2BTN",
    ),
    0x0DFD: DeviceEntry(
        name="Switch (triple button)",
        model="K9B-3BTN",
    ),
    0x1C10: DeviceEntry(
        name="Switch (single button)",
        model="K9BB-1BTN",
    ),
    0x3A61: DeviceEntry(
        name="Switch (quadruple button)",
        model="KS1",
    ),
    0x3E17: DeviceEntry(
        name="Switch (quadruple button)",
        model="KS1BP",
    ),
    0x1889: DeviceEntry(
        name="Door/Window Sensor",
        model="MS1BB(MI)",
    ),
    0x2AEB: DeviceEntry(
        name="Motion Sensor",
        model="HS1BB(MI)",
    ),
    0x3F0F: DeviceEntry(name="Flood and Rain Sensor", model="RS1BB(MI)"),
    0x3F4C: DeviceEntry(
        name="Seat Pressure Sensor",
        model="PS1BB",
        manufacturer="Linptech",
    ),
    0x01AA: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="LYWSDCGQ",
    ),
    0x045B: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="LYWSD02",
    ),
    0x16E4: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="LYWSD02MMC",
    ),
    0x2542: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="LYWSD02MMC",
    ),
    0x055B: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="LYWSD03MMC",
    ),
    0x2832: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MJWSD05MMC",
    ),
    0x4C47: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MJWSD05MMC",
    ),
    0x55B5: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MJWSD06MMC",
    ),
    0x5BEA: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MJWSD06MMC",
    ),
    0x9AB9: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MJWSD07MMC",
    ),
    0x5DB1: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MBS17",
    ),
    0x7712: DeviceEntry(
        name="Water Leak Sensor",
        model="zhiee.flood.sj01",
    ),
    0x78DB: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="ESM787",
        manufacturer="Yanmi",
    ),
    0x098B: DeviceEntry(
        name="Door/Window Sensor",
        model="MCCGQ02HL",
    ),
    0x06D3: DeviceEntry(
        name="Alarm Clock",
        model="MHO-C303",
    ),
    0x0387: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="MHO-C401",
    ),
    0x07F6: DeviceEntry(
        name="Nightlight",
        model="MJYD02YL",
    ),
    0x04E9: DeviceEntry(
        name="Door Lock",
        model="MJZNMSQ01YD",
    ),
    0x00DB: DeviceEntry(
        name="Baby Thermometer",
        model="MMC-T201-1",
    ),
    0x0391: DeviceEntry(
        name="Body Thermometer",
        model="MMC-W505",
    ),
    0x03DD: DeviceEntry(
        name="Nightlight",
        model="MUE4094RT",
    ),
    0x0489: DeviceEntry(
        name="Smart Toothbrush",
        model="M1S-T500",
    ),
    0x0806: DeviceEntry(
        name="Smart Toothbrush",
        model="T700",
    ),
    0x1790: DeviceEntry(
        name="Smart Toothbrush",
        model="T700",
    ),
    0x0A8D: DeviceEntry(
        name="Motion Sensor",
        model="RTCGQ02LM",
    ),
    0x3531: DeviceEntry(
        name="Motion Sensor",
        model="XMPIRO2SXS",
    ),
    0x4C60: DeviceEntry(
        name="Motion Sensor",
        model="XMPIRO2GSXS",
    ),
    0x4683: DeviceEntry(
        name="Occupancy Sensor",
        model="XMOSB01XS",
    ),
    0x0863: DeviceEntry(
        name="Flood Detector",
        model="SJWS01LM",
    ),
    0x6375: DeviceEntry(
        name="Water Leak Sensor 2",
        model="SJWS02LM",
    ),
    0x045C: DeviceEntry(
        name="Smart Kettle",
        model="V-SK152",
    ),
    0x040A: DeviceEntry(
        name="Mosquito Repellent",
        model="WX08ZM",
    ),
    0x04E1: DeviceEntry(
        name="Magic Cube",
        model="XMMF01JQD",
    ),
    0x1203: DeviceEntry(
        name="Thermometer",
        model="XMWSDJ04MMC",
    ),
    0x1949: DeviceEntry(
        name="Switch (double button)",
        model="XMWXKG01YL",
    ),
    0x2387: DeviceEntry(
        name="Button",
        model="XMWXKG01LM",
    ),
    0x098C: DeviceEntry(
        name="Door Lock",
        model="XMZNMST02YD",
    ),
    0x09B0: DeviceEntry(
        name="Safe Box",
        model="loock.safe.v1",
    ),
    0x0599: DeviceEntry(
        name="Door Lock",
        model="MJZNMS03LM",
    ),
    0x0784: DeviceEntry(
        name="Door Lock",
        model="XMZNMS04LM",
    ),
    0x0E39: DeviceEntry(
        name="Door Lock",
        model="XMZNMS08LM",
    ),
    0x07BF: DeviceEntry(
        name="Wireless Switch",
        model="YLAI003",
    ),
    0x38BB: DeviceEntry(
        name="Wireless Switch",
        model="PTX_YK1_QMIMB",
    ),
    0x5149: DeviceEntry(
        name="Wireless Switch",
        model="lemesh.remote.ts00",
        manufacturer="LeMesh",
    ),
    0x78A3: DeviceEntry(
        name="Wireless Switch",
        model="AFWXKG220000",
        manufacturer="LineHope",
    ),
    0x0153: DeviceEntry(
        name="Remote Control",
        model="YLYK01YL",
    ),
    0x068E: DeviceEntry(
        name="Fan Remote Control",
        model="YLYK01YL-FANCL",
    ),
    0x04E6: DeviceEntry(
        name="Ventilator Fan Remote Control",
        model="YLYK01YL-VENFAN",
    ),
    0x03BF: DeviceEntry(
        name="Bathroom Heater Remote",
        model="YLYB01YL-BHFRC",
    ),
    0x03B6: DeviceEntry(
        name="Dimmer Switch",
        model="YLKG07YL/YLKG08YL",
    ),
    0x0083: DeviceEntry(
        name="Smart Kettle",
        model="YM-K1501",
    ),
    0x0113: DeviceEntry(
        name="Smart Kettle",
        model="YM-K1501EU",
    ),
    0x069E: DeviceEntry(
        name="Door Lock",
        model="ZNMS16LM",
    ),
    0x069F: DeviceEntry(
        name="Door Lock",
        model="ZNMS17LM",
    ),
    0x0380: DeviceEntry(
        name="Door Lock",
        model="DSL-C08",
    ),
    0x11C2: DeviceEntry(
        name="Door Lock",
        model="Lockin-SV40",
    ),
    0x0DE7: DeviceEntry(
        name="Odor Eliminator",
        model="SU001-T",
    ),
    0x30D9: DeviceEntry(
        name="Body Composition Scale",
        model="MJTZC01YM",
    ),
    0x3BD5: DeviceEntry(
        name="Body Composition Scale",
        model="MJTZC01YM",
    ),
    0x45C9: DeviceEntry(
        name="Smart Scale S200",
        model="MJTZC02YM",
    ),
    0x48CF: DeviceEntry(
        name="Body Composition Scale",
        model="MJTZC01YM",
    ),
    0x4C04: DeviceEntry(
        name="Smart Scale S200",
        model="MJTZC02YM",
    ),
    0x4D36: DeviceEntry(
        name="Smart Scale S200",
        model="MJTZC02YM",
    ),
    0x4DCB: DeviceEntry(
        name="Smart Scale S200",
        model="MJTZC02YM",
    ),
    0x4B05: DeviceEntry(
        name="Body Composition Scale",
        model="MJTZC03YM",
    ),
    0x78BD: DeviceEntry(
        name="Body Composition Scale",
        model="MJTZC03YM",
    ),
    0x4FC2: DeviceEntry(
        name="Body Composition Scale",
        model="MJTZC01YM",
    ),
    0x4F59: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="CGDK3",
    ),
    0x50FB: DeviceEntry(
        name="Human Presence Sensor",
        model="ES3",
        manufacturer="Linptech",
    ),
    0x520B: DeviceEntry(
        name="Temperature/Humidity Sensor with Button",
        model="KS2BB",
        manufacturer="Linptech",
    ),
    0x5968: DeviceEntry(
        name="Switch (double button)",
        model="XMWS01XS",
    ),
    0x59FA: DeviceEntry(
        name="Smart Band 10",
        model="M2457B1",
    ),
    0x59FB: DeviceEntry(
        name="Smart Band 10 NFC",
        model="M2456B1",
    ),
    0x59FC: DeviceEntry(
        name="Smart Band 10 Ceramic Edition",
        model="M2456B1",
    ),
    0x6188: DeviceEntry(
        name="Smart Band 10 Glimmer Edition",
        model="M2456B1",
    ),
    0x6A0F: DeviceEntry(
        name="Human Presence Sensor",
        model="ES5BB",
        manufacturer="Linptech",
    ),
    0x6BDF: DeviceEntry(
        name="CO2 Monitor Lite",
        model="MHO-H413",
        manufacturer="ZenMeasure",
    ),
    0x6C4F: DeviceEntry(
        name="Temperature/Humidity Sensor",
        model="ptkj.sensor_ht.t1",
        manufacturer="ProTap",
    ),
    0x6E57: DeviceEntry(
        name="Switch (double button)",
        model="XMWS01XS",
    ),
    0x8C98: DeviceEntry(
        name="Body Composition Scale 4 Pro",
        model="MJTZC05YM",
    ),
}


SLEEPY_DEVICE_MODELS = {
    "CGH1",
    "ES3",
    "KS2BB",
    "MC-COMM",
    "ES5BB",
    "PS1BB",
    "JTYJGD03MI",
    "MCCGQ02HL",
    "MS1BB(MI)",
    "RTCGQ02LM",
    "MMC-W505",
    "RS1BB(MI)",
    "SJWS02LM",
    "XMOSB01XS",
    "MJTZC01YM",
    "MJTZC02YM",
    "MJTZC03YM",
    "MJTZC05YM",
    "HS1BB(MI)",
    "XMPIRO2SXS",
    "XMPIRO2GSXS",
    "M2456B1",
    "M2457B1",
    "zhiee.flood.sj01",
    "MHO-H413",
    "lemesh.remote.ts00",
}


# Clocks that accept the current time over a GATT connection
SET_TIME_DEVICE_MODELS = {
    "LYWSD02",
    "LYWSD02MMC",
}

SCALE_MODELS_WITH_STABILIZED = {
    "MJTZC01YM",  # Smart Scale S400
    "MJTZC02YM",  # Smart Scale S200
    "MJTZC03YM",  # Smart Scale S400
    "MJTZC05YM",  # Body Composition Scale 4 Pro
}
