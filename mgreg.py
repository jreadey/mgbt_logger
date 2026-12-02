"""
mgreg.py — shared register-ID decoder for the MG Master LV BLE protocol.

See README.md "Findings" for how this was reverse-engineered. Frame types:

    0x80  [0x80][regId.L][regId.H][data, little-endian]
          single register value, matches VREG/MGREG IDs from MG's public
          Master LV Communication Guide where applicable.

    0x82  [0x82][regId.L][regId.H][module idx][3 reserved][...]
          per-module data (BLE-only, not in the public CAN docs). Two
          known shapes: an 8x uint16 cell-voltage array (regId 0x1932),
          and a "[value: uint16][2 reserved][cell index][4 trailing bytes]"
          shape used for per-module voltage/temperature extremes.

Every decoder here returns a Frame with both a raw numeric `value` (for
programmatic use) and a human-readable `text` (for display).
"""
import struct
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Frame:
    reg_id: int
    name: Optional[str]
    text: str = ""
    value: Optional[float] = None       # primary numeric value, if scalar
    module: Optional[int] = None        # module index, for 0x82 frames
    cells: Optional[tuple] = None       # 8-tuple of mV, for cell-array frames
    cell_index: Optional[int] = None    # which cell, for extreme frames
    extra: dict = field(default_factory=dict)


# ---- low-level struct decoders: payload bytes -> (raw_value or None) ----
def _sn16(d, na=0x7FFF):
    if len(d) < 2:
        return None
    v = struct.unpack_from("<h", d)[0]
    return None if v == na else v


def _un16(d, na=0xFFFF):
    if len(d) < 2:
        return None
    v = struct.unpack_from("<H", d)[0]
    return None if v == na else v


def _sn32(d, na=None):
    if len(d) < 4:
        return None
    v = struct.unpack_from("<i", d)[0]
    return None if (na is not None and v == na) else v


def _un32(d, na=0xFFFFFFFF):
    if len(d) < 4:
        return None
    v = struct.unpack_from("<I", d)[0]
    return None if v == na else v


def _un8(d, na=0xFF):
    if len(d) < 1:
        return None
    v = d[0]
    return None if v == na else v


def _flags32_text(v, names):
    on = [names[b] for b in range(32) if (v >> b) & 1 and b < len(names) and names[b]]
    return f"0x{v:08x}  [{', '.join(on) if on else '-'}]"


STATUS_FLAGS_2100 = [
    "Charged", "Almost charged", "Discharged", "Almost discharged",
    "Charging", "Discharging", "Balancing", "Main contactor closed",
    "Main contactor closed", "Alarm over voltage", "Warning over voltage",
    "Alarm under voltage", "Warning under voltage", "Warning high charge current",
    "Warning high discharge current", "Alarm over temp", "Warning over temp",
    "Warning under temp charge", "Alarm under temp charge", "Warning under temp discharge",
    "Alarm under temp discharge", "Low SOC (<20%)", "Alarm under temp", "",
    "Alarm hardware failure", "Allowed to charge", "Allowed to discharge", "",
    "", "Alarm high current", "Warning cell imbalance", "Warning service requested",
]

SYS_STATUS1_2140 = [
    "Initializing", "Operational", "DC-bus connected", "Warning", "Failure",
    "Updating batteries", "Reset requested", "Input1", "Input2", "Input3",
    "Relay active", "", "", "", "Contactor close req", "Contactor opening",
    "DC-Bus Pre-Charging", "Charged", "Discharged", "Cell balancing",
    "Almost charged", "Almost discharged", "Charging allowed", "Discharging allowed",
    "Charging over temp", "Discharging over temp", "Charging under temp",
    "Discharging under temp", "Terminal over temp", "Contactor over temp",
]

# regId -> (name, raw_decoder, scale, unit). Covers scalar VREG/MGREG
# registers, public and private (private ones confirmed by live
# correlation against the MG Connect app -- see README "Findings").
SCALAR_REGISTERS = {
    0xED8D: ("Voltage (DC Ch1)", _sn16, 0.01, "V"),
    0xED8F: ("Current (DC Ch1)", _sn16, 0.1, "A"),
    0x0FFF: ("State of Charge", _un16, 0.01, "%"),
    0x0FFE: ("Time to go", _un16, 1, "min"),
    0x0371: ("BMS State", _un8, 1, ""),
    0x2101: ("BMS Error", _un8, 1, ""),
    0x034E: ("Programmable relay state", _un8, 1, ""),
    0x1000: ("Battery installed capacity", _un16, 1, "Ah"),
    0x0390: ("Battery charge voltage limit", _un32, 0.01, "V"),
    0x0391: ("DC charge current limit", _un32, 0.1, "A"),
    0x0392: ("DC discharge voltage limit", _un32, 0.01, "V"),
    0x0393: ("Battery discharge current limit", _un32, 0.1, "A"),
    0x037A: ("Output Voltage", _un32, 0.01, "V"),
    0x48EE: ("System Voltage", _sn32, 0.001, "V"),
    0x931A: ("System Current", _sn32, 0.001, "A"),
    0xDCDD: ("State of Charge", _un8, 1, "%"),
    0xE3A7: ("Number of battery modules", _un8, 1, ""),
}

# regId -> (name, names-list) for 32-bit bitflag registers (text only).
FLAG_REGISTERS = {
    0x2100: ("Status flags", STATUS_FLAGS_2100),
    0x2140: ("System Status external 1", SYS_STATUS1_2140),
    0x2141: ("System Status external 2", ["Combined standby", "Combined monitoring", "Service mode", "Combined operational"]),
    0x2142: ("System warning external 1", []),
    0x2143: ("System warning external 2", []),
    0x2144: ("System failure external 1", []),
    0x2145: ("System failure external 2", []),
}

# regId -> (name, kind) for the two-value min/max registers (text only).
MINMAX_REGISTERS = {
    0x0385: ("Cell Volt min/max", 0.01, "V"),
    0x0386: ("Cell Temp min/max", 0.01, "K"),
}

CELL_VOLTAGE_TYPE = 0x82
CELL_VOLTAGE_REG = 0x1932

MODULE_EXTREMES = {
    0x6D45: ("Lowest cell voltage", "mV"),
    0x984C: ("Highest cell voltage", "mV"),
    0x682D: ("Highest cell temperature", "deg C"),
    0x988B: ("Lowest cell temperature", "deg C"),
}


def decode(data: bytes) -> Optional[Frame]:
    """Decode one raw BLE notify frame (bytes) into a Frame, or None."""
    if len(data) < 3:
        return None
    reg_id = data[1] | (data[2] << 8)

    if data[0] == CELL_VOLTAGE_TYPE and reg_id == CELL_VOLTAGE_REG and len(data) >= 23:
        module = data[3]
        cells = struct.unpack_from("<8H", data, 7)
        text = ", ".join(f"{c}mV" for c in cells)
        return Frame(reg_id, f"Cell voltages (module {module})", text,
                     module=module, cells=cells)

    if data[0] == CELL_VOLTAGE_TYPE and reg_id in MODULE_EXTREMES and len(data) >= 16:
        name, unit = MODULE_EXTREMES[reg_id]
        value = struct.unpack_from("<H", data, 7)[0]
        cell_index = data[11]
        module = data[3]
        return Frame(reg_id, name, f"{value} {unit} (cell index {cell_index})",
                     value=value, module=module, cell_index=cell_index)

    if data[0] == CELL_VOLTAGE_TYPE:
        return Frame(reg_id, None)

    if data[0] != 0x80:
        return None

    payload = data[3:]

    if reg_id in SCALAR_REGISTERS:
        name, decoder, scale, unit = SCALAR_REGISTERS[reg_id]
        raw = decoder(payload)
        if raw is None:
            return Frame(reg_id, name, "N/A")
        value = raw * scale
        return Frame(reg_id, name, f"{value:.3f} {unit}".strip(), value=value)

    if reg_id in FLAG_REGISTERS:
        name, names = FLAG_REGISTERS[reg_id]
        v = _un32(payload)
        if v is None:
            return Frame(reg_id, name, "N/A")
        return Frame(reg_id, name, _flags32_text(v, names), value=v)

    if reg_id in MINMAX_REGISTERS:
        name, scale, unit = MINMAX_REGISTERS[reg_id]
        if len(payload) < 4:
            return Frame(reg_id, name, "N/A")
        lo, hi = struct.unpack_from("<HH", payload)
        return Frame(reg_id, name, f"min={lo*scale:.2f}{unit} max={hi*scale:.2f}{unit}",
                     extra={"min": lo * scale, "max": hi * scale})

    return Frame(reg_id, None)


def decode_hex(hexstr: str) -> Optional[Frame]:
    return decode(bytes.fromhex(hexstr.replace(" ", "")))
