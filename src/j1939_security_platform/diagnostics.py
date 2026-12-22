"""Conservative decoding of DM1 diagnostic trouble-code fields."""


def decode_dm1(data: bytes) -> dict[str, object]:
    result: dict[str, object] = {"raw_hex": data.hex().upper()}
    if len(data) < 2:
        result["status"] = "incomplete_lamp_bytes"
        return result
    result["lamp_bytes_hex"] = data[:2].hex().upper()
    dtc_data = data[2:]
    if len(data) == 8 and dtc_data[-2:] == b"\xff\xff":
        dtc_data = dtc_data[:-2]
    if len(dtc_data) < 4 or len(dtc_data) % 4:
        result["status"] = "incomplete_dtc"
        return result
    dtcs: list[dict[str, object]] = []
    for offset in range(0, len(dtc_data), 4):
        value = dtc_data[offset:offset + 4]
        if value == b"\x00\x00\x00\x00":
            continue
        conversion_method = (value[3] >> 7) & 1
        dtcs.append({
            "raw_hex": value.hex().upper(),
            "spn": (value[0] | (value[1] << 8) | ((value[2] & 0xE0) << 11))
            if conversion_method == 0 else None,
            "fmi": (value[2] & 0x1F) if conversion_method == 0 else None,
            "occurrence_count": (value[3] & 0x7F) if conversion_method == 0 else None,
            "conversion_method": conversion_method,
        })
    result["status"] = "decoded"
    result["dtcs"] = dtcs
    return result
