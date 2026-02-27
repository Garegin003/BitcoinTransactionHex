import struct
import hashlib
import json


# -----------------------------
# Helpers
# -----------------------------

def read_le_uint32(data, offset):
    value = struct.unpack_from("<I", data, offset)[0]
    return value, offset + 4


def read_le_uint64(data, offset):
    value = struct.unpack_from("<Q", data, offset)[0]
    return value, offset + 8


def read_varint(data, offset):
    prefix = data[offset]
    offset += 1

    if prefix < 0xfd:
        return prefix, offset
    elif prefix == 0xfd:
        value = struct.unpack_from("<H", data, offset)[0]
        return value, offset + 2
    elif prefix == 0xfe:
        value = struct.unpack_from("<I", data, offset)[0]
        return value, offset + 4
    else:
        value = struct.unpack_from("<Q", data, offset)[0]
        return value, offset + 8


def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


# -----------------------------
# Main Parser
# -----------------------------

def parse_transaction(raw_hex):
    tx_bytes = bytes.fromhex(raw_hex)
    offset = 0

    result = {}

    # ---------------- Version ----------------
    version, offset = read_le_uint32(tx_bytes, offset)
    result["version"] = version

    # ---------------- Inputs -----------------
    input_count, offset = read_varint(tx_bytes, offset)
    result["input_count"] = input_count
    result["inputs"] = []

    for _ in range(input_count):
        tx_input = {}

        # Previous TXID (reverse for display)
        prev_txid = tx_bytes[offset:offset + 32][::-1].hex()
        offset += 32
        tx_input["prev_txid"] = prev_txid

        # Vout index
        vout, offset = read_le_uint32(tx_bytes, offset)
        tx_input["vout"] = vout

        # ScriptSig
        script_length, offset = read_varint(tx_bytes, offset)
        script_sig = tx_bytes[offset:offset + script_length]
        offset += script_length
        tx_input["scriptSig"] = script_sig.hex()

        # Sequence
        sequence, offset = read_le_uint32(tx_bytes, offset)
        tx_input["sequence"] = sequence

        result["inputs"].append(tx_input)

    # ---------------- Outputs ----------------
    output_count, offset = read_varint(tx_bytes, offset)
    result["output_count"] = output_count
    result["outputs"] = []

    for _ in range(output_count):
        tx_output = {}

        # Value (satoshis)
        value, offset = read_le_uint64(tx_bytes, offset)
        tx_output["value_satoshi"] = value
        tx_output["value_btc"] = value / 100_000_000

        # ScriptPubKey
        script_length, offset = read_varint(tx_bytes, offset)
        script_pubkey = tx_bytes[offset:offset + script_length]
        offset += script_length
        tx_output["scriptPubKey"] = script_pubkey.hex()

        result["outputs"].append(tx_output)

    # ---------------- Locktime ----------------
    locktime, offset = read_le_uint32(tx_bytes, offset)
    result["locktime"] = locktime

    # ---------------- TXID ----------------
    txid = double_sha256(tx_bytes)[::-1].hex()
    result["txid"] = txid

    return result


# -----------------------------
# Example usage
# -----------------------------

if __name__ == "__main__":
    raw_tx_hex = input("Enter raw transaction hex: ").strip()
    parsed = parse_transaction(raw_tx_hex)
    print(json.dumps(parsed, indent=4))