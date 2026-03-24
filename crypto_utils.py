import hashlib
import hmac

from packet import Packet


def _build_message(packet: Packet) -> bytes:
    packet_id_bytes = packet.packet_id.encode("utf-8")
    sequence_bytes = str(packet.sequence_number).encode("utf-8")
    return packet_id_bytes + sequence_bytes + packet.payload


def generate_hmac(packet: Packet, key: bytes) -> str:
    msg = _build_message(packet)
    return hmac.new(key, msg, hashlib.sha512).hexdigest()


def verify_hmac(packet: Packet, key: bytes) -> bool:
    expected = generate_hmac(packet, key)
    return hmac.compare_digest(expected, packet.hmac_digest)
