from dataclasses import dataclass


@dataclass
class Packet:
    packet_id: str
    sequence_number: int
    packet_type: str
    payload: bytes
    hmac_digest: str
