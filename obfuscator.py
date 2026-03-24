import os
import random
import uuid

from config import MAX_PACKET_SIZE, MIN_PACKET_SIZE, SHARED_SECRET_KEY
from crypto_utils import generate_hmac
from packet import Packet


def fragment_data(data: bytes) -> list[bytes]:
    chunks: list[bytes] = []
    cursor = 0
    data_len = len(data)

    while cursor < data_len:
        chunk_size = random.randint(MIN_PACKET_SIZE, MAX_PACKET_SIZE)
        chunks.append(data[cursor : cursor + chunk_size])
        cursor += chunk_size

    return chunks


def generate_fake_packets(count: int) -> list[Packet]:
    fake_packets: list[Packet] = []
    for _ in range(count):
        payload_size = random.randint(MIN_PACKET_SIZE, MAX_PACKET_SIZE)
        packet = Packet(
            packet_id=str(uuid.uuid4()),
            sequence_number=-1,
            packet_type="fake",
            payload=os.urandom(payload_size),
            hmac_digest="",
        )
        packet.hmac_digest = generate_hmac(packet, SHARED_SECRET_KEY)
        fake_packets.append(packet)

    return fake_packets


def shuffle_packets(packets: list[Packet]) -> list[Packet]:
    shuffled = packets[:]
    random.shuffle(shuffled)
    return shuffled
