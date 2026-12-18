import struct
import socket
from typing import Any


# Размеры полей DNS-пакета (в байтах)
DNS_HEADER_SIZE = 12
DNS_QUESTION_SIZE = 4
DNS_RESOURCE_RECORD_HEADER_SIZE = 10

# Форматы struct для DNS-полей
DNS_HEADER_FORMAT = "!HHHHHH"
DNS_QUESTION_FORMAT = "!HH"
DNS_RESOURCE_RECORD_FORMAT = "!HHIH"

# Константы DNS name compression
DNS_COMPRESSION_MASK = 0xC000
DNS_COMPRESSION_PREFIX = 0xC000
DNS_COMPRESSION_OFFSET_MASK = 0x3FFF
DNS_COMPRESSION_THRESHOLD = 0xC0

# Тип DNS-записи A
DNS_TYPE_A = 1
IPV4_ADDRESS_SIZE = 4


def parse_header(packet: bytes, offset: int = 0) -> tuple[dict[str, int], int]:
    """Разбирает заголовок DNS-сообщения."""

    header_fields = struct.unpack(
        DNS_HEADER_FORMAT, packet[offset : offset + DNS_HEADER_SIZE]
    )

    transaction_id, flags, qdcount, ancount, nscount, arcount = header_fields

    header = {
        "id": transaction_id,
        "flags": flags,
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
    }

    return header, offset + DNS_HEADER_SIZE


def parse_question(packet: bytes, offset: int) -> tuple[dict[str, Any], int]:
    """Разбирает секцию Question."""

    domain_name, offset = parse_name(packet, offset)

    qtype, qclass = struct.unpack(
        DNS_QUESTION_FORMAT, packet[offset : offset + DNS_QUESTION_SIZE]
    )

    offset += DNS_QUESTION_SIZE

    question = {
        "qname": domain_name,
        "qtype": qtype,
        "qclass": qclass,
    }

    return question, offset


def parse_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Разбирает доменное имя с поддержкой DNS name compression."""

    labels = []

    while True:
        label_length = packet[offset]

        # Конец доменного имени
        if label_length == 0:
            offset += 1
            break

        # Указатель на другое имя внутри DNS-пакета
        if label_length & DNS_COMPRESSION_MASK == DNS_COMPRESSION_PREFIX:
            pointer = struct.unpack("!H", packet[offset : offset + 2])[0]

            pointer_offset = pointer & DNS_COMPRESSION_OFFSET_MASK

            pointed_name, _ = parse_name(packet, pointer_offset)

            labels.append(pointed_name)
            offset += 2
            break

        # Обычная метка доменного имени
        offset += 1

        label = packet[offset : offset + label_length]
        labels.append(label.decode("ascii"))

        offset += label_length

    return ".".join(labels), offset


def parse_rr(packet: bytes, offset: int) -> tuple[dict[str, Any], int]:
    """Разбирает ресурсную запись (Resource Record)."""

    domain_name, offset = parse_name(packet, offset)

    record_fields = struct.unpack(
        DNS_RESOURCE_RECORD_FORMAT,
        packet[offset : offset + DNS_RESOURCE_RECORD_HEADER_SIZE],
    )

    record_type, record_class, ttl, rdata_length = record_fields

    offset += DNS_RESOURCE_RECORD_HEADER_SIZE

    rdata_bytes = packet[offset : offset + rdata_length]

    # Преобразование IPv4-адреса из четырёх байтов в строку
    if record_type == DNS_TYPE_A and rdata_length == IPV4_ADDRESS_SIZE:
        rdata = socket.inet_ntoa(rdata_bytes)
    else:
        rdata = rdata_bytes

    offset += rdata_length

    resource_record = {
        "name": domain_name,
        "type": record_type,
        "class": record_class,
        "ttl": ttl,
        "rdata": rdata,
    }

    return resource_record, offset


def parse_section(
    packet: bytes, offset: int, record_count: int, parser
) -> tuple[list[dict[str, Any]], int]:
    """Разбирает секцию DNS-пакета, содержащую последовательность записей."""

    records = []

    for _ in range(record_count):
        record, offset = parser(packet, offset)
        records.append(record)

    return records, offset


def parse_packet(packet: bytes) -> dict[str, Any]:
    """Разбирает DNS-пакет на заголовок и четыре основные секции."""

    offset = 0

    header, offset = parse_header(packet, offset)
    questions, offset = parse_section(packet, offset, header["qdcount"], parse_question)
    answers, offset = parse_section(packet, offset, header["ancount"], parse_rr)
    authorities, offset = parse_section(packet, offset, header["nscount"], parse_rr)
    additionals, offset = parse_section(packet, offset, header["arcount"], parse_rr)

    return {
        "header": header,
        "questions": questions,
        "answers": answers,
        "authorities": authorities,
        "additionals": additionals,
    }
