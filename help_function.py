import socket
import asyncio

DNS_MAX_UDP_MESSAGE_SIZE = 4096

async def make_dns_query(target_ip, query_bytes):
    loop = asyncio.get_running_loop()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    sock.setblocking(False)

    try:
        sock.connect((target_ip, 53))
        sock.send(query_bytes)
        response_bytes = await loop.sock_recv(sock, DNS_MAX_UDP_MESSAGE_SIZE)

        return response_bytes
    finally:
        sock.close()
