import asyncio

from help_function import make_dns_query
from parsing import parse_packet

ROOT_SERVER = "193.0.14.129"


class DNSServerProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        self.transport = None
        self.domain = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        parsed_data = parse_packet(data)

        if not parsed_data["questions"]:
            return

        domain = parsed_data["questions"][0]["qname"]

        asyncio.create_task(self.handle_forward(data, addr, domain))

    async def handle_forward(self, data, addr, domain, depth=0):
        target = ROOT_SERVER
        while True:
            a = await make_dns_query(target, data)
            parsed_a = parse_packet(a)
            print("ответ", parsed_a)
            if len(parsed_a["answers"]) != 0:
                answer = parsed_a["answers"][0]
                break

            next_target = None
            for i in parsed_a["additionals"]:
                if i["type"] == 1:
                    next_target = i["rdata"]
                    break

            if next_target:
                target = next_target
            else:
                print("Тупик")
                answer = None
                break
        if answer:
            self.transport.sendto(a, addr)
        else:
            pass


async def run_server():
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: DNSServerProtocol(), local_addr=("127.0.0.1", 53)
    )

    try:
        await asyncio.Event().wait()
    except asyncio.CancelledError:
        pass
    finally:
        transport.close()


if __name__ == "__main__":
    try:
        asyncio.run(run_server())
    except KeyboardInterrupt:
        pass
