import asyncio
from scapy.all import ARP, Ether, srp

async def port_scan(target_ip, ports):
    open_ports = []
    for port in ports:
        try:
            fut = asyncio.open_connection(target_ip, port)
            reader, writer = await asyncio.wait_for(fut, timeout=1)
            writer.close()
            await writer.wait_closed()
            open_ports.append(port)
        except (ConnectionRefusedError, asyncio.TimeoutError):
            pass
    return open_ports

async def scan_ports(target_ip):
    open_ports = []
    sem = asyncio.Semaphore(500) 
    async with sem:
        batch_size = 50  
        port_batches = [range(start, start + batch_size) for start in range(1, 1025, batch_size)]
        tasks = [port_scan(target_ip, batch) for batch in port_batches]
        results = await asyncio.gather(*tasks)
        for batch_result in results:
            open_ports.extend(batch_result)
    return open_ports

async def main():
    target_ip = input("Enter IP range (e.g., 192.168.1.1/24): ")

    arp = ARP(pdst=target_ip)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp
    result = srp(packet, timeout=3, verbose=0)[0]

    clients = [{'ip': received.psrc, 'mac': received.hwsrc} for sent, received in result]

    print("Available devices in the network:")
    for client in clients:
        print(f"IP: {client['ip']}, MAC: {client['mac']}")

    for client in clients:
        target_ip = client['ip']
        print(f"\nStarting scan on host: {target_ip}")
        open_ports = await scan_ports(target_ip)
        if open_ports:
            print("Open ports:")
            for port in open_ports:
                print(f"Port {port}: OPEN")
        else:
            print("No open ports found.")

if _name_ == '_main_':
    asyncio.run(main())
