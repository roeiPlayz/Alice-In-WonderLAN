import scapy.all as scapy

LEG_1 = "enp0s8"
LEG_2 = "enp0s9"
LOOPBACK = "lo"
ICMP_UNREACHABLE_TYPE = 3
ICMP_TIME_EXCEEDED_TYPE = 11
ICMP_HOST_UNREACHABLE_CODE = 1
ICMP_TTL_EXPIRED_CODE = 0

def route_packet(packet) -> None:
    """
    This function routes packets as a router.
    This recieves a packet, does the necessary checks.
    """
    if not packet.haslayer(scapy.IP):
        return
    packet[scapy.IP].ttl -= 1
    # Send ICMP time exceeded, if ttl is 0 or lower
    if packet[scapy.IP].ttl <= 0:
        scapy.send(scapy.IP(dst=packet[scapy.IP].src)
                    / scapy.ICMP(type=ICMP_TIME_EXCEEDED_TYPE, code=ICMP_TTL_EXPIRED_CODE))
        return
    to_send_iface = scapy.conf.route.route(packet[scapy.IP].dst)[0]
    # Send ICMP unreachable if dst IP isn't in routing table.
    if to_send_iface == LOOPBACK:
        scapy.send(scapy.IP(dst=packet[scapy.IP].src)
                    / scapy.ICMP(type=ICMP_UNREACHABLE_TYPE, code=ICMP_HOST_UNREACHABLE_CODE))
        return
    scapy.sendp(scapy.Ether() / packet[scapy.IP], iface=to_send_iface, verbose=True)

def main():
    # Sniffing on both interfaces
    scapy.sniff(iface=[LEG_1, LEG_2], prn=route_packet, store=False, filter="inbound")

if __name__ == "__main__":
    main()