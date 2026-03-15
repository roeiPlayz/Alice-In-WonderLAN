import scapy.all as scapy
import random
from FourTuple import FourTuple
from Session import Session

INSIDE_IFACE = "enp0s9"
OUTSIDE_IFACE = "enp0s8"

INSIDE_PROXY_IP = "192.168.115.1"
OUTSIDE_PROXY_IP = "192.168.56.1"

MIN_NAT_PORT = 5117
MAX_NAT_PORT = 65532

ICMP_UNREACHABLE_TYPE = 3
ICMP_HOST_UNREACHABLE_CODE = 1

fourtuple_to_session_dict = {}
session_to_fourtuple_dict = {}

def create_session(four_tuple):
    """
    Create a unique session with a random NAT port.
    """
    session_port = random.randint(MIN_NAT_PORT, MAX_NAT_PORT)
    session = Session(session_port, four_tuple.proto)
    while session in session_to_fourtuple_dict:
        session_port = random.randint(MIN_NAT_PORT, MAX_NAT_PORT)
        session = Session(session_port, four_tuple.proto)
    fourtuple_to_session_dict[four_tuple] = session
    session_to_fourtuple_dict[session] = four_tuple

def extract_four_tuple(packet):
    """
    Extract the four-tuple from the packet. 
    """
    if packet.haslayer(scapy.TCP):
        return FourTuple(
            packet[scapy.IP].src,
            packet[scapy.TCP].sport,
            packet[scapy.IP].dst,
            packet[scapy.TCP].dport,
            scapy.TCP
        )
    if packet.haslayer(scapy.UDP):
        return FourTuple(
            packet[scapy.IP].src,
            packet[scapy.UDP].sport,
            packet[scapy.IP].dst,
            packet[scapy.UDP].dport,
            scapy.UDP
        )
    return

def handle_inbound(packet):
    """Handle packets coming from inside network."""
    packet_four_tuple = extract_four_tuple(packet)
    if packet_four_tuple is None:
        return
    if not packet_four_tuple in fourtuple_to_session_dict:
        create_session(packet_four_tuple)
    packet.sport = fourtuple_to_session_dict[packet_four_tuple].port
    packet[scapy.IP].src = OUTSIDE_PROXY_IP
    del packet.ttl
    del packet.chksum
    scapy.sendp(scapy.Ether() / packet[scapy.IP], iface=OUTSIDE_IFACE)

def handle_outbound(packet):
    """Handle packets coming from outside network."""
    if packet.haslayer(scapy.TCP):
        packet_proto = scapy.TCP
    elif packet.haslayer(scapy.UDP):
        packet_proto = scapy.UDP
    else:
        return
    packet_session = Session(packet.dport, packet_proto)
    if packet_session not in session_to_fourtuple_dict:
        scapy.send(scapy.IP(dst=packet[scapy.IP].src) 
                    / scapy.ICMP(type=ICMP_UNREACHABLE_TYPE, code=ICMP_HOST_UNREACHABLE_CODE))
        return
    packet_four_tuple = session_to_fourtuple_dict[packet_session]
    packet.src = packet_four_tuple.external_ip
    packet.dst = packet_four_tuple.internal_ip
    packet.sport = packet_four_tuple.external_port
    packet.dport = packet_four_tuple.internal_port
    del packet.ttl
    del packet.chksum
    scapy.sendp(scapy.Ether() / packet[scapy.IP], iface=OUTSIDE_IFACE)

def main() -> None:
    """
    Main function, creates two Async Sniffers
    Each one sniffs on each interface and then calls
    the right function for sending the packets.
    When pressed enter, exits proxy usage. 
    """
    inside_sniffer = scapy.AsyncSniffer(iface=INSIDE_IFACE, filter="ip and (tcp or udp)", prn=handle_inbound, store=False)
    outside_sniffer = scapy.AsyncSniffer(iface=OUTSIDE_IFACE, filter="ip and (tcp or udp)", prn=handle_outbound, store=False)
    inside_sniffer.start()
    outside_sniffer.start()
    input("Press enter to exit")

if __name__ == "__main__":
    main()