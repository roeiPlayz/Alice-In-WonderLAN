import scapy.all as scapy

INSIDE_IFACE = "enp0s8"
OUTSIDE_IFACE = "enp0s9"
INSIDE_PROXY_IP = "192.168.56.1"
OUTSIDE_PROXY_IP = "192.168.115.1"
HOME_IP = "10.10.10.10"

def send_inside_packet(recieved_pkt) -> None:
    """
    Sends packet from inside interface,
    while changing IP to work as a proxy. 
    """
    to_send = scapy.IP(src=OUTSIDE_PROXY_IP, dst=recieved_pkt[scapy.IP].dst, ttl=64) / recieved_pkt[scapy.IP].payload
    del to_send[scapy.IP].chksum
    del to_send[scapy.IP].len
    scapy.send(to_send, iface=OUTSIDE_IFACE, verbose=True)

def send_outside_packet(recieved_pkt) -> None:
    """
    Sends packet from inside interface,
    while changing IP to work as a proxy.
    """
    to_send = scapy.IP(src=INSIDE_PROXY_IP, dst=HOME_IP, ttl=64) / recieved_pkt[scapy.IP].payload
    del to_send[scapy.IP].chksum
    del to_send[scapy.IP].len
    scapy.send(to_send, iface=INSIDE_IFACE, verbose=True)

def main() -> None:
    """
    Main function, creates two Async Sniffers
    Each one sniffs on each interface and then calls
    the right function for sending the packets.
    When pressed enter, exits proxy usage. 
    """
    inside_sniffer = scapy.AsyncSniffer(iface=INSIDE_IFACE, filter="ip and inbound", prn=send_inside_packet, store=False)
    outside_sniffer = scapy.AsyncSniffer(iface=OUTSIDE_IFACE, filter="ip and inbound", prn=send_outside_packet, store=False)
    inside_sniffer.start()
    outside_sniffer.start()
    input("Press enter to exit")

if __name__ == "__main__":
    main()