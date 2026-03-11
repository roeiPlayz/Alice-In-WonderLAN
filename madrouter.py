import scapy.all as scapy

SNIFFED_LEG = "enp0s8"
DEST_LEG = "enp0s9"

def route_packet(pkt):
    scapy.sendp(pkt, iface=DEST_LEG, verbose=True)

def main():
    scapy.sniff(iface=SNIFFED_LEG, prn=route_packet)

if __name__ == "__main__":
    main()