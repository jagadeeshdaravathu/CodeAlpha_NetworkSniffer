
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, get_if_list
from datetime import datetime
import csv
import os

packets_captured = 0
CSV_FILE = "captured_packets.csv"


def initialize_csv():
    if not os.path.exists(CSV_FILE):
        with open(CSV_FILE, "w", newline="") as file:
            writer = csv.writer(file)
            writer.writerow([
                "Time", "Source IP", "Destination IP",
                "Protocol", "Source Port", "Destination Port",
                "Packet Size"
            ])


def analyze_packet(packet):
    global packets_captured

    if IP not in packet:
        return

    packets_captured += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    packet_size = len(packet)

    protocol = "OTHER"
    source_port = "-"
    destination_port = "-"

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"

    elif DNS in packet:
        protocol = "DNS"

    timestamp = datetime.now().strftime("%H:%M:%S")

    print("\n" + "=" * 55)
    print(f"Packet Number: {packets_captured}")
    print(f"Time: {timestamp}")
    print(f"Source IP: {source_ip}")
    print(f"Destination IP: {destination_ip}")
    print(f"Protocol: {protocol}")
    print(f"Source Port: {source_port}")
    print(f"Destination Port: {destination_port}")
    print(f"Packet Size: {packet_size} bytes")

    if Raw in packet:
        print("Payload: Present")

    with open(CSV_FILE, "a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            timestamp, source_ip, destination_ip,
            protocol, source_port, destination_port,
            packet_size
        ])


def main():
    initialize_csv()

    print("=" * 55)
    print("CODEALPHA - BASIC NETWORK SNIFFER")
    print("=" * 55)

    interfaces = get_if_list()

    for index, interface in enumerate(interfaces):
        print(f"{index}. {interface}")

    try:
        choice = int(input("\nSelect network interface number: "))

        if choice < 0 or choice >= len(interfaces):
            print("Invalid interface selection.")
            return

        selected_interface = interfaces[choice]

        print(f"\nSelected: {selected_interface}")
        print("Starting packet capture...")
        print("Press CTRL+C to stop.")

        sniff(
            iface=selected_interface,
            filter="ip",
            prn=analyze_packet,
            store=False
        )

    except KeyboardInterrupt:
        print("\nPacket capture stopped.")
        print(f"Total packets: {packets_captured}")
        print(f"CSV saved: {CSV_FILE}")

    except Exception as error:
        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
