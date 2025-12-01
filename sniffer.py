import scapy.all as scapy
import time
#Function foor packet summary:
def show_summary(packet):
    print(packet.summary())
#--------------- 
#Function for packet summary:
    def show_full(packet):
     print("\n===== FULL PACKET STRUCTURE =====")
    print(packet.show())
    print("=================================\n")
#Analyze Packet Structure:    
def analyze_layers(packet):
    print("\n===== PACKET ANALYSIS =====")

    if packet.haslayer(scapy.IP):
        print("[IP Layer]")
        print("  Source IP:      ", packet[scapy.IP].src)
        print("  Destination IP: ", packet[scapy.IP].dst)
        print("  TTL:            ", packet[scapy.IP].ttl)

    if packet.haslayer(scapy.TCP):
        print("[TCP Layer]")
        print("  Source Port:     ", packet[scapy.TCP].sport)
        print("  Destination Port:", packet[scapy.TCP].dport)
        print("  Flags:           ", packet[scapy.TCP].flags)

    if packet.haslayer(scapy.UDP):
        print("[UDP Layer]")
        print("  Source Port:     ", packet[scapy.UDP].sport)
        print("  Destination Port:", packet[scapy.UDP].dport)

    if packet.haslayer(scapy.Raw):
        print("[Raw Payload]")
        print("  Data:", packet[scapy.Raw].load)

    print("===============================\n")
#Working:    
def start_sniff(filter_exp=None, count=10, save=False):
    print("\nSniffing started...")
    packets = scapy.sniff(filter=filter_exp, count=count,timeout=10)

    print("\n--- PACKET SUMMARIES ---")
    for pkt in packets:
        show_summary(pkt)

    print("\n--- FULL PACKET DETAILS ---")
    for pkt in packets:
        analyze_layers(pkt)

    if save:
        filename = f"capture_{int(time.time())}.pcap"
        scapy.wrpcap(filename, packets)
        print(f"\nSaved capture to: {filename}")

    print("Sniffing complete.\n")
def menu():
     while True:
        print("========== PYTHON PACKET SNIFFER ==========")
        print("1. Capture all packets")
        print("2. Capture only TCP packets")
        print("3. Capture only UDP packets")
        print("4. Capture only ICMP packets")
        print("5. Choose custom filter")
        print("6. Exit")
        print("===========================================")

        choice = input("Enter your choice: ")

        if choice == "1":
            start_sniff(filter_exp=None, count=20, save=False)

        elif choice == "2":
            start_sniff(filter_exp="tcp", count=20, save=False)

        elif choice == "3":
            start_sniff(filter_exp="udp", count=20, save=False)

        elif choice == "4":
            start_sniff(filter_exp="icmp", count=20, save=False)

        elif choice == "5":
            user_filter = input("Enter custom filter (e.g., tcp port 80): ")
            save = input("Save to PCAP? (y/n): ")
            start_sniff(filter_exp=user_filter, count=20, save=(save.lower()=="y"))

        elif choice == "6":
            print("\nExiting...")
            break

        else:
            print("Invalid option, try again.\n")

if __name__ == "__main__":
   menu()