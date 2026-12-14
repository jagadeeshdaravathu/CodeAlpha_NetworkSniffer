
import customtkinter as ctk
from tkinter import ttk, messagebox
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, get_if_addr
from threading import Thread
from datetime import datetime
from collections import Counter, deque
import pandas as pd
import os

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class NetworkDashboard(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("CodeAlpha | Network Security Monitor")
        self.geometry("1250x780")
        self.minsize(1000, 650)

        self.running = False
        self.packet_count = 0
        self.protocols = Counter()
        self.packets = []
        self.traffic = deque(maxlen=30)

        self.create_header()
        self.create_cards()
        self.create_controls()
        self.create_table()
        self.create_footer()

        self.after(1000, self.update_dashboard)

    def create_header(self):
        header = ctk.CTkFrame(self, height=85, corner_radius=12)
        header.pack(fill="x", padx=15, pady=15)

        ctk.CTkLabel(
            header,
            text="🛡 CODEALPHA",
            font=("Arial", 25, "bold")
        ).pack(side="left", padx=25, pady=20)

        ctk.CTkLabel(
            header,
            text="NETWORK SECURITY MONITOR",
            font=("Arial", 18, "bold")
        ).pack(side="right", padx=25)

    def create_cards(self):
        frame = ctk.CTkFrame(self)
        frame.pack(fill="x", padx=15, pady=5)

        self.total_label = self.create_card(frame, "TOTAL PACKETS", "0")
        self.tcp_label = self.create_card(frame, "TCP PACKETS", "0")
        self.udp_label = self.create_card(frame, "UDP PACKETS", "0")
        self.icmp_label = self.create_card(frame, "ICMP PACKETS", "0")

    def create_card(self, parent, title, value):
        card = ctk.CTkFrame(parent, height=100)
        card.pack(side="left", expand=True, fill="both", padx=7, pady=10)

        ctk.CTkLabel(
            card, text=title,
            font=("Arial", 13, "bold")
        ).pack(pady=(15, 5))

        label = ctk.CTkLabel(
            card, text=value,
            font=("Arial", 27, "bold")
        )
        label.pack()

        return label

    def create_controls(self):
        controls = ctk.CTkFrame(self)
        controls.pack(fill="x", padx=15, pady=10)

        ctk.CTkLabel(
            controls,
            text="Network Interface:",
            font=("Arial", 14, "bold")
        ).pack(side="left", padx=10)

        self.interfaces = get_if_list()

        self.interface_box = ctk.CTkComboBox(
            controls,
            values=[
                f"{i} - {x}" for i, x in enumerate(self.interfaces)
            ],
            width=350
        )
        self.interface_box.pack(side="left", padx=10)

        self.interface_box.set(
            f"4 - {self.interfaces[4]}"
            if len(self.interfaces) > 4
            else f"0 - {self.interfaces[0]}"
        )

        self.start_button = ctk.CTkButton(
            controls,
            text="▶ START CAPTURE",
            command=self.start_capture,
            fg_color="green"
        )
        self.start_button.pack(side="left", padx=10)

        self.stop_button = ctk.CTkButton(
            controls,
            text="■ STOP",
            command=self.stop_capture,
            fg_color="red"
        )
        self.stop_button.pack(side="left", padx=10)

        self.export_button = ctk.CTkButton(
            controls,
            text="EXPORT CSV",
            command=self.export_csv
        )
        self.export_button.pack(side="left", padx=10)

    def create_table(self):
        frame = ctk.CTkFrame(self)
        frame.pack(fill="both", expand=True, padx=15, pady=10)

        ctk.CTkLabel(
            frame,
            text="LIVE NETWORK PACKET ANALYSIS",
            font=("Arial", 18, "bold")
        ).pack(pady=10)

        search_frame = ctk.CTkFrame(frame)
        search_frame.pack(fill="x", padx=10)

        self.search_entry = ctk.CTkEntry(
            search_frame,
            placeholder_text="Search IP address..."
        )
        self.search_entry.pack(side="left", padx=10, pady=10)

        ctk.CTkButton(
            search_frame,
            text="SEARCH",
            command=self.search_packets
        ).pack(side="left")

        columns = (
            "Time", "Source IP", "Destination IP",
            "Protocol", "Source Port", "Destination Port",
            "Size"
        )

        self.table = ttk.Treeview(
            frame,
            columns=columns,
            show="headings"
        )

        for col in columns:
            self.table.heading(col, text=col)
            self.table.column(col, width=140, anchor="center")

        scrollbar = ttk.Scrollbar(
            frame,
            orient="vertical",
            command=self.table.yview
        )

        self.table.configure(yscrollcommand=scrollbar.set)

        self.table.pack(
            side="left",
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        scrollbar.pack(side="right", fill="y", pady=10)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#18212f",
            foreground="white",
            fieldbackground="#18212f",
            rowheight=28
        )

        style.configure(
            "Treeview.Heading",
            background="#26364a",
            foreground="white"
        )

    def create_footer(self):
        self.status_label = ctk.CTkLabel(
            self,
            text="● SYSTEM READY",
            font=("Arial", 13, "bold"),
            text_color="green"
        )
        self.status_label.pack(pady=10)

    def start_capture(self):
        if self.running:
            return

        selected = self.interface_box.get()

        try:
            index = int(selected.split(" - ", 1)[0])
            interface = self.interfaces[index]
        except (ValueError, IndexError):
            messagebox.showerror(
                "Interface Error",
                "Select a valid network interface."
            )
            return

        self.running = True

        self.start_button.configure(state="disabled")
        self.status_label.configure(
            text="● CAPTURING NETWORK TRAFFIC",
            text_color="green"
        )

        Thread(
            target=self.capture_packets,
            args=(interface,),
            daemon=True
        ).start()

    def capture_packets(self, interface):
        try:
            sniff(
                iface=interface,
                filter="ip",
                prn=self.analyze_packet,
                store=False,
                stop_filter=lambda packet: not self.running
            )
        except Exception as error:
            self.after(
                0,
                lambda msg=str(error): messagebox.showerror(
                    "Capture Error", msg
                )
            )
            self.after(0, self.stop_capture)

    def analyze_packet(self, packet):
        if not self.running or IP not in packet:
            return

        source = packet[IP].src
        destination = packet[IP].dst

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

        data = {
            "Time": datetime.now().strftime("%H:%M:%S"),
            "Source IP": source,
            "Destination IP": destination,
            "Protocol": protocol,
            "Source Port": source_port,
            "Destination Port": destination_port,
            "Size": len(packet)
        }

        self.packets.append(data)
        self.packet_count += 1
        self.protocols[protocol] += 1

    def update_dashboard(self):
        self.total_label.configure(text=str(self.packet_count))
        self.tcp_label.configure(text=str(self.protocols["TCP"]))
        self.udp_label.configure(text=str(self.protocols["UDP"]))
        self.icmp_label.configure(text=str(self.protocols["ICMP"]))

        displayed = self.table.get_children()

        if len(displayed) > 200:
            for item in displayed:
                self.table.delete(item)

        if not hasattr(self, "last_displayed"):
            self.last_displayed = 0

        new_packets = self.packets[self.last_displayed:]

        for packet in new_packets:
            self.table.insert(
                "",
                "end",
                values=tuple(packet.values())
            )

        self.last_displayed = len(self.packets)

        self.after(1000, self.update_dashboard)

    def stop_capture(self):
        self.running = False

        self.start_button.configure(state="normal")
        self.status_label.configure(
            text="● CAPTURE STOPPED",
            text_color="orange"
        )

    def search_packets(self):
        query = self.search_entry.get().strip()

        for item in self.table.get_children():
            self.table.delete(item)

        for packet in self.packets:
            if (
                query in packet["Source IP"]
                or query in packet["Destination IP"]
            ):
                self.table.insert(
                    "",
                    "end",
                    values=tuple(packet.values())
                )

    def export_csv(self):
        if not self.packets:
            messagebox.showinfo(
                "Export",
                "No packets available to export."
            )
            return

        filename = (
            "network_report_"
            + datetime.now().strftime("%Y%m%d_%H%M%S")
            + ".csv"
        )

        pd.DataFrame(self.packets).to_csv(
            filename,
            index=False
        )

        messagebox.showinfo(
            "Export Successful",
            f"Report saved: {filename}"
        )


if __name__ == "__main__":
    app = NetworkDashboard()
    app.mainloop()
