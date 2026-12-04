# Advanced-Port-Scanner-
import socket
import threading
import queue
import csv
import os
import platform
import urllib.request
import json
from datetime import datetime

# PDF report support is optional
try:
    from reportlab.pdfgen import canvas
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


class AdvancedPortScanner:

    def __init__(self):
        self.target = "127.0.0.1"
        self.start_port = 1
        self.end_port = 1000
        self.threads = 50
        self.timeout = 0.5

        self.result_queue = queue.Queue()
        self.results = []
        self.stop_event = threading.Event()
        self.lock = threading.Lock()

        self.total_ports = 0
        self.scanned_ports = 0
        self.running = False

        self.services = {
            20: "FTP Data",
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            67: "DHCP",
            68: "DHCP",
            80: "HTTP",
            110: "POP3",
            123: "NTP",
            135: "MS RPC",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP Proxy",
            8443: "HTTPS Alternate",
            27017: "MongoDB"
        }

    def detect_service(self, port):
        """Identify a common service by its port number."""
        return self.services.get(port, "Unknown")

    def scan_port(self, port):
        """Scan one TCP port."""

        if self.stop_event.is_set():
            return

        status = "Closed"
        service = self.detect_service(port)
        banner = ""

        try:
            with socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            ) as sock:

                sock.settimeout(self.timeout)

                result = sock.connect_ex(
                    (self.target, port)
                )

                if result == 0:
                    status = "Open"

                    # Try to obtain a service banner
                    try:
                        sock.settimeout(0.3)

                        if port in (80, 8080, 8000):
                            sock.sendall(
                                b"HEAD / HTTP/1.0\r\n"
                                b"Host: localhost\r\n\r\n"
                            )

                        banner_data = sock.recv(256)

                        if banner_data:
                            banner = banner_data.decode(
                                "utf-8",
                                errors="ignore"
                            ).strip()

                    except (socket.timeout, OSError):
                        pass

        except OSError:
            status = "Error"

        record = {
            "Port": port,
            "Status": status,
            "Service": service,
            "Banner": banner
        }

        with self.lock:
            self.scanned_ports += 1

        if status == "Open":
            self.result_queue.put(record)

    def worker(self, ports):
        """Worker thread for scanning ports."""

        while not self.stop_event.is_set():
            try:
                port = ports.get_nowait()
            except queue.Empty:
                break

            try:
                self.scan_port(port)
            finally:
                ports.task_done()

    def scan(self, target, start_port=1,
             end_port=1000, threads=50):

        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.threads = threads

        self.results = []
        self.scanned_ports = 0
        self.total_ports = end_port - start_port + 1

        self.stop_event.clear()

        # Validate target
        try:
            ip_address = socket.gethostbyname(target)
        except socket.gaierror:
            print("Error: Invalid hostname or IP address.")
            return

        print("\n" + "=" * 60)
        print("             ADVANCED PORT SCANNER")
        print("=" * 60)
        print("Target IP :", ip_address)
        print("Port Range:", start_port, "-", end_port)
        print("Threads   :", threads)
        print("Start Time:", datetime.now())
        print("-" * 60)

        ports = queue.Queue()

        for port in range(start_port, end_port + 1):
            ports.put(port)

        worker_count = min(threads, self.total_ports)
        workers = []

        for _ in range(worker_count):
            thread = threading.Thread(
                target=self.worker,
                args=(ports,)
            )

            thread.start()
            workers.append(thread)

        try:
            while any(thread.is_alive() for thread in workers):
                for thread in workers:
                    thread.join(timeout=0.1)

                completed = self.scanned_ports
                percentage = (
                    completed / self.total_ports
                ) * 100

                print(
                    f"\rProgress: {percentage:.1f}% "
                    f"({completed}/{self.total_ports})",
                    end="",
                    flush=True
                )

        except KeyboardInterrupt:
            print("\nScan interrupted by user.")
            self.stop_event.set()

        for thread in workers:
            thread.join()

        while not self.result_queue.empty():
            self.results.append(
                self.result_queue.get()
            )

        self.results.sort(key=lambda item: item["Port"])

        self.display_results()
        return self.results

    def display_results(self):
        """Display open ports."""

        print("\n\n" + "=" * 60)
        print("                  SCAN RESULTS")
        print("=" * 60)

        if not self.results:
            print("No open ports found.")
        else:
            print(
                f"{'PORT':<10}"
                f"{'STATUS':<12}"
                f"{'SERVICE':<22}"
                f"{'BANNER'}"
            )

            print("-" * 80)

            for result in self.results:
                banner = result["Banner"].replace(
                    "\n", " "
                )

                print(
                    f"{result['Port']:<10}"
                    f"{result['Status']:<12}"
                    f"{result['Service']:<22}"
                    f"{banner[:35]}"
                )

        print("-" * 60)
        print("Total ports scanned:", self.scanned_ports)
        print("Open ports found   :", len(self.results))
        print("Finish time        :", datetime.now())

    def export_csv(self, filename="port_scan_results.csv"):
        """Export scan results to CSV."""

        try:
            with open(
                filename,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                fields = [
                    "Port",
                    "Status",
                    "Service",
                    "Banner"
                ]

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields
                )

                writer.writeheader()
                writer.writerows(self.results)

            print("\nCSV report saved:", filename)

        except OSError as error:
            print("CSV export error:", error)

    def export_pdf(self, filename="port_scan_report.pdf"):
        """Export scan results to PDF if ReportLab is installed."""

        if not REPORTLAB_AVAILABLE:
            print(
                "\nPDF export unavailable. "
                "Install ReportLab to enable it."
            )
            return

        try:
            pdf = canvas.Canvas(filename)

            width, height = 595, 842
            y = height - 50

            pdf.setFont("Helvetica-Bold", 16)
            pdf.drawString(
                40, y, "Advanced Port Scanner Report"
            )

            y -= 30

            pdf.setFont("Helvetica", 10)
            pdf.drawString(
                40, y, "Target: " + self.target
            )

            y -= 20

            pdf.drawString(
                40, y, "Generated: " + str(datetime.now())
            )

            y -= 30

            pdf.setFont("Helvetica-Bold", 10)
            pdf.drawString(
                40, y, "Port     Status     Service"
            )

            y -= 20

            pdf.setFont("Helvetica", 9)

            for result in self.results:

                if y < 50:
                    pdf.showPage()
                    y = height - 50
                    pdf.setFont("Helvetica", 9)

                line = (
                    f"{result['Port']}     "
                    f"{result['Status']}     "
                    f"{result['Service']}"
                )

                pdf.drawString(40, y, line)
                y -= 16

            pdf.save()

            print("PDF report saved:", filename)

        except Exception as error:
            print("PDF export error:", error)

    def get_public_ip(self):
        """Optional: retrieve the public IP of the network."""

        try:
            url = "https://api.ipify.org?format=json"

            with urllib.request.urlopen(
                url,
                timeout=3
            ) as response:

                data = json.loads(
                    response.read().decode("utf-8")
                )

            print("Public IP:", data.get("ip", "Unknown"))

        except Exception:
            print("Public IP lookup unavailable.")


def main():
    scanner = AdvancedPortScanner()

    print("=" * 60)
    print("             ADVANCED PORT SCANNER")
    print("=" * 60)

    print("\n1. Scan localhost")
    print("2. Scan another authorized host")
    print("3. Exit")

    choice = input("\nEnter your choice: ").strip()

    if choice == "3":
        print("Program closed.")
        return

    if choice == "1":
        target = "127.0.0.1"

    elif choice == "2":
        target = input(
            "Enter authorized target IP or hostname: "
        ).strip()

    else:
        print("Invalid choice.")
        return

    try:
        start_port = int(
            input("Enter starting port (default 1): ") or "1"
        )

        end_port = int(
            input("Enter ending port (default 1000): ") or "1000"
        )

        threads = int(
            input("Enter number of threads (default 50): ") or "50"
        )

        if not (
            1 <= start_port <= end_port <= 65535
        ):
            print("Invalid port range.")
            return

        if not 1 <= threads <= 200:
            print("Threads must be between 1 and 200.")
            return

    except ValueError:
        print("Please enter valid numbers.")
        return

    scanner.scan(
        target,
        start_port,
        end_port,
        threads
    )

    print("\nExport Options")
    print("1. Save CSV")
    print("2. Save PDF")
    print("3. Save both")
    print("4. Do not export")

    export_choice = input(
        "Choose an option: "
    ).strip()

    if export_choice in ("1", "3"):
        scanner.export_csv()

    if export_choice in ("2", "3"):
        scanner.export_pdf()

    print("\nProgram completed.")


if __name__ == "__main__":
    main()
